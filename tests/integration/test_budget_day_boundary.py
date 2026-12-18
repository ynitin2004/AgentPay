"""The UTC day boundary and budget denial through ``POST /v1/purchase-requests`` (task M3-09;
DATA_MODEL §17.1, §17.5, §17.10; ADR-093, ADR-095 (6); F-58, F-60).

The API is wired as ``tests/integration/test_create_purchase_request.build_purchase_app`` wires
it, except that the create use case reads a settable clock (the production wiring passes
``SystemClock``; the use case takes any ``Clock``). Authentication, tenants, agents and policies
use the real clock. The test day ``D`` is tomorrow (UTC), so the agent's credential, issued now
with a lifetime of days, is valid at every instant the clock is set to.

Every outcome is read back from PostgreSQL as ``agentpay_app``, and each test ends with the
§17.9 reconciliation queries scoped to its own tenant.
"""

from __future__ import annotations

import dataclasses
import uuid
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentpay.application.create_purchase_request import CreatePurchaseRequest
from agentpay.application.expire_reservations import ExpiryCandidate, expire_reservations
from agentpay.application.settle_reservation import commit_reservation
from agentpay.domain.reservation import SettleOutcome
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.reservation_janitor import SqlReservationExpiryStore
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
    policy_services,
    purchase_services,
)
from apps.api.purchase_schemas import render_purchase_request

from .test_admin_endpoints_http import KEY, settings
from .test_create_purchase_request import Env, purchase
from .test_reconciliation import assert_reconciled

__all__ = ["settings"]  # fixture, re-exported for this module

pytestmark = pytest.mark.integration

TTL_SECONDS = 3600
D = (datetime.now(UTC) + timedelta(days=1)).date()
NEXT = D + timedelta(days=1)
LAST_INSTANT = datetime(D.year, D.month, D.day, tzinfo=UTC) + timedelta(days=1, microseconds=-1)
FIRST_INSTANT = datetime(NEXT.year, NEXT.month, NEXT.day, tzinfo=UTC)
SINCE = datetime.now(UTC) - timedelta(days=1)
DENIED = ("DENY", "DENIED", ["DAILY_LIMIT_EXCEEDED"])


def at(day: date, hour: int, minute: int = 0) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=UTC)


class SettableClock:
    """Returns ``current`` expressed in ``zone``: the same instant, the local wall time."""

    def __init__(self, zone: str) -> None:
        self.zone = ZoneInfo(zone)
        self.current = at(D, 12)

    def now(self) -> datetime:
        return self.current.astimezone(self.zone)


async def _reachable() -> None:
    return None


def build_clocked_app(settings: Settings, engine: sa.Engine, clock: SettableClock) -> FastAPI:
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    purchases = purchase_services(
        uow, metrics.rejection_record_failures, metrics.security_events,
        reservation_ttl_seconds=TTL_SECONDS,
    )  # fmt: skip
    purchases = dataclasses.replace(
        purchases,
        create_purchase_request=CreatePurchaseRequest(
            uow, clock, UuidV7Generator(), render_purchase_request,
            reservation_ttl_seconds=TTL_SECONDS,
        ),
    )  # fmt: skip
    return create_app(
        settings,
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth_services(
            uow,
            keyring,
            metrics.security_events,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
            human_verifier=human_token_verifier_from_settings(settings, SystemClock()),
        ),
        identity_admin=identity_admin_services(
            uow, keyring, metrics.rejection_record_failures, metrics.security_events
        ),
        policies=policy_services(uow, metrics.rejection_record_failures, metrics.security_events),
        purchases=purchases,
    )


@dataclasses.dataclass
class World:
    env: Env
    clock: SettableClock
    engine: sa.Engine
    zone: str

    def put_policy(self, daily: int) -> None:
        response = self.env.client.put(
            f"/v1/agents/{self.env.agent_id}/policies",
            json={
                "limits": [
                    {
                        "currency": "INR",
                        "per_transaction_max_minor": 8_000_000,
                        "daily_limit_minor": daily,
                        "approval_threshold_minor": 2_500_000,
                    }
                ],
                "allowed_merchants": ["merchant-flipkart-demo"],
                "base_version": None,
            },
            headers=self.env.human(self.env.admin),
        )
        assert response.status_code == 201, response.text

    def buy(self, amount: int, *, when: datetime) -> dict[str, Any]:
        self.clock.current = when
        response = self.env.post(purchase(amount_minor=amount), key=f"k-{uuid.uuid4().hex}")
        assert response.status_code == 201, response.text
        body: dict[str, Any] = response.json()
        return body

    def buckets(self) -> dict[date, dict[str, Any]]:
        rows = self.env.rows(
            "SELECT *, xmin::text AS tx FROM agentpay.budget_buckets WHERE tenant_id = %s",
            self.env.tenant_id,
        )
        assert all(row["currency"] == "INR" for row in rows)
        return {row["budget_period"]: row for row in rows}

    def counters(self) -> dict[date, tuple[int, int]]:
        return {
            period: (row["reserved_minor"], row["committed_minor"])
            for period, row in self.buckets().items()
        }

    def reservation(self, request_id: str) -> dict[str, Any] | None:
        rows = self.env.rows(
            "SELECT * FROM agentpay.spending_reservations"
            " WHERE tenant_id = %s AND purchase_request_id = %s",
            self.env.tenant_id,
            uuid.UUID(request_id),
        )
        assert len(rows) <= 1
        return rows[0] if rows else None

    def purchase_row(self, request_id: str) -> dict[str, Any]:
        [row] = self.env.rows(
            "SELECT * FROM agentpay.purchase_requests WHERE tenant_id = %s AND id = %s",
            self.env.tenant_id,
            uuid.UUID(request_id),
        )
        return row

    def reconciled(self, now: datetime | None = None) -> None:
        assert_reconciled(self.engine, since=SINCE, tenant_id=self.env.tenant_id, now=now)


def zoned_engine(settings: Settings, zone: str) -> sa.Engine:
    """``create_app_engine`` with the session ``TimeZone`` set: the database's local day."""
    return sa.create_engine(
        settings.app_database_url(),
        isolation_level="READ COMMITTED",
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"options": f"-c timezone={zone}"},
    )


@pytest.fixture
def make_world(settings: Settings, app: psycopg.Connection) -> Iterator[Callable[[str], World]]:
    opened: list[tuple[TestClient, sa.Engine]] = []

    def make(zone: str) -> World:
        engine = zoned_engine(settings, zone)
        clock = SettableClock(zone)
        client = TestClient(
            build_clocked_app(settings, engine, clock), raise_server_exceptions=False
        )
        client.__enter__()
        opened.append((client, engine))
        with engine.connect() as connection:
            assert connection.execute(sa.text("SHOW timezone")).scalar_one() == zone
        return World(Env(client, app), clock, engine, zone)

    yield make
    for client, engine in opened:
        client.__exit__(None, None, None)
        engine.dispose()


def assert_denied_for_budget(world: World, body: dict[str, Any]) -> None:
    assert (body["decision"], body["status"], body["reason_codes"]) == DENIED
    assert body["reservation"] is None
    row = world.purchase_row(body["request_id"])
    assert (row["decision"], row["status"], row["reason_codes"]) == DENIED
    assert world.reservation(body["request_id"]) is None


# ---- F-58: the boundary itself -------------------------------------------------------------


# UTC; Kolkata (+05:30), where the last instant of D is already D+1 locally; Los Angeles
# (-08:00 / -07:00), where the first instant of D+1 is still D locally.
@pytest.mark.parametrize("zone", ["UTC", "Asia/Kolkata", "America/Los_Angeles"])
def test_the_last_microsecond_of_a_utc_day_and_the_next_midnight_use_separate_buckets(
    make_world: Callable[[str], World], zone: str
) -> None:
    world = make_world(zone)
    world.put_policy(daily=4_000_000)

    late = [world.buy(2_000_000, when=LAST_INSTANT) for _ in range(2)]
    exhausted = world.buy(1, when=LAST_INSTANT)
    early = [world.buy(2_000_000, when=FIRST_INSTANT) for _ in range(2)]
    next_exhausted = world.buy(1, when=FIRST_INSTANT)

    # Day D is full: one more minor unit is refused there, yet D+1 admits a full day's budget.
    for body, period, instant in [(b, D, LAST_INSTANT) for b in late] + [
        (b, NEXT, FIRST_INSTANT) for b in early
    ]:
        assert (body["decision"], body["status"]) == ("AUTHORIZE", "APPROVED"), body
        assert body["reservation"]["budget_period"] == period.isoformat()
        assert body["reservation"]["status"] == "HELD"
        reservation = world.reservation(body["request_id"])
        assert reservation is not None
        assert reservation["budget_period"] == period
        assert reservation["created_at"] == instant
        assert reservation["expires_at"] == instant + timedelta(seconds=TTL_SECONDS)
    assert_denied_for_budget(world, exhausted)
    assert_denied_for_budget(world, next_exhausted)

    buckets = world.buckets()
    assert set(buckets) == {D, NEXT}
    for period, instant in ((D, LAST_INSTANT), (NEXT, FIRST_INSTANT)):
        bucket = buckets[period]
        assert (bucket["reserved_minor"], bucket["committed_minor"]) == (4_000_000, 0)
        assert bucket["limit_minor"] == 4_000_000
        assert bucket["created_at"] == instant

    # The session's local date differs from the stored period wherever the zone is not UTC.
    with world.engine.connect() as connection:
        local_days: dict[date, date] = dict(
            connection.execute(
                sa.text(
                    "SELECT budget_period, created_at::date FROM agentpay.spending_reservations"
                    " WHERE tenant_id = :tenant"
                ),
                {"tenant": world.env.tenant_id},
            ).all()
        )
    assert local_days == {
        D: LAST_INSTANT.astimezone(ZoneInfo(zone)).date(),
        NEXT: FIRST_INSTANT.astimezone(ZoneInfo(zone)).date(),
    }
    if zone == "Asia/Kolkata":
        assert local_days[D] == NEXT
    if zone == "America/Los_Angeles":
        assert local_days[NEXT] == D
    world.reconciled()


def test_a_day_exhausted_by_committed_spend_does_not_block_the_next_day(
    make_world: Callable[[str], World],
) -> None:
    world = make_world("Asia/Kolkata")
    world.put_policy(daily=2_000_000)
    spent = world.buy(2_000_000, when=at(D, 10))
    with sql_unit_of_work_factory(world.engine)() as uow:
        result = commit_reservation(
            uow, world.env.tenant_id, uuid.UUID(spent["request_id"]), at(D, 11)
        )
        uow.commit()
    assert result.outcome is SettleOutcome.TRANSITIONED

    assert_denied_for_budget(world, world.buy(1, when=LAST_INSTANT))
    tomorrow = world.buy(2_000_000, when=FIRST_INSTANT)

    assert (tomorrow["decision"], tomorrow["status"]) == ("AUTHORIZE", "APPROVED")
    assert tomorrow["reservation"]["budget_period"] == NEXT.isoformat()
    assert world.counters() == {D: (0, 2_000_000), NEXT: (2_000_000, 0)}
    world.reconciled()


# ---- F-58: settle and expiry on D+1 move D's bucket only ------------------------------------


class TenantExpiryStore:
    """The SQL store, offering the janitor only one tenant's candidates, so a pass at a clock
    a day ahead never expires other tests' rows."""

    def __init__(self, inner: SqlReservationExpiryStore, tenant_id: uuid.UUID) -> None:
        self._inner = inner
        self._tenant_id = tenant_id

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        mine: list[ExpiryCandidate] = []
        cursor = after
        while True:
            batch = self._inner.due_candidates(now, 500, cursor)
            mine += [c for c in batch if c.tenant_id == self._tenant_id]
            if len(batch) < 500 or len(mine) >= limit:
                return mine[:limit]
            cursor = batch[-1]

    def transaction(self) -> Any:
        return self._inner.transaction()


class FixedClock:
    def __init__(self, now: datetime) -> None:
        self._now = now

    def now(self) -> datetime:
        return self._now


def test_a_reservation_made_on_d_and_settled_or_expired_on_d_plus_one_changes_only_ds_bucket(
    make_world: Callable[[str], World],
) -> None:
    world = make_world("Asia/Kolkata")
    world.put_policy(daily=5_000_000)
    committed = world.buy(2_000_000, when=at(D, 23, 30))
    expiring = world.buy(2_000_000, when=at(D, 23, 30))
    today = world.buy(1_000_000, when=at(NEXT, 0, 5))
    assert world.counters() == {D: (4_000_000, 0), NEXT: (1_000_000, 0)}
    next_before = world.buckets()[NEXT]

    settled_at = at(NEXT, 0, 10)
    with sql_unit_of_work_factory(world.engine)() as uow:
        result = commit_reservation(
            uow, world.env.tenant_id, uuid.UUID(committed["request_id"]), settled_at
        )
        uow.commit()

    assert result.outcome is SettleOutcome.TRANSITIONED
    assert world.counters() == {D: (2_000_000, 2_000_000), NEXT: (1_000_000, 0)}
    row = world.reservation(committed["request_id"])
    assert row is not None
    assert (row["status"], row["budget_period"], row["closed_at"]) == ("COMMITTED", D, settled_at)
    assert world.buckets()[D]["updated_at"] == settled_at
    assert world.buckets()[NEXT]["tx"] == next_before["tx"]  # D+1's row was not written

    janitor_at = at(NEXT, 1)  # past 00:30 (the D reservation's expiry), before 01:05 (today's)
    store = TenantExpiryStore(SqlReservationExpiryStore(world.engine), world.env.tenant_id)
    expiry = expire_reservations(
        store, FixedClock(janitor_at), UuidV7Generator(), correlation_id="qa-m3-09"
    )

    # From M4 the pass is request-driven (ADR-109): the committed request is still APPROVED and
    # due (only M5's settle moves a request on), so it expires as a request too, with its
    # COMMITTED hold and both counters untouched (§18.9 E2). The commit stays a direct
    # commit_reservation call: no M4 path commits spend.
    assert (expiry.expired, expiry.failed, expiry.busy, expiry.skipped) == (2, 0, 0, 0)
    assert world.counters() == {D: (0, 2_000_000), NEXT: (1_000_000, 0)}
    requests = world.env.rows(
        "SELECT r.id, r.status, a.metadata ->> 'reservation_status' AS hold"
        " FROM agentpay.purchase_requests r LEFT JOIN agentpay.audit_events a"
        " ON a.resource_id = r.id AND a.action = 'purchase_request.expired'"
        " WHERE r.tenant_id = %s",
        world.env.tenant_id,
    )
    assert {str(row["id"]): (row["status"], row["hold"]) for row in requests} == {
        committed["request_id"]: ("EXPIRED", "COMMITTED"),
        expiring["request_id"]: ("EXPIRED", "EXPIRED"),
        today["request_id"]: ("APPROVED", None),
    }
    expired = world.reservation(expiring["request_id"])
    assert expired is not None
    assert (expired["status"], expired["budget_period"]) == ("EXPIRED", D)
    still = world.reservation(today["request_id"])
    assert still is not None and still["status"] == "HELD"
    buckets = world.buckets()
    assert buckets[D]["updated_at"] == janitor_at
    assert buckets[NEXT]["tx"] == next_before["tx"]
    [audit] = world.env.rows(
        "SELECT metadata FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'reservation.expired'",
        world.env.tenant_id,
    )
    assert audit["metadata"]["budget_period"] == D.isoformat()

    # D's committed spend does not count against D+1: 1 000 000 held + 4 000 000 fits 5 000 000.
    fits = world.buy(4_000_000, when=at(NEXT, 1))
    assert fits["decision"] == "REQUIRE_HUMAN_APPROVAL"
    assert fits["reservation"]["budget_period"] == NEXT.isoformat()
    assert world.counters() == {D: (0, 2_000_000), NEXT: (5_000_000, 0)}
    world.reconciled(now=janitor_at)


# ---- F-60: insufficient budget is a DENY, never an approval request -------------------------


def test_insufficient_budget_is_deny_alone_and_never_pending_even_above_the_threshold(
    make_world: Callable[[str], World],
) -> None:
    world = make_world("UTC")
    world.put_policy(daily=5_000_000)  # threshold 2 500 000, per-transaction max 8 000 000
    noon = at(D, 12)

    pending = world.buy(3_000_000, when=noon)
    above_threshold = world.buy(3_000_000, when=noon)  # 6 000 000 > 5 000 000
    just_above = world.buy(2_000_001, when=noon)  # 5 000 001 > 5 000 000
    below_threshold = world.buy(2_000_001 - 1, when=noon)  # exactly 5 000 000: fits
    over_on_its_own = world.buy(6_000_000, when=at(NEXT, 12))  # empty day, amount > daily

    assert (pending["decision"], pending["status"]) == (
        "REQUIRE_HUMAN_APPROVAL",
        "PENDING_APPROVAL",
    )
    assert pending["reservation"]["status"] == "HELD"
    assert (below_threshold["decision"], below_threshold["status"]) == ("AUTHORIZE", "APPROVED")
    for body in (above_threshold, just_above, over_on_its_own):
        assert_denied_for_budget(world, body)
    statuses = world.env.rows(
        "SELECT status, count(*) AS n FROM agentpay.purchase_requests WHERE tenant_id = %s"
        " GROUP BY status",
        world.env.tenant_id,
    )
    assert {row["status"]: row["n"] for row in statuses} == {
        "PENDING_APPROVAL": 1,
        "APPROVED": 1,
        "DENIED": 3,
    }
    counters = world.counters()
    assert counters[D] == (5_000_000, 0)
    assert counters.get(NEXT, (0, 0)) == (0, 0)
    world.reconciled()
