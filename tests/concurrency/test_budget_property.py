"""QA M3-08: Hypothesis stateful test of the budget against real PostgreSQL (plan §10 acceptance
invariants; DATA_MODEL §17.2 BR-1, BR-2, BR-6, BR-7, BR-9, §17.5, §17.6, §17.8, §17.9; ADR-092,
ADR-093, ADR-095, ADR-097; FAILURE_MATRIX F-53, F-54, F-55, F-59).

Lives in ``tests/concurrency`` rather than a new ``tests/property``: CI runs explicit directories
(``tests/unit``, ``tests/integration tests/security``, ``tests/concurrency``, ``tests/failure``),
so a ``tests/property`` directory would never be collected there.

Each example is one fresh tenant and agent (created over HTTP, policy ``PUT`` over HTTP) and a
random interleaving of:

- reserve: the real ``CreatePurchaseRequest`` use case on a fake clock (TTL 300 s), amounts
  below, at and above the approval threshold and above the per-transaction maximum;
- replay: the same idempotency key and body again (F-53: no second reservation);
- commit / release: the real ``commit_reservation`` / ``release_reservation`` on any reservation,
  terminal ones included, and on a denied purchase (``NOT_FOUND``);
- expire: a real janitor pass at the fake ``now``, restricted to this tenant;
- advance the clock (crossing ``expires_at`` and UTC midnight);
- change the daily limit (a new policy version over HTTP, raised or lowered).

A pure model predicts every outcome. After every step the database must equal the model:
bucket ``limit_minor``/``reserved_minor``/``committed_minor`` per UTC day, every reservation's
status (so a terminal status never changes), counters never negative, and
``reserved + committed <= limit_minor``. With a lowered policy limit, §17.2 BR-1 / ADR-092 is the
invariant against the bucket's own ``limit_minor`` (the limit of its last admission), which a
lowered policy does not rewrite; the policy limit decides only whether the *next* request fits.
After every step the §17.9 reconciliation (scoped to the tenant) must be empty.

Adapted for M4-05 (ADR-109): the janitor is request-driven, so the model also tracks each
request's status. A due open request expires whatever its hold's status; only a ``HELD`` hold
moves a counter. Settles stay direct ``commit_reservation``/``release_reservation`` calls (the
primitive M5 calls; no M4 path commits), which move no request; approve and deny are exercised
by the M4-09 machine in ``test_approval_state_machine.py``.

Reproducible: ``derandomize=True`` with ``database=None`` makes Hypothesis generate the same
examples on every run (the recorded seed is the fixed derandomized one); ``print_blob=True``
prints a reproduction blob for any failure.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from hypothesis import HealthCheck
from hypothesis import settings as hypothesis_settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)

from agentpay.application.context import AgentContext
from agentpay.application.create_purchase_request import (
    IDEMPOTENCY_RETENTION,
    CreatePurchaseRequest,
    PurchaseDraft,
)
from agentpay.application.expire_reservations import ExpiryCandidate, expire_reservations
from agentpay.application.settle_reservation import commit_reservation, release_reservation
from agentpay.domain.reservation import ReservationStatus, SettleOutcome
from agentpay.infrastructure.db.reconciliation import (
    bucket_discrepancies,
    decision_discrepancies,
)
from agentpay.infrastructure.db.reservation_janitor import SqlReservationExpiryStore
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork, sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.settings import Settings
from apps.api.purchase_schemas import render_purchase_request
from tests.integration.conftest import app
from tests.integration.test_admin_endpoints_http import engine, settings
from tests.integration.test_create_purchase_request import Env, build_purchase_app

__all__ = ["app", "engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

MERCHANT = "merchant-flipkart-demo"
PER_TRANSACTION_MAX = 5_000
APPROVAL_THRESHOLD = 4_000
TTL_SECONDS = 300
# Dated in early 2025: no other test's clock or janitor pass reaches these rows.
START = datetime(2025, 3, 1, 23, 50, tzinfo=UTC)

AMOUNTS = st.one_of(
    st.integers(min_value=1, max_value=PER_TRANSACTION_MAX + 1_000),
    st.sampled_from([APPROVAL_THRESHOLD, APPROVAL_THRESHOLD + 1, PER_TRANSACTION_MAX,
                     PER_TRANSACTION_MAX + 1]),
)  # fmt: skip
LIMIT_VALUES = (1_000, 4_000, 6_000, 9_999, 10_000, 15_000, 30_000)
LIMITS = st.sampled_from(LIMIT_VALUES)
STEPS = st.sampled_from([1, 59, 299, 300, 301, 900, 3_600, 6 * 3_600])

PROPERTY_SETTINGS = hypothesis_settings(
    max_examples=80,
    stateful_step_count=40,
    derandomize=True,
    database=None,
    deadline=None,
    print_blob=True,
    # Each step is a real database round trip; slowness is expected, not a data problem.
    suppress_health_check=[HealthCheck.too_slow],
)


class FakeClock:
    def __init__(self, now: datetime) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current


@dataclass
class ModelBucket:
    limit: int
    reserved: int = 0
    committed: int = 0


@dataclass
class ModelReservation:
    amount: int
    period: date
    expires_at: datetime
    status: ReservationStatus
    request_status: str
    """The purchase request's status. From M4 (ADR-109) the janitor expires open, due requests,
    whatever their hold's status: a request whose hold was settled directly here (the M5 settle
    primitive, which moves no request) still expires as a request, with no counter change."""


OPEN_REQUEST = frozenset({"PENDING_APPROVAL", "APPROVED"})


@dataclass(frozen=True)
class Sent:
    key: str
    amount: int
    purchase_id: uuid.UUID
    body: bytes
    created_at: datetime


class TenantStore:
    """The real expiry store, restricted to one tenant (keyset order kept), so a pass touches
    only this example's rows."""

    def __init__(self, inner: SqlReservationExpiryStore, tenant_id: uuid.UUID) -> None:
        self._inner = inner
        self._tenant_id = tenant_id
        self.transaction = inner.transaction

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        found: list[ExpiryCandidate] = []
        cursor = after
        while len(found) < limit:
            page = self._inner.due_candidates(now, 500, cursor)
            found += [c for c in page if c.tenant_id == self._tenant_id]
            if len(page) < 500:
                break
            cursor = page[-1]
        return found[:limit]


def policy_body(limit: int, base_version: int | None) -> dict[str, Any]:
    return {
        "limits": [
            {
                "currency": "INR",
                "per_transaction_max_minor": PER_TRANSACTION_MAX,
                "daily_limit_minor": limit,
                "approval_threshold_minor": APPROVAL_THRESHOLD,
            }
        ],
        "allowed_merchants": [MERCHANT],
        "base_version": base_version,
    }


class BudgetMachine(RuleBasedStateMachine):
    client: TestClient
    db: psycopg.Connection
    engine: sa.Engine
    seen: Counter[str]
    """What the run exercised, across all examples; the test fails if a path never ran."""

    def __init__(self) -> None:
        super().__init__()
        self.env = Env(self.client, self.db)
        self.tenant_id = self.env.tenant_id
        self.clock = FakeClock(START)
        self.create = CreatePurchaseRequest(
            sql_unit_of_work_factory(self.engine),
            self.clock,
            UuidV7Generator(),
            render_purchase_request,
            reservation_ttl_seconds=TTL_SECONDS,
        )
        self.context = AgentContext(
            tenant_id=self.tenant_id,
            agent_id=uuid.UUID(self.env.agent_id),
            credential_id=uuid.UUID(self.env.credential_id),
            correlation_id="qa-m3-08",
        )
        self.store = TenantStore(SqlReservationExpiryStore(self.engine), self.tenant_id)
        self.policy_limit = 0
        self.policy_version: int | None = None
        self.buckets: dict[date, ModelBucket] = {}
        self.reservations: dict[uuid.UUID, ModelReservation] = {}
        self.denied: list[uuid.UUID] = []
        self.sent: list[Sent] = []

    # ---- helpers ---------------------------------------------------------------------------

    def put_policy(self, limit: int) -> None:
        response = self.client.put(
            f"/v1/agents/{self.env.agent_id}/policies",
            json=policy_body(limit, self.policy_version),
            headers=self.env.human(self.env.admin),
        )
        # 201 a new version; 200 when the document equals the current one (no new version).
        assert response.status_code == (201 if limit != self.policy_limit else 200), response.text
        self.policy_version = int(response.json()["version"])
        self.policy_limit = limit

    def now(self) -> datetime:
        return self.clock.now()

    def usage_today(self) -> int:
        today = self.buckets.get(self.now().date())
        return 0 if today is None else today.reserved + today.committed

    # ---- rules ----------------------------------------------------------------------------

    @initialize(limit=LIMITS)
    def configure(self, limit: int) -> None:
        self.put_policy(limit)

    @rule(amount=AMOUNTS)
    def reserve(self, amount: int) -> None:
        now = self.now()
        period = now.date()
        key = f"qa-m3-08-{len(self.sent)}"
        draft = PurchaseDraft(MERCHANT, amount, "INR", "Property-test purchase")
        creation = self.create(self.context, key, draft)
        body = json.loads(creation.body)
        assert not creation.replayed
        self.sent.append(Sent(key, amount, creation.request_id, creation.body, now))

        if amount > PER_TRANSACTION_MAX:
            # ADR-093: a policy DENY touches no bucket and holds nothing.
            assert (body["decision"], body["reason_codes"]) == (
                "DENY",
                ["AMOUNT_EXCEEDS_TRANSACTION_MAX"],
            )
            assert body["reservation"] is None
            self.denied.append(creation.request_id)
            self.seen["policy_deny"] += 1
            return
        bucket = self.buckets.setdefault(period, ModelBucket(limit=self.policy_limit))
        if len(self.buckets) > 1:
            self.seen["second_utc_day"] += 1
        if bucket.reserved + bucket.committed + amount > self.policy_limit:
            self.seen["daily_limit_exceeded"] += 1
            if bucket.reserved + bucket.committed + amount <= bucket.limit:
                # F-59: it fits the bucket's stored limit; only the lowered policy denies it.
                self.seen["denied_by_lowered_policy_limit"] += 1
            assert (body["decision"], body["status"], body["reason_codes"]) == (
                "DENY",
                "DENIED",
                ["DAILY_LIMIT_EXCEEDED"],
            )
            assert body["reservation"] is None
            self.denied.append(creation.request_id)
            return
        expected = (
            ("REQUIRE_HUMAN_APPROVAL", "PENDING_APPROVAL")
            if amount > APPROVAL_THRESHOLD
            else ("AUTHORIZE", "APPROVED")
        )
        assert (body["decision"], body["status"]) == expected, body
        assert body["reservation"] is not None
        self.seen[expected[0]] += 1
        bucket.reserved += amount
        bucket.limit = self.policy_limit  # ADR-092: the limit of the last admission
        self.reservations[creation.request_id] = ModelReservation(
            amount,
            period,
            now + timedelta(seconds=TTL_SECONDS),
            ReservationStatus.HELD,
            expected[1],
        )

    @precondition(lambda self: bool(self.sent))
    @rule(data=st.data())
    def replay(self, data: st.DataObject) -> None:
        # F-53: the client lost the response and retries with the same key and body.
        live = [s for s in self.sent if self.now() < s.created_at + IDEMPOTENCY_RETENTION]
        if not live:
            return
        sent = data.draw(st.sampled_from(live))
        draft = PurchaseDraft(MERCHANT, sent.amount, "INR", "Property-test purchase")
        creation = self.create(self.context, sent.key, draft)
        assert creation.replayed
        assert (creation.request_id, creation.body) == (sent.purchase_id, sent.body)
        self.seen["replay"] += 1

    def _target(self, data: st.DataObject) -> uuid.UUID:
        """Half the time a HELD reservation (so transitions happen often); otherwise anything
        known: a terminal reservation (NOT_HELD) or a denied purchase (NOT_FOUND)."""
        held = sorted(p for p, m in self.reservations.items() if m.status is ReservationStatus.HELD)
        anything = sorted(self.reservations) + self.denied
        if held and data.draw(st.booleans()):
            return data.draw(st.sampled_from(held))
        return data.draw(st.sampled_from(anything))

    @precondition(lambda self: bool(self.reservations) or bool(self.denied))
    @rule(data=st.data())
    def commit(self, data: st.DataObject) -> None:
        self._settle(self._target(data), commit=True)

    @precondition(lambda self: bool(self.reservations) or bool(self.denied))
    @rule(data=st.data())
    def release(self, data: st.DataObject) -> None:
        self._settle(self._target(data), commit=False)

    def _settle(self, purchase_id: uuid.UUID, *, commit: bool) -> None:
        operation = commit_reservation if commit else release_reservation
        with SqlUnitOfWork(self.engine) as uow:
            result = operation(uow, self.tenant_id, purchase_id, self.now())
            uow.commit()
        model = self.reservations.get(purchase_id)
        if model is None:
            assert result.outcome is SettleOutcome.NOT_FOUND
            assert result.reservation is None
            self.seen["not_found"] += 1
            return
        assert result.reservation is not None
        if model.status is not ReservationStatus.HELD:
            assert result.outcome is SettleOutcome.NOT_HELD
            assert result.reservation.status is model.status
            self.seen[f"not_held_after_{model.status.value}"] += 1
            return
        assert result.outcome is SettleOutcome.TRANSITIONED
        if self.now() >= model.expires_at:
            self.seen["settled_after_expires_at"] += 1
        bucket = self.buckets[model.period]
        bucket.reserved -= model.amount
        if commit:
            bucket.committed += model.amount
            model.status = ReservationStatus.COMMITTED
        else:
            model.status = ReservationStatus.RELEASED
        assert result.reservation.status is model.status
        self.seen[model.status.value] += 1

    @rule()
    def expire(self) -> None:
        now = self.now()
        result = expire_reservations(
            self.store, self.clock, UuidV7Generator(), correlation_id="qa-m3-08-janitor"
        )
        # Request-driven (ADR-109): every open, due request is a candidate and expires; only a
        # still-HELD hold expires with it and moves the counter (§18.9 E2).
        due = [
            m
            for m in self.reservations.values()
            if m.request_status in OPEN_REQUEST and m.expires_at <= now
        ]
        assert (result.expired, result.skipped, result.busy, result.failed) == (
            len(due),
            0,
            0,
            0,
        )
        for model in due:
            model.request_status = "EXPIRED"
            if model.status is ReservationStatus.HELD:
                model.status = ReservationStatus.EXPIRED
                self.buckets[model.period].reserved -= model.amount
                self.seen["EXPIRED"] += 1
            else:
                self.seen[f"request_expired_over_{model.status.value}"] += 1

    @rule()
    def advance_past_ttl_and_expire(self) -> None:
        # The janitor's normal situation: a tick after reservations fell due.
        self.clock.current += timedelta(seconds=TTL_SECONDS)
        self.expire()

    @rule(seconds=STEPS)
    def advance(self, seconds: int) -> None:
        self.clock.current += timedelta(seconds=seconds)

    @rule(limit=LIMITS)
    def change_limit(self, limit: int) -> None:
        # F-59: buckets are not rewritten; only later requests see the new limit.
        today = self.buckets.get(self.now().date())
        if today is not None and limit < today.reserved + today.committed:
            self.seen["limit_lowered_below_usage"] += 1
        self.put_policy(limit)

    @precondition(lambda self: self.usage_today() > min(LIMIT_VALUES))
    @rule(data=st.data())
    def lower_limit_below_usage(self, data: st.DataObject) -> None:
        # F-59, targeted. Reaching "below today's usage" through change_limit alone is luck, and
        # the luck moves with unrelated code: Hypothesis seeds draws with literals it mines from
        # the project's modules, so a derandomized run shifted when M8 added settings and
        # tables. This rule makes the path part of the machine rather than of the seed.
        usage = self.usage_today()
        self.change_limit(data.draw(st.sampled_from([v for v in LIMIT_VALUES if v < usage])))

    # ---- invariants -----------------------------------------------------------------------

    @invariant()
    def database_equals_model(self) -> None:
        rows = self.db.execute(
            "SELECT budget_period, limit_minor, reserved_minor, committed_minor"
            " FROM agentpay.budget_buckets WHERE tenant_id = %s AND currency = 'INR'",
            (self.tenant_id,),
        ).fetchall()
        for _, limit, reserved, committed in rows:
            assert reserved >= 0 and committed >= 0  # BR-2
            assert reserved + committed <= limit  # BR-1 against the bucket's own limit
        actual = {
            period: (limit, reserved, committed) for period, limit, reserved, committed in rows
        }
        assert actual == {
            period: (b.limit, b.reserved, b.committed) for period, b in self.buckets.items()
        }
        for bucket in self.buckets.values():
            assert bucket.reserved >= 0 and bucket.committed >= 0
        stored: dict[uuid.UUID, str] = dict(
            self.db.execute(
                "SELECT purchase_request_id, status FROM agentpay.spending_reservations"
                " WHERE tenant_id = %s",
                (self.tenant_id,),
            ).fetchall()
        )
        # Every reservation, terminal ones included: a terminal status never changes (BR-6).
        assert stored == {pid: m.status.value for pid, m in self.reservations.items()}
        purchases = self.db.execute(
            "SELECT count(*) FROM agentpay.purchase_requests WHERE tenant_id = %s",
            (self.tenant_id,),
        ).fetchone()
        assert purchases == (len(self.sent),)
        # Every request's status too: an expired or denied one never reopens.
        requests: dict[uuid.UUID, str] = dict(
            self.db.execute(
                "SELECT id, status FROM agentpay.purchase_requests WHERE tenant_id = %s",
                (self.tenant_id,),
            ).fetchall()
        )
        assert requests == {pid: m.request_status for pid, m in self.reservations.items()} | {
            pid: "DENIED" for pid in self.denied
        }

    @invariant()
    def reconciled(self) -> None:
        with self.engine.connect() as connection:
            assert bucket_discrepancies(connection, tenant_id=self.tenant_id) == []
            assert decision_discrepancies(connection, since=START, tenant_id=self.tenant_id) == []

    def teardown(self) -> None:
        # Leave nothing HELD for other files' janitor passes.
        for purchase_id, model in self.reservations.items():
            if model.status is ReservationStatus.HELD:
                with SqlUnitOfWork(self.engine) as uow:
                    release_reservation(
                        uow, self.tenant_id, purchase_id, self.now() + timedelta(days=1)
                    )
                    uow.commit()


@pytest.fixture
def client(settings: Settings, engine: sa.Engine) -> Iterator[TestClient]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as c:
        yield c


def test_m3_08_random_reserve_settle_expire_and_limit_changes_keep_the_budget_invariants(
    client: TestClient, engine: sa.Engine, app: psycopg.Connection
) -> None:
    BudgetMachine.client = client
    BudgetMachine.db = app
    BudgetMachine.engine = engine
    BudgetMachine.seen = Counter()
    run_state_machine_as_test(BudgetMachine, settings=PROPERTY_SETTINGS)

    # A run that never reached a path proved nothing about it.
    required = {
        "AUTHORIZE", "REQUIRE_HUMAN_APPROVAL", "policy_deny", "daily_limit_exceeded",
        "second_utc_day", "replay", "not_found", "COMMITTED", "RELEASED", "EXPIRED",
        "settled_after_expires_at", "not_held_after_COMMITTED", "not_held_after_RELEASED",
        "not_held_after_EXPIRED", "limit_lowered_below_usage", "denied_by_lowered_policy_limit",
        "request_expired_over_COMMITTED", "request_expired_over_RELEASED",
    }  # fmt: skip
    missing = {name for name in required if BudgetMachine.seen[name] == 0}
    assert not missing, (missing, BudgetMachine.seen)
    print(f"M3-08 coverage: {dict(sorted(BudgetMachine.seen.items()))}")
