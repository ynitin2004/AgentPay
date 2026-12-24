"""The expiry janitor's hold handling against real PostgreSQL as ``agentpay_app`` (DATA_MODEL
§17.8, §18.9; ADR-109).

The M3 cases kept on the M4 request-driven janitor: F-55 (expiry racing a settle), F-56 (an
abandoned hold expires, counters released once, ``reservation.expired`` audit with actor
``system``) and F-57 (a busy bucket rolls back only that request, which the next pass expires;
ADR-098 extends this to any database error). Every hold here hangs on an ``APPROVED`` request
with the same deadline (AP-9), so each due hold is reached through its request, which expires
with it. ``tests/integration/test_request_expiry.py`` covers the request side.

Rows are committed, because the janitor opens its own connection and transaction per request.
Every test uses the same fixed ``NOW`` as its clock and its own tenant and agent, and gives rows
it must not expire ``expires_at > NOW``; assertions look only at the test's own rows, because a
pass expires every due row in the database.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.application.expire_purchase_requests import (
    ExpiryCandidate,
    ExpiryResult,
    expire_purchase_requests,
)
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.ids import UuidV7Generator

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
CREATED = NOW - timedelta(hours=2)
DUE = NOW - timedelta(hours=1)
NOT_DUE = NOW + timedelta(microseconds=1)
TODAY = date(2026, 12, 18)
LIMIT = 100_000


class FixedClock:
    def now(self) -> datetime:
        return NOW


def _insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    columns = list(row)
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
        ),
        dict(row),
    )


@dataclass
class Agent:
    """A committed tenant and agent with an INR policy version, for reservations to hang on."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    version_id: uuid.UUID

    def bucket(
        self, *, reserved: int, committed: int = 0, created_at: datetime = CREATED
    ) -> uuid.UUID:
        bucket_id = uuid.uuid4()
        with self.conn.transaction():
            _insert(self.conn, "budget_buckets", {
                "id": bucket_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                "currency": "INR", "budget_period": created_at.date(), "limit_minor": LIMIT,
                "reserved_minor": reserved, "committed_minor": committed,
                "created_at": created_at, "updated_at": created_at})  # fmt: skip
        return bucket_id

    def reservation(
        self,
        amount: int,
        *,
        expires_at: datetime = DUE,
        status: str = "HELD",
        created_at: datetime = CREATED,
    ) -> uuid.UUID:
        """A purchase and its reservation; the bucket for ``created_at``'s day must exist. A
        reservation is born ``HELD`` (ADR-097): a settled one is closed at ``expires_at``."""
        purchase_id, reservation_id = uuid.uuid4(), uuid.uuid4()
        with self.conn.transaction():
            _insert(self.conn, "purchase_requests", {
                "id": purchase_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                "merchant_id": "acme", "amount_minor": amount, "currency": "INR",
                "purpose": "Buy a cloud credit pack", "description": None,
                "status": "APPROVED", "decision": "AUTHORIZE",
                "reason_codes": ["WITHIN_POLICY"], "policy_version_id": self.version_id,
                "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x03" * 32,
                "created_at": created_at, "updated_at": created_at,
                # From 69a91957fb9a the request carries its reservation's deadline.
                "expires_at": expires_at})  # fmt: skip
            _insert(self.conn, "spending_reservations", {
                "id": reservation_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                "purchase_request_id": purchase_id, "currency": "INR",
                "budget_period": created_at.date(), "amount_minor": amount, "status": "HELD",
                "expires_at": expires_at, "created_at": created_at,
                "closed_at": None})  # fmt: skip
            if status != "HELD":
                self.conn.execute(
                    "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
                    " WHERE id = %s",
                    (status, expires_at, reservation_id),
                )
        return reservation_id

    def purchase_of(self, reservation_id: uuid.UUID) -> uuid.UUID:
        row = self.conn.execute(
            "SELECT purchase_request_id FROM agentpay.spending_reservations WHERE id = %s",
            (reservation_id,),
        ).fetchone()
        assert row is not None
        return uuid.UUID(str(row[0]))

    def request_status(self, reservation_id: uuid.UUID) -> str:
        """The status of the purchase request that ``reservation_id`` belongs to."""
        row = self.conn.execute(
            "SELECT status FROM agentpay.purchase_requests WHERE id = %s",
            (self.purchase_of(reservation_id),),
        ).fetchone()
        assert row is not None
        return str(row[0])

    def request_audit_rows(self) -> list[tuple[Any, ...]]:
        return self.conn.execute(
            "SELECT actor_type, resource_id, metadata FROM agentpay.audit_events"
            " WHERE tenant_id = %s AND action = 'purchase_request.expired'"
            " ORDER BY created_at, id",
            (self.tenant_id,),
        ).fetchall()

    def reservation_row(self, reservation_id: uuid.UUID) -> tuple[str, datetime | None]:
        row = self.conn.execute(
            "SELECT status, closed_at FROM agentpay.spending_reservations WHERE id = %s",
            (reservation_id,),
        ).fetchone()
        assert row is not None
        return row[0], row[1]

    def counters(self, period: date = TODAY) -> tuple[int, int]:
        row = self.conn.execute(
            "SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets"
            " WHERE tenant_id = %s AND agent_id = %s AND currency = 'INR'"
            " AND budget_period = %s",
            (self.tenant_id, self.agent_id, period),
        ).fetchone()
        assert row is not None
        assert row[0] >= 0 and row[1] >= 0  # BR-2, whatever else the test checks
        return row[0], row[1]

    def audit_rows(self) -> list[tuple[Any, ...]]:
        return self.conn.execute(
            "SELECT actor_type, actor_id, action, resource_type, resource_id, created_at,"
            " metadata FROM agentpay.audit_events"
            " WHERE tenant_id = %s AND action = 'reservation.expired' ORDER BY created_at, id",
            (self.tenant_id,),
        ).fetchall()


def settle(conn: psycopg.Connection, agent: Agent, reservation_id: uuid.UUID, to: str) -> None:
    """What commit_reservation / release_reservation does (§17.6), in ``conn``'s current
    transaction. Asserts the transition won."""
    row = conn.execute(
        "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
        " WHERE tenant_id = %s AND id = %s AND status = 'HELD'"
        " RETURNING amount_minor, budget_period",
        (to, NOW, agent.tenant_id, reservation_id),
    ).fetchone()
    assert row is not None
    amount, period = row
    conn.execute(
        "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - %s,"
        " committed_minor = committed_minor + %s, updated_at = GREATEST(updated_at, %s)"
        " WHERE tenant_id = %s AND agent_id = %s AND currency = 'INR' AND budget_period = %s",
        (amount, amount if to == "COMMITTED" else 0, NOW, agent.tenant_id, agent.agent_id, period),
    )


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def store(engine: sa.Engine) -> SqlPurchaseRequestExpiryStore:
    return SqlPurchaseRequestExpiryStore(engine)


@pytest.fixture
def agent(app: psycopg.Connection) -> Agent:
    return _make_agent(app)


def _make_agent(app: psycopg.Connection) -> Agent:
    tenant_id, agent_id, principal_id, policy_id, version_id = (uuid.uuid4() for _ in range(5))
    earliest = NOW - timedelta(days=2)
    with app.transaction():
        _insert(app, "tenants", {"id": tenant_id, "name": f"expiry-{tenant_id.hex[:12]}",
                                 "status": "ACTIVE", "created_at": earliest})  # fmt: skip
        _insert(app, "agents", {"id": agent_id, "tenant_id": tenant_id,
                                "name": f"expiry-{agent_id.hex[:12]}", "status": "ACTIVE",
                                "created_at": earliest, "updated_at": earliest,
                                "revoked_at": None})  # fmt: skip
        _insert(app, "human_principals", {"id": principal_id,
                                          "issuer": "https://issuer.example.test",
                                          "subject": f"admin-{principal_id.hex[:12]}",
                                          "created_at": earliest,
                                          "updated_at": earliest})  # fmt: skip
        _insert(app, "spending_policies", {"id": policy_id, "tenant_id": tenant_id,
                                           "agent_id": agent_id, "current_version": 1,
                                           "created_at": earliest,
                                           "updated_at": earliest})  # fmt: skip
        _insert(app, "policy_versions", {"id": version_id, "tenant_id": tenant_id,
                                         "agent_id": agent_id, "policy_id": policy_id,
                                         "version": 1, "allowed_merchants": ["acme"],
                                         "blocked_merchants": [], "valid_until": None,
                                         "content_hash": b"\x02" * 32,
                                         "created_by": principal_id, "effective_at": earliest,
                                         "created_at": earliest})  # fmt: skip
        _insert(app, "policy_limits", {"tenant_id": tenant_id, "policy_version_id": version_id,
                                       "currency": "INR", "per_transaction_max_minor": 50_000,
                                       "approval_threshold_minor": 20_000,
                                       "daily_limit_minor": LIMIT})  # fmt: skip
    return Agent(conn=app, tenant_id=tenant_id, agent_id=agent_id, version_id=version_id)


def run_pass(store: Any) -> ExpiryResult:
    return expire_purchase_requests(
        store, FixedClock(), UuidV7Generator(), correlation_id="janitor-test-pass"
    )


# ---- F-56: due HELD rows expire, counters move once ----------------------------------------


def test_a_due_held_reservation_expires_and_releases_its_amount_once(
    store: SqlPurchaseRequestExpiryStore, agent: Agent
) -> None:
    agent.bucket(reserved=1_500, committed=2_000)
    # The committed 2 000 is a real COMMITTED reservation, so the bucket reconciles (§17.9 (a))
    # for any later unscoped check in the same process.
    committed = agent.reservation(2_000, status="COMMITTED", expires_at=DUE)
    due = agent.reservation(1_000, expires_at=DUE)
    not_due = agent.reservation(500, expires_at=NOT_DUE)

    first = run_pass(store)

    assert first.expired >= 1
    assert agent.reservation_row(due) == ("EXPIRED", NOW)
    assert agent.request_status(due) == "EXPIRED"
    assert agent.reservation_row(not_due) == ("HELD", None)
    assert agent.request_status(not_due) == "APPROVED"
    # Its request was due too and expires alone; a settled hold is never moved again.
    assert agent.reservation_row(committed) == ("COMMITTED", DUE)
    assert agent.counters() == (500, 2_000)  # committed untouched: expiry is not a commit
    updated_at = agent.conn.execute(
        "SELECT updated_at FROM agentpay.budget_buckets WHERE tenant_id = %s",
        (agent.tenant_id,),
    ).fetchone()
    assert updated_at == (NOW,)

    run_pass(store)  # a second pass finds nothing of ours to do

    assert agent.counters() == (500, 2_000)
    assert len(agent.audit_rows()) == 1
    assert len(agent.request_audit_rows()) == 2  # the due hold's request and the committed one's
    # Release the not-due hold as a settle would: a HELD row due at NOW + 1 µs would otherwise
    # be expired by a later module's pass at that instant and change its exact counts.
    with agent.conn.transaction():
        settle(agent.conn, agent, not_due, "RELEASED")
    assert agent.counters() == (0, 2_000)


def test_expiry_writes_a_reservation_expired_audit_row_with_actor_system(
    store: SqlPurchaseRequestExpiryStore, agent: Agent
) -> None:
    agent.bucket(reserved=2_500)
    due = agent.reservation(2_500)
    found = agent.conn.execute(
        "SELECT purchase_request_id FROM agentpay.spending_reservations WHERE id = %s", (due,)
    ).fetchone()
    assert found is not None
    purchase_id = found[0]

    run_pass(store)

    assert agent.audit_rows() == [
        (
            "system",
            None,
            "reservation.expired",
            "spending_reservation",
            due,
            NOW,
            {
                "purchase_request_id": str(purchase_id),
                "agent_id": str(agent.agent_id),
                "amount_minor": 2_500,
                "currency": "INR",
                "budget_period": "2026-12-18",
            },
        )
    ]


def test_expires_at_equal_to_now_is_due(store: SqlPurchaseRequestExpiryStore, agent: Agent) -> None:
    agent.bucket(reserved=700)
    at_now = agent.reservation(700, expires_at=NOW)

    run_pass(store)

    assert agent.reservation_row(at_now) == ("EXPIRED", NOW)
    assert agent.request_status(at_now) == "EXPIRED"
    assert agent.counters() == (0, 0)


@pytest.mark.parametrize("status", ["COMMITTED", "RELEASED", "EXPIRED"])
def test_a_settled_reservation_is_never_touched_and_its_due_request_expires_alone(
    store: SqlPurchaseRequestExpiryStore, agent: Agent, status: str
) -> None:
    agent.bucket(reserved=0, committed=1_000 if status == "COMMITTED" else 0)
    settled = agent.reservation(1_000, status=status, expires_at=DUE)

    run_pass(store)

    assert agent.reservation_row(settled) == (status, DUE)
    assert agent.counters() == (0, 1_000 if status == "COMMITTED" else 0)
    assert agent.audit_rows() == []
    assert agent.request_status(settled) == "EXPIRED"
    [(actor, resource, metadata)] = agent.request_audit_rows()
    assert (actor, resource) == ("system", agent.purchase_of(settled))
    assert metadata["reservation_status"] == status


def test_expiry_on_the_next_day_changes_the_reservations_own_day_bucket(
    store: SqlPurchaseRequestExpiryStore, agent: Agent
) -> None:
    # Made at 23:00 on D-1, expired by a janitor running on D (§17.10, F-58).
    yesterday = datetime(2026, 12, 17, 23, 0, tzinfo=UTC)
    agent.bucket(reserved=900, created_at=yesterday)
    agent.bucket(reserved=0)
    old = agent.reservation(900, created_at=yesterday, expires_at=yesterday + timedelta(hours=1))

    run_pass(store)

    assert agent.reservation_row(old)[0] == "EXPIRED"
    assert agent.counters(yesterday.date()) == (0, 0)
    assert agent.counters(TODAY) == (0, 0)


# ---- F-55: expiry racing a settle --------------------------------------------------------


class SettlingStore:
    """Delegates to the SQL store, settling one reservation in another committed transaction
    between the candidate read and the first expiry transaction. The settle takes no request
    lock (the M3 shape); M5's callers lock the request first (§18.12)."""

    def __init__(
        self,
        inner: SqlPurchaseRequestExpiryStore,
        postgres: PostgresInstance,
        agent: Agent,
        reservation_id: uuid.UUID,
        to: str,
    ) -> None:
        self._inner = inner
        self._postgres = postgres
        self._agent = agent
        self._reservation_id = reservation_id
        self._to = to
        self.transaction = inner.transaction

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        batch = self._inner.due_candidates(now, limit, after)
        if after is None:
            purchase = self._agent.purchase_of(self._reservation_id)
            assert purchase in {c.purchase_request_id for c in batch}
            with self._postgres.connect_app() as other, other.transaction():
                settle(other, self._agent, self._reservation_id, self._to)
        return batch


@pytest.mark.parametrize("winner", ["COMMITTED", "RELEASED"])
def test_a_settle_between_selection_and_update_wins_and_counters_stay_correct(
    store: SqlPurchaseRequestExpiryStore,
    postgres: PostgresInstance,
    agent: Agent,
    winner: str,
) -> None:
    agent.bucket(reserved=1_500)
    raced = agent.reservation(1_000)
    other = agent.reservation(500)

    result = run_pass(SettlingStore(store, postgres, agent, raced, winner))

    # The settled hold's request is still open and due, so it expires alone (E2 finds the hold
    # settled and changes no counter).
    assert result.expired >= 2
    assert agent.reservation_row(raced) == (winner, NOW)
    assert agent.request_status(raced) == "EXPIRED"
    assert agent.reservation_row(other) == ("EXPIRED", NOW)
    assert agent.counters() == (0, 1_000 if winner == "COMMITTED" else 0)
    assert [row[4] for row in agent.audit_rows()] == [other]
    by_request = {row[1]: row[2] for row in agent.request_audit_rows()}
    assert by_request[agent.purchase_of(raced)]["reservation_status"] == winner
    assert by_request[agent.purchase_of(other)]["reservation_status"] == "EXPIRED"


def _wait_for_lock_waiter(postgres: PostgresInstance, timeout: float = 1.5) -> None:
    deadline = time.monotonic() + timeout
    with postgres.connect_app() as probe:
        while time.monotonic() < deadline:
            row = probe.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE state = 'active'"
                " AND wait_event_type = 'Lock' AND query LIKE '%%spending_reservations%%'"
            ).fetchone()
            if row is not None and row[0] > 0:
                return
            time.sleep(0.02)
    raise AssertionError("the janitor never waited on the settle's row lock")


def test_a_settle_holding_the_row_makes_expiry_wait_recheck_and_change_no_counter(
    store: SqlPurchaseRequestExpiryStore, postgres: PostgresInstance, agent: Agent
) -> None:
    # READ COMMITTED re-check (§17.6): the janitor's E2 UPDATE blocks on the settle's row lock,
    # then sees status = 'RELEASED' on the new row version and matches 0 rows; the request,
    # which the settle did not lock, expires alone.
    agent.bucket(reserved=1_000)
    raced = agent.reservation(1_000)
    results: list[ExpiryResult] = []

    with postgres.connect_app() as other:
        with other.transaction():
            settle(other, agent, raced, "RELEASED")
            janitor = threading.Thread(target=lambda: results.append(run_pass(store)))
            janitor.start()
            _wait_for_lock_waiter(postgres)
        janitor.join(timeout=10)

    assert not janitor.is_alive()
    assert results and results[0].expired >= 1
    assert agent.reservation_row(raced) == ("RELEASED", NOW)
    assert agent.request_status(raced) == "EXPIRED"
    assert agent.counters() == (0, 0)
    assert agent.audit_rows() == []
    [(_, _, metadata)] = agent.request_audit_rows()
    assert metadata["reservation_status"] == "RELEASED"


# ---- F-57: a busy bucket -----------------------------------------------------------------


def test_busy_bucket_is_retried(
    store: SqlPurchaseRequestExpiryStore, postgres: PostgresInstance, agent: Agent
) -> None:
    bucket_id = agent.bucket(reserved=1_000)
    due = agent.reservation(1_000)

    with postgres.connect_app() as holder, holder.transaction(force_rollback=True):
        # A create transaction holding the bucket (§17.5 step 5b) past the 2 s lock timeout.
        holder.execute(
            "SELECT id FROM agentpay.budget_buckets WHERE id = %s FOR UPDATE", (bucket_id,)
        )
        busy = run_pass(store)

    assert busy.busy >= 1
    assert agent.reservation_row(due) == ("HELD", None)
    assert agent.request_status(due) == "APPROVED"  # E1 rolled back with the rest
    assert agent.counters() == (1_000, 0)
    assert agent.audit_rows() == []
    assert agent.request_audit_rows() == []

    retried = run_pass(store)

    assert retried.expired >= 1
    assert agent.reservation_row(due) == ("EXPIRED", NOW)
    assert agent.request_status(due) == "EXPIRED"
    assert agent.counters() == (0, 0)
    assert len(agent.audit_rows()) == 1


# ---- ADR-098: any other database error costs only that request -----------------------------


def test_a_database_error_on_one_reservation_is_counted_failed_and_logged_with_its_sqlstate(
    store: SqlPurchaseRequestExpiryStore,
    agent: Agent,
    app: psycopg.Connection,
    caplog: pytest.LogCaptureFixture,
) -> None:
    agent.bucket(reserved=1_000)
    poisoned = agent.reservation(1_000, expires_at=DUE - timedelta(minutes=1))
    healthy_agent = _make_agent(app)  # another tenant
    healthy_agent.bucket(reserved=400)
    healthy = healthy_agent.reservation(400, expires_at=DUE)
    # Out-of-band corruption: releasing 1 000 would drive reserved_minor negative (23514).
    with app.transaction():
        app.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = 100 WHERE tenant_id = %s",
            (agent.tenant_id,),
        )
    try:
        with caplog.at_level(logging.ERROR, logger="agentpay.application.expire_purchase_requests"):
            result = run_pass(store)

        assert result.failed >= 1
        assert agent.reservation_row(poisoned) == ("HELD", None)
        assert agent.request_status(poisoned) == "APPROVED"
        assert agent.counters() == (100, 0)
        assert agent.audit_rows() == []
        assert agent.request_audit_rows() == []
        assert healthy_agent.reservation_row(healthy) == ("EXPIRED", NOW)
        assert healthy_agent.request_status(healthy) == "EXPIRED"
        assert healthy_agent.counters() == (0, 0)
        mine = [
            r for r in caplog.records
            if r.getMessage() == "expiry_janitor.expiry_failed"
            and r.__dict__["purchase_request_id"] == str(agent.purchase_of(poisoned))
        ]  # fmt: skip
        assert [(r.levelno, r.__dict__["sqlstate"]) for r in mine] == [(logging.ERROR, "23514")]
    finally:
        with app.transaction():
            app.execute(
                "UPDATE agentpay.budget_buckets SET reserved_minor = 1000 WHERE tenant_id = %s",
                (agent.tenant_id,),
            )
        run_pass(store)
    assert agent.reservation_row(poisoned) == ("EXPIRED", NOW)
    assert agent.request_status(poisoned) == "EXPIRED"
    assert agent.counters() == (0, 0)
