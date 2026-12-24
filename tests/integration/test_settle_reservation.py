"""``commit_reservation`` / ``release_reservation`` against PostgreSQL, as ``agentpay_app``
(task M3-05b; DATA_MODEL §17.6, §17.7, §17.10, §17.13; ADR-095 (2), (6); ADR-097; F-54).

Fixture rows (tenant, agent, policy, purchases, buckets, ``HELD`` reservations) are inserted and
committed as the migration role, each test in its own tenant. Every settle runs through
``SqlUnitOfWork`` on the application engine, and every outcome is read back from the database.
Each test ends by checking that each bucket's counters equal the sums of its reservations
(BR-7) and are not negative (BR-2).
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from sqlalchemy.exc import IntegrityError

from agentpay.application.settle_reservation import (
    SettleResult,
    commit_reservation,
    release_reservation,
)
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.domain.reservation import ReservationStatus, SettleOutcome
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

Settle = Callable[[UnitOfWork, uuid.UUID, uuid.UUID, datetime], SettleResult]

DAY = date(2026, 12, 18)
CREATED = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TTL = timedelta(hours=1)
LIMIT = 100_000

BOTH = pytest.mark.parametrize(
    "operation", [commit_reservation, release_reservation], ids=["commit", "release"]
)


def _insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in row),
            sql.SQL(", ").join(sql.Placeholder(c) for c in row),
        ),
        dict(row),
    )


@dataclass
class Ledger:
    """One tenant and agent with an INR policy; buckets and HELD reservations are added on
    demand, each with the counter increment it implies (as §17.5 step 6a does)."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID = field(default_factory=uuid.uuid4)
    agent_id: uuid.UUID = field(default_factory=uuid.uuid4)
    version_id: uuid.UUID = field(default_factory=uuid.uuid4)

    def __post_init__(self) -> None:
        principal_id, policy_id = uuid.uuid4(), uuid.uuid4()
        suffix = uuid.uuid4().hex[:12]
        with self.conn.transaction():
            _insert(self.conn, "tenants", {"id": self.tenant_id, "name": f"settle-{suffix}",
                                           "status": "ACTIVE", "created_at": CREATED})  # fmt: skip
            _insert(self.conn, "agents", {"id": self.agent_id, "tenant_id": self.tenant_id,
                                          "name": f"agent-{suffix}", "status": "ACTIVE",
                                          "created_at": CREATED, "updated_at": CREATED,
                                          "revoked_at": None})  # fmt: skip
            _insert(self.conn, "human_principals", {"id": principal_id,
                                                    "issuer": "https://issuer.example.test",
                                                    "subject": f"admin-{suffix}",
                                                    "created_at": CREATED,
                                                    "updated_at": CREATED})  # fmt: skip
            _insert(self.conn, "spending_policies", {"id": policy_id, "tenant_id": self.tenant_id,
                                                     "agent_id": self.agent_id,
                                                     "current_version": 1, "created_at": CREATED,
                                                     "updated_at": CREATED})  # fmt: skip
            _insert(self.conn, "policy_versions", {"id": self.version_id,
                                                   "tenant_id": self.tenant_id,
                                                   "agent_id": self.agent_id,
                                                   "policy_id": policy_id, "version": 1,
                                                   "allowed_merchants": ["acme"],
                                                   "blocked_merchants": [], "valid_until": None,
                                                   "content_hash": b"\x02" * 32,
                                                   "created_by": principal_id,
                                                   "effective_at": CREATED,
                                                   "created_at": CREATED})  # fmt: skip
            _insert(self.conn, "policy_limits", {"tenant_id": self.tenant_id,
                                                 "policy_version_id": self.version_id,
                                                 "currency": "INR",
                                                 "per_transaction_max_minor": 50_000,
                                                 "approval_threshold_minor": 20_000,
                                                 "daily_limit_minor": LIMIT})  # fmt: skip

    def bucket(self, period: date = DAY) -> None:
        created = datetime.combine(period, CREATED.timetz())
        _insert(self.conn, "budget_buckets", {"id": uuid.uuid4(), "tenant_id": self.tenant_id,
                                              "agent_id": self.agent_id, "currency": "INR",
                                              "budget_period": period, "limit_minor": LIMIT,
                                              "reserved_minor": 0, "committed_minor": 0,
                                              "created_at": created,
                                              "updated_at": created})  # fmt: skip

    def hold(self, amount_minor: int, period: date = DAY) -> uuid.UUID:
        """A purchase and its HELD reservation in ``period``'s bucket; the purchase ID."""
        created = datetime.combine(period, CREATED.timetz())
        purchase_id = uuid.uuid4()
        with self.conn.transaction():
            _insert(self.conn, "purchase_requests", {"id": purchase_id,
                                                     "tenant_id": self.tenant_id,
                                                     "agent_id": self.agent_id,
                                                     "merchant_id": "acme",
                                                     "amount_minor": amount_minor,
                                                     "currency": "INR",
                                                     "purpose": "Buy a cloud credit pack",
                                                     "description": None, "status": "APPROVED",
                                                     "decision": "AUTHORIZE",
                                                     "reason_codes": ["WITHIN_POLICY"],
                                                     "policy_version_id": self.version_id,
                                                     "policy_snapshot": Jsonb({"limits": []}),
                                                     "request_hash": b"\x03" * 32,
                                                     "created_at": created,
                                                     "updated_at": created,
                                                     # 69a91957fb9a: the reservation's.
                                                     "expires_at": created + TTL})  # fmt: skip
            self.conn.execute(
                "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor + %s"
                " WHERE tenant_id = %s AND agent_id = %s AND currency = 'INR'"
                " AND budget_period = %s",
                (amount_minor, self.tenant_id, self.agent_id, period),
            )
            _insert(self.conn, "spending_reservations", {"id": uuid.uuid4(),
                                                         "tenant_id": self.tenant_id,
                                                         "agent_id": self.agent_id,
                                                         "purchase_request_id": purchase_id,
                                                         "currency": "INR",
                                                         "budget_period": period,
                                                         "amount_minor": amount_minor,
                                                         "status": "HELD",
                                                         "expires_at": created + TTL,
                                                         "created_at": created,
                                                         "closed_at": None})  # fmt: skip
        return purchase_id

    def counters(self, period: date = DAY) -> tuple[int, int]:
        row = self.conn.execute(
            "SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets"
            " WHERE tenant_id = %s AND agent_id = %s AND currency = 'INR' AND budget_period = %s",
            (self.tenant_id, self.agent_id, period),
        ).fetchone()
        assert row is not None
        return int(row[0]), int(row[1])

    def bucket_row(self, period: date = DAY) -> dict[str, Any]:
        with self.conn.cursor(row_factory=dict_row) as cursor:
            row = cursor.execute(
                "SELECT *, xmin::text AS tx FROM agentpay.budget_buckets"
                " WHERE tenant_id = %s AND budget_period = %s",
                (self.tenant_id, period),
            ).fetchone()
        assert row is not None
        return row

    def reservation(self, purchase_id: uuid.UUID) -> dict[str, Any]:
        with self.conn.cursor(row_factory=dict_row) as cursor:
            row = cursor.execute(
                "SELECT *, xmin::text AS tx FROM agentpay.spending_reservations"
                " WHERE tenant_id = %s AND purchase_request_id = %s",
                (self.tenant_id, purchase_id),
            ).fetchone()
        assert row is not None
        return row

    def assert_reconciled(self) -> None:
        """BR-2 and BR-7 for every bucket of this tenant (DATA_MODEL §17.9 (a), scoped)."""
        rows = self.conn.execute(
            """
            SELECT b.budget_period, b.reserved_minor, b.committed_minor,
                   COALESCE(sum(r.amount_minor) FILTER (WHERE r.status = 'HELD'), 0),
                   COALESCE(sum(r.amount_minor) FILTER (WHERE r.status = 'COMMITTED'), 0)
              FROM agentpay.budget_buckets b
              LEFT JOIN agentpay.spending_reservations r
                USING (tenant_id, agent_id, currency, budget_period)
             WHERE b.tenant_id = %s
             GROUP BY b.budget_period, b.reserved_minor, b.committed_minor
            """,
            (self.tenant_id,),
        ).fetchall()
        assert rows
        for period, reserved, committed, held_sum, committed_sum in rows:
            assert reserved >= 0 and committed >= 0, period
            assert (reserved, committed) == (held_sum, committed_sum), period


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def ledger(migrator: psycopg.Connection) -> Ledger:
    ledger = Ledger(migrator)
    ledger.bucket()
    return ledger


def settle(
    engine: sa.Engine,
    operation: Settle,
    ledger: Ledger,
    purchase_id: uuid.UUID,
    now: datetime,
    tenant_id: uuid.UUID | None = None,
) -> SettleResult:
    with SqlUnitOfWork(engine) as uow:
        result = operation(uow, tenant_id or ledger.tenant_id, purchase_id, now)
        uow.commit()
    return result


# ---- each transition exactly once ------------------------------------------------------------


def test_commit_moves_the_amount_from_reserved_to_committed(
    engine: sa.Engine, ledger: Ledger
) -> None:
    purchase_id = ledger.hold(1_500)
    other = ledger.hold(700)
    now = CREATED + timedelta(minutes=5)

    result = settle(engine, commit_reservation, ledger, purchase_id, now)

    assert result.outcome is SettleOutcome.TRANSITIONED
    stored = ledger.reservation(purchase_id)
    assert (stored["status"], stored["closed_at"]) == ("COMMITTED", now)
    assert result.reservation is not None
    assert (result.reservation.id, result.reservation.status, result.reservation.closed_at) == (
        stored["id"],
        ReservationStatus.COMMITTED,
        now,
    )
    assert ledger.reservation(other)["status"] == "HELD"
    assert ledger.counters() == (700, 1_500)
    assert ledger.bucket_row()["updated_at"] == now
    ledger.assert_reconciled()


def test_release_subtracts_the_amount_from_reserved_only(engine: sa.Engine, ledger: Ledger) -> None:
    committed = ledger.hold(4_000)
    settle(engine, commit_reservation, ledger, committed, CREATED + timedelta(minutes=1))
    purchase_id = ledger.hold(1_500)
    ledger.hold(700)
    now = CREATED + timedelta(minutes=5)

    result = settle(engine, release_reservation, ledger, purchase_id, now)

    assert result.outcome is SettleOutcome.TRANSITIONED
    stored = ledger.reservation(purchase_id)
    assert (stored["status"], stored["closed_at"]) == ("RELEASED", now)
    assert ledger.counters() == (700, 4_000)
    ledger.assert_reconciled()


@pytest.mark.parametrize(
    ("first", "second", "final"),
    [
        (commit_reservation, commit_reservation, "COMMITTED"),
        (release_reservation, release_reservation, "RELEASED"),
        (commit_reservation, release_reservation, "COMMITTED"),
        (release_reservation, commit_reservation, "RELEASED"),
    ],
    ids=["commit-commit", "release-release", "commit-release", "release-commit"],
)
def test_a_second_settle_is_not_held_and_writes_nothing(
    engine: sa.Engine, ledger: Ledger, first: Settle, second: Settle, final: str
) -> None:
    # F-54, sequential: the loser updates 0 rows, so neither row gets a new version (xmin).
    purchase_id = ledger.hold(1_500)
    settle(engine, first, ledger, purchase_id, CREATED + timedelta(minutes=1))
    bucket_before = ledger.bucket_row()
    reservation_before = ledger.reservation(purchase_id)

    result = settle(engine, second, ledger, purchase_id, CREATED + timedelta(minutes=2))

    assert result.outcome is SettleOutcome.NOT_HELD
    assert result.reservation is not None
    assert result.reservation.status is ReservationStatus(final)
    assert result.reservation.closed_at == CREATED + timedelta(minutes=1)
    assert ledger.reservation(purchase_id) == reservation_before
    assert ledger.bucket_row() == bucket_before
    assert reservation_before["status"] == final
    ledger.assert_reconciled()


@BOTH
def test_an_expired_reservation_is_not_held(
    engine: sa.Engine, ledger: Ledger, migrator: psycopg.Connection, operation: Settle
) -> None:
    purchase_id = ledger.hold(1_500)
    expired_at = CREATED + TTL
    with migrator.transaction():  # what the janitor (M3-06) will do
        migrator.execute(
            "UPDATE agentpay.spending_reservations SET status = 'EXPIRED', closed_at = %s"
            " WHERE purchase_request_id = %s AND status = 'HELD'",
            (expired_at, purchase_id),
        )
        migrator.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - 1500"
            " WHERE tenant_id = %s",
            (ledger.tenant_id,),
        )
    bucket_before = ledger.bucket_row()

    result = settle(engine, operation, ledger, purchase_id, expired_at + timedelta(minutes=1))

    assert result.outcome is SettleOutcome.NOT_HELD
    assert result.reservation is not None
    assert result.reservation.status is ReservationStatus.EXPIRED
    assert ledger.bucket_row() == bucket_before
    ledger.assert_reconciled()


@pytest.mark.parametrize(
    ("operation", "status", "counters"),
    [
        (commit_reservation, "COMMITTED", (0, 1_500)),
        (release_reservation, "RELEASED", (0, 0)),
    ],
    ids=["commit", "release"],
)
def test_settle_after_expires_at_while_still_held_is_allowed(
    engine: sa.Engine,
    ledger: Ledger,
    operation: Settle,
    status: str,
    counters: tuple[int, int],
) -> None:
    # §17.6: the janitor has not run yet; a real success must still be counted.
    purchase_id = ledger.hold(1_500)

    result = settle(engine, operation, ledger, purchase_id, CREATED + TTL + timedelta(hours=3))

    assert result.outcome is SettleOutcome.TRANSITIONED
    assert ledger.reservation(purchase_id)["status"] == status
    assert ledger.counters() == counters
    ledger.assert_reconciled()


@BOTH
def test_an_unknown_purchase_is_not_found(
    engine: sa.Engine, ledger: Ledger, operation: Settle
) -> None:
    purchase_id = ledger.hold(1_500)
    bucket_before = ledger.bucket_row()

    result = settle(engine, operation, ledger, uuid.uuid4(), CREATED + timedelta(minutes=1))

    assert result == SettleResult(SettleOutcome.NOT_FOUND, None)
    assert ledger.bucket_row() == bucket_before
    assert ledger.reservation(purchase_id)["status"] == "HELD"


@BOTH
def test_another_tenant_cannot_settle_the_reservation(
    engine: sa.Engine, ledger: Ledger, migrator: psycopg.Connection, operation: Settle
) -> None:
    purchase_id = ledger.hold(1_500)
    intruder = Ledger(migrator)
    bucket_before = ledger.bucket_row()

    result = settle(
        engine,
        operation,
        ledger,
        purchase_id,
        CREATED + timedelta(minutes=1),
        tenant_id=intruder.tenant_id,
    )

    assert result == SettleResult(SettleOutcome.NOT_FOUND, None)
    assert ledger.reservation(purchase_id)["status"] == "HELD"
    assert ledger.bucket_row() == bucket_before


@BOTH
def test_settle_changes_the_bucket_of_the_reservations_own_period(
    engine: sa.Engine, ledger: Ledger, operation: Settle
) -> None:
    # §17.10, ADR-095 (6): a D reservation settled on D+1 changes D's bucket, not D+1's.
    next_day = DAY + timedelta(days=1)
    ledger.bucket(next_day)
    purchase_id = ledger.hold(1_500)
    ledger.hold(900, next_day)
    next_day_before = ledger.bucket_row(next_day)
    now = CREATED + timedelta(days=1, minutes=1)

    settle(engine, operation, ledger, purchase_id, now)

    assert ledger.counters()[0] == 0
    assert ledger.bucket_row()["updated_at"] == now
    assert ledger.bucket_row(next_day) == next_day_before
    ledger.assert_reconciled()


@BOTH
def test_nothing_is_written_until_the_caller_commits(
    engine: sa.Engine, ledger: Ledger, operation: Settle
) -> None:
    purchase_id = ledger.hold(1_500)
    bucket_before = ledger.bucket_row()

    with SqlUnitOfWork(engine) as uow:
        result = operation(uow, ledger.tenant_id, purchase_id, CREATED + timedelta(minutes=1))

    assert result.outcome is SettleOutcome.TRANSITIONED
    assert ledger.reservation(purchase_id)["status"] == "HELD"
    assert ledger.bucket_row() == bucket_before


@BOTH
def test_settle_writes_no_audit_row(engine: sa.Engine, ledger: Ledger, operation: Settle) -> None:
    purchase_id = ledger.hold(1_500)

    settle(engine, operation, ledger, purchase_id, CREATED + timedelta(minutes=1))

    found = ledger.conn.execute(
        "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s", (ledger.tenant_id,)
    ).fetchone()
    assert found == (0,)


# ---- counters never negative ----------------------------------------------------------------


@BOTH
def test_a_corrupted_counter_is_refused_not_driven_negative(
    engine: sa.Engine, ledger: Ledger, migrator: psycopg.Connection, operation: Settle
) -> None:
    # BR-2 backstop (§17.13): with the counter already wrong, the decrement fails the CHECK and
    # the whole unit of work rolls back, transition included.
    purchase_id = ledger.hold(1_500)
    migrator.execute(
        "UPDATE agentpay.budget_buckets SET reserved_minor = 1000 WHERE tenant_id = %s",
        (ledger.tenant_id,),
    )

    with pytest.raises(IntegrityError) as caught, SqlUnitOfWork(engine) as uow:
        operation(uow, ledger.tenant_id, purchase_id, CREATED + timedelta(minutes=1))
        uow.commit()

    assert isinstance(caught.value.orig, psycopg.Error)
    assert caught.value.orig.diag.constraint_name == "budget_buckets_reserved_nonnegative"
    assert ledger.reservation(purchase_id)["status"] == "HELD"
    assert ledger.counters() == (1_000, 0)


# ---- concurrency (C-6, F-54) -----------------------------------------------------------------


def _wait_for_settle_waiter(postgres: PostgresInstance) -> None:
    """Until an ``UPDATE`` of ``spending_reservations`` waits on a row lock."""
    deadline = time.monotonic() + 5
    with postgres.connect_superuser() as observer:
        while time.monotonic() < deadline:
            waiting = observer.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
                " AND query ILIKE %s",
                ("UPDATE agentpay.spending_reservations%",),
            ).fetchone()
            if waiting is not None and waiting[0] > 0:
                return
            time.sleep(0.02)
    raise AssertionError("no settle waited on the reservation row")


@pytest.mark.parametrize(
    ("winner", "loser", "status", "counters"),
    [
        (commit_reservation, release_reservation, "COMMITTED", (700, 1_500)),
        (release_reservation, commit_reservation, "RELEASED", (700, 0)),
        (commit_reservation, commit_reservation, "COMMITTED", (700, 1_500)),
        (release_reservation, release_reservation, "RELEASED", (700, 0)),
    ],
    ids=["commit-vs-release", "release-vs-commit", "commit-vs-commit", "release-vs-release"],
)
def test_a_settle_blocked_on_the_row_loses_after_the_winner_commits(
    engine: sa.Engine,
    ledger: Ledger,
    postgres: PostgresInstance,
    winner: Settle,
    loser: Settle,
    status: str,
    counters: tuple[int, int],
) -> None:
    # The second transaction really waits on the reservation row (seen in pg_stat_activity),
    # then re-checks status = 'HELD' against the committed version and changes nothing.
    purchase_id = ledger.hold(1_500)
    ledger.hold(700)
    now = CREATED + timedelta(minutes=1)
    outcome: dict[str, SettleResult | BaseException] = {}

    def second() -> None:
        try:
            outcome["loser"] = settle(engine, loser, ledger, purchase_id, now)
        except BaseException as error:  # reported by the assertion below
            outcome["loser"] = error

    with SqlUnitOfWork(engine) as uow:
        first = winner(uow, ledger.tenant_id, purchase_id, now)
        thread = threading.Thread(target=second)
        thread.start()
        _wait_for_settle_waiter(postgres)
        uow.commit()
    thread.join(timeout=10)

    assert first.outcome is SettleOutcome.TRANSITIONED
    lost = outcome["loser"]
    assert isinstance(lost, SettleResult), lost
    assert lost.outcome is SettleOutcome.NOT_HELD
    assert lost.reservation is not None and lost.reservation.status is ReservationStatus(status)
    assert ledger.reservation(purchase_id)["status"] == status
    assert ledger.counters() == counters
    ledger.assert_reconciled()


def _race(
    engine: sa.Engine, ledger: Ledger, purchase_id: uuid.UUID, now: datetime
) -> dict[str, SettleOutcome]:
    """Start a commit and a release of one reservation together; each one's outcome."""
    barrier = threading.Barrier(2)
    results: dict[str, SettleResult | BaseException] = {}

    def run(name: str, operation: Settle) -> None:
        try:
            barrier.wait(timeout=5)
            results[name] = settle(engine, operation, ledger, purchase_id, now)
        except BaseException as error:  # reported by the assertion below
            results[name] = error

    threads = [
        threading.Thread(target=run, args=("commit", commit_reservation)),
        threading.Thread(target=run, args=("release", release_reservation)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    outcomes: dict[str, SettleOutcome] = {}
    for name, result in results.items():
        assert isinstance(result, SettleResult), result
        outcomes[name] = result.outcome
    return outcomes


def test_concurrent_commit_and_release_race_exactly_one_wins(
    engine: sa.Engine, ledger: Ledger
) -> None:
    # Free race, both started together, repeated: each round exactly one TRANSITIONED.
    purchases = [ledger.hold(1_000) for _ in range(15)]
    now = CREATED + timedelta(minutes=1)
    committed_total = 0

    for purchase_id in purchases:
        outcomes = _race(engine, ledger, purchase_id, now)

        assert sorted(outcomes.values()) == [SettleOutcome.NOT_HELD, SettleOutcome.TRANSITIONED]
        status = ledger.reservation(purchase_id)["status"]
        winner = "commit" if status == "COMMITTED" else "release"
        assert outcomes[winner] is SettleOutcome.TRANSITIONED
        if status == "COMMITTED":
            committed_total += 1_000

    assert ledger.counters() == (0, committed_total)
    ledger.assert_reconciled()
