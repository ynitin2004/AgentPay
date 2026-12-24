"""Independent QA of task M3-13 (ADR-097, ADR-098; DATA_MODEL §17.3, §17.8; F-57) on real
PostgreSQL.

ADR-097: a reservation is born ``HELD`` and a row that has left ``HELD`` refuses every
``UPDATE``, for the application role and for the table owner, whatever columns it sets and even
when it writes the same values; ``HELD -> terminal`` still works and still moves the counters.

ADR-098: a database error while expiring one reservation rolls back that reservation only, is
counted ``failed``, is logged at ERROR with the id and SQLSTATE and no row values, and the pass
goes on to other tenants. Any other exception still ends the pass. From M4 (ADR-109) the pass
is request-driven: the unit rolled back is the request with its hold, and the log line is
``expiry_janitor.expiry_failed`` with the ``purchase_request_id``.

Committed rows are left consistent with their buckets, so unscoped reconciliation elsewhere stays
clean; the janitor only ever sees this module's tenants.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import errors, sql

from agentpay.application.expire_reservations import (
    ExpiryCandidate,
    ExpiryResult,
    expire_reservations,
)
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reservation_janitor import SqlReservationExpiryStore
from agentpay.infrastructure.ids import UuidV7Generator

from .conftest import PostgresInstance
from .m3_qa_support import QaAgent, Reservation, insert, make_agent, statuses
from .test_reconciliation import assert_reconciled

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
EARLIEST = NOW - timedelta(days=3)
CREATED = NOW - timedelta(hours=2)
DUE = NOW - timedelta(hours=1)
NOT_DUE = NOW + timedelta(hours=1)
TERMINAL = ("COMMITTED", "RELEASED", "EXPIRED")
CREATED_HELD = "spending_reservations_created_held"
TERMINAL_CONSTRAINT = "spending_reservations_terminal"


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


def reservation_row(agent: QaAgent, purchase_id: uuid.UUID, status: str) -> dict[str, Any]:
    """A row that satisfies every CHECK for ``status``; only the trigger can refuse it."""
    return {
        "id": uuid.uuid4(), "tenant_id": agent.tenant_id, "agent_id": agent.agent_id,
        "purchase_request_id": purchase_id, "currency": "INR",
        "budget_period": CREATED.date(), "amount_minor": 1_000, "status": status,
        "expires_at": DUE, "created_at": CREATED,
        "closed_at": None if status == "HELD" else NOW,
    }  # fmt: skip


def assert_refused(error: pytest.ExceptionInfo[psycopg.Error], constraint: str) -> None:
    assert isinstance(error.value, errors.CheckViolation), error.value
    assert error.value.diag.constraint_name == constraint


# ---- ADR-097 (1): born HELD ----------------------------------------------------------------


@pytest.mark.parametrize("role", ["app", "migrator"])
@pytest.mark.parametrize("status", TERMINAL)
def test_a_direct_terminal_insert_is_refused_for_app_and_owner(
    postgres: PostgresInstance, app: psycopg.Connection, role: str, status: str
) -> None:
    agent = make_agent(app, EARLIEST)
    agent.bucket(created_at=CREATED, committed=1_000 if status == "COMMITTED" else 0)
    purchase_id = agent.purchase(1_000, created_at=CREATED, expires_at=DUE)
    connect = postgres.connect_app if role == "app" else postgres.connect_migrator
    with connect() as conn, pytest.raises(psycopg.Error) as refused:
        insert(conn, "spending_reservations", reservation_row(agent, purchase_id, status))
    assert_refused(refused, CREATED_HELD)
    # A HELD insert of the same purchase is accepted (the probe is not refused for another reason)
    # and then closed the way a settle does, so the committed bucket stays reconciled.
    with app.transaction():
        row = reservation_row(agent, purchase_id, "HELD")
        insert(app, "spending_reservations", row)
        app.execute(
            "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s WHERE id = %s",
            (status, NOW, row["id"]),
        )
    assert statuses(app, [row["id"]]) == {row["id"]: status}


def test_a_null_status_insert_is_refused_by_not_null(
    postgres: PostgresInstance, app: psycopg.Connection
) -> None:
    agent = make_agent(app, EARLIEST)
    agent.bucket(created_at=CREATED)
    # A DENY, so the purchase left without a reservation is consistent for query (b).
    purchase_id = agent.purchase(1_000, created_at=CREATED, decision="DENY")
    row = reservation_row(agent, purchase_id, "HELD") | {"status": None}
    with postgres.connect_migrator() as conn, pytest.raises(errors.NotNullViolation):
        insert(conn, "spending_reservations", row)


# ---- ADR-097 (2): terminal rows are immutable ----------------------------------------------


def terminal(app: psycopg.Connection, status: str) -> tuple[QaAgent, Reservation]:
    agent = make_agent(app, EARLIEST)
    agent.bucket(created_at=CREATED, committed=1_000 if status == "COMMITTED" else 0)
    return agent, agent.reservation(1_000, created_at=CREATED, expires_at=DUE, status=status)


APP_UPDATES = [
    "status = status",  # same values
    "status = status, closed_at = closed_at",
    "status = 'HELD', closed_at = NULL",  # reopen
    "status = 'EXPIRED', closed_at = %(later)s",
    "status = 'COMMITTED'",
    "closed_at = %(later)s",
]
OWNER_UPDATES = [
    *APP_UPDATES,
    "expires_at = expires_at",  # same value
    "expires_at = %(later)s",
    "amount_minor = amount_minor",
    "amount_minor = amount_minor + 1",
    "created_at = created_at",
    "budget_period = budget_period",
    "id = id",
]


def update(assignment: str) -> sql.Composed:
    # ``assignment`` is one of the constant lists above, never outside input.
    return sql.SQL("UPDATE agentpay.spending_reservations SET {} WHERE id = %(id)s").format(
        sql.SQL(assignment)
    )


@pytest.mark.parametrize("status", TERMINAL)
@pytest.mark.parametrize("assignment", APP_UPDATES)
def test_any_update_of_a_terminal_row_is_refused_for_the_app(
    app: psycopg.Connection, status: str, assignment: str
) -> None:
    _agent, reservation = terminal(app, status)
    with pytest.raises(psycopg.Error) as refused:
        app.execute(update(assignment), {"id": reservation.id, "later": NOW + timedelta(hours=5)})
    assert_refused(refused, TERMINAL_CONSTRAINT)
    assert statuses(app, [reservation.id]) == {reservation.id: status}


@pytest.mark.parametrize("status", TERMINAL)
@pytest.mark.parametrize("assignment", OWNER_UPDATES)
def test_any_update_of_a_terminal_row_is_refused_for_the_owner(
    app: psycopg.Connection, migrator: psycopg.Connection, status: str, assignment: str
) -> None:
    _agent, reservation = terminal(app, status)
    before = migrator.execute(
        "SELECT * FROM agentpay.spending_reservations WHERE id = %s", (reservation.id,)
    ).fetchone()
    with pytest.raises(psycopg.Error) as refused:
        migrator.execute(
            update(assignment), {"id": reservation.id, "later": NOW + timedelta(hours=5)}
        )
    assert_refused(refused, TERMINAL_CONSTRAINT)
    after = migrator.execute(
        "SELECT * FROM agentpay.spending_reservations WHERE id = %s", (reservation.id,)
    ).fetchone()
    assert after == before


@pytest.mark.parametrize("status", TERMINAL)
def test_a_settle_filtered_on_held_matches_a_terminal_row_silently(
    app: psycopg.Connection, status: str
) -> None:
    # ADR-095 (2): the settle path never reaches the trigger for a terminal row.
    _agent, reservation = terminal(app, status)
    result = app.execute(
        "UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
        " WHERE id = %s AND status = 'HELD'",
        (NOW, reservation.id),
    )
    assert result.rowcount == 0


@pytest.mark.parametrize("status", TERMINAL)
def test_held_to_each_terminal_status_still_works_once_with_its_counters(
    app: psycopg.Connection, engine: sa.Engine, status: str
) -> None:
    agent = make_agent(app, EARLIEST)
    agent.bucket(created_at=CREATED, reserved=1_000)
    held = agent.reservation(1_000, created_at=CREATED, expires_at=DUE)
    with app.transaction():
        moved = app.execute(
            "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
            " WHERE id = %s AND status = 'HELD'",
            (status, NOW, held.id),
        )
        assert moved.rowcount == 1
        app.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - 1000,"
            " committed_minor = committed_minor + %s, updated_at = %s"
            " WHERE tenant_id = %s",
            (1_000 if status == "COMMITTED" else 0, NOW, agent.tenant_id),
        )
    assert statuses(app, [held.id]) == {held.id: status}
    assert agent.counters(period=CREATED.date()) == (0, 1_000 if status == "COMMITTED" else 0)
    with pytest.raises(psycopg.Error) as refused:
        app.execute(
            "UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
            " WHERE id = %s",
            (NOW, held.id),
        )
    assert_refused(refused, TERMINAL_CONSTRAINT)
    assert_reconciled(engine, since=EARLIEST, tenant_id=agent.tenant_id)


# ---- ADR-098: the janitor isolates per-reservation database errors -------------------------


class Clock:
    def now(self) -> datetime:
        return NOW


class TenantsStore:
    """The SQL store, offering only the given tenants' candidates; optionally raising a
    non-database error for one purchase request after every write of its expiry (request,
    reservation and bucket) has run, when its ``purchase_request.expired`` audit row is added.

    M4 (ADR-109) made the pass request-driven and its transaction a ``UnitOfWork``; the M3
    store interface (``expire_if_due``/``release_reserved``) is gone. Raising at the last write
    instead of after the reservation update makes the rollback check stronger, not weaker."""

    def __init__(
        self,
        inner: SqlReservationExpiryStore,
        tenants: set[uuid.UUID],
        explode_on: uuid.UUID | None = None,
    ) -> None:
        self._inner = inner
        self._tenants = tenants
        self._explode_on = explode_on

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        mine: list[ExpiryCandidate] = []
        cursor = after
        while True:
            batch = self._inner.due_candidates(now, 500, cursor)
            mine += [c for c in batch if c.tenant_id in self._tenants]
            if len(batch) < 500 or len(mine) >= limit:
                return mine[:limit]
            cursor = batch[-1]

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        with self._inner.transaction() as tx:
            yield _Exploding(tx, self._explode_on)


class _ExplodingAudit:
    def __init__(self, inner: Any, explode_on: uuid.UUID | None) -> None:
        self._inner = inner
        self._explode_on = explode_on

    def add(self, record: Any) -> None:
        if record.resource_id == self._explode_on and record.action == "purchase_request.expired":
            raise RuntimeError("not a database error")
        self._inner.add(record)


class _Exploding:
    """The unit of work with its audit repository wrapped; everything else is the real one."""

    def __init__(self, inner: Any, explode_on: uuid.UUID | None) -> None:
        self._inner = inner
        self.audit_events = _ExplodingAudit(inner.audit_events, explode_on)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def request_statuses(conn: psycopg.Connection, ids: list[uuid.UUID]) -> list[str]:
    """The purchase requests' statuses, in the order of ``ids``."""
    rows = dict(
        conn.execute(
            "SELECT id, status FROM agentpay.purchase_requests WHERE id = ANY(%s)", (ids,)
        ).fetchall()
    )
    return [rows[i] for i in ids]


def audit_count(conn: psycopg.Connection, tenant_id: uuid.UUID) -> int:
    row = conn.execute(
        "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s", (tenant_id,)
    ).fetchone()
    assert row is not None
    return int(row[0])


def run(store: Any, batch_size: int = 500) -> ExpiryResult:
    return expire_reservations(
        store, Clock(), UuidV7Generator(), correlation_id="qa-m3-13", batch_size=batch_size
    )


POISON_AMOUNT = 7_777_123


@pytest.mark.parametrize("batch_size", [1, 500])
def test_a_db_error_on_one_reservation_is_failed_logged_without_values_and_others_expire(
    app: psycopg.Connection,
    engine: sa.Engine,
    caplog: pytest.LogCaptureFixture,
    batch_size: int,
) -> None:
    poisoned = make_agent(app, EARLIEST)
    healthy = make_agent(app, EARLIEST)
    poisoned.bucket(created_at=CREATED, reserved=POISON_AMOUNT, limit=10_000_000)
    healthy.bucket(created_at=CREATED, reserved=300 + 400)
    # The poisoned one is first in (expires_at, id) order, so the pass must go on after it.
    bad = poisoned.reservation(
        POISON_AMOUNT, created_at=CREATED, expires_at=DUE - timedelta(minutes=30)
    )
    good = [
        healthy.reservation(v, created_at=CREATED, expires_at=DUE + timedelta(minutes=v // 100))
        for v in (300, 400)
    ]
    with app.transaction():
        app.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = 1 WHERE tenant_id = %s",
            (poisoned.tenant_id,),
        )
    store = TenantsStore(SqlReservationExpiryStore(engine), {poisoned.tenant_id, healthy.tenant_id})
    try:
        with caplog.at_level(logging.DEBUG):
            result = run(store, batch_size)

        assert (result.expired, result.failed, result.busy, result.skipped) == (2, 1, 0, 0)
        assert result.stopped_early is False
        assert statuses(app, [bad.id]) == {bad.id: "HELD"}
        assert statuses(app, [g.id for g in good]) == {g.id: "EXPIRED" for g in good}
        # M4: the request moves with its hold or not at all.
        assert request_statuses(app, [bad.purchase_request_id]) == ["APPROVED"]
        assert request_statuses(app, [g.purchase_request_id for g in good]) == ["EXPIRED"] * 2
        assert poisoned.counters(period=CREATED.date()) == (1, 0)  # rolled back
        assert healthy.counters(period=CREATED.date()) == (0, 0)
        assert audit_count(app, poisoned.tenant_id) == 0
        # From M4 (ADR-109) the pass is request-driven: the failure names the request.
        failures = [r for r in caplog.records if r.getMessage() == "expiry_janitor.expiry_failed"]
        assert len(failures) == 1
        [record] = failures
        assert record.levelno == logging.ERROR
        assert record.__dict__["purchase_request_id"] == str(bad.purchase_request_id)
        assert record.__dict__["sqlstate"] == "23514"
        assert record.exc_info is None and record.exc_text is None
        everything = " ".join(str(value) for value in record.__dict__.values())
        secrets = (POISON_AMOUNT, poisoned.tenant_id, poisoned.agent_id, bad.id)
        for value in secrets:
            assert str(value) not in everything
        # Nothing else logged anywhere carries the poisoned amount or the driver's message.
        for other in caplog.records:
            text = other.getMessage() + " " + str(other.__dict__.get("exc_text"))
            assert str(POISON_AMOUNT) not in text
            assert "violates check constraint" not in text

        again = run(store, batch_size)  # still failing next pass, and still visible
        assert (again.expired, again.failed) == (0, 1)
    finally:
        with app.transaction():
            app.execute(
                "UPDATE agentpay.budget_buckets SET reserved_minor = %s WHERE tenant_id = %s",
                (POISON_AMOUNT, poisoned.tenant_id),
            )
        repaired = run(store, batch_size)
    assert (repaired.expired, repaired.failed) == (1, 0)
    assert statuses(app, [bad.id]) == {bad.id: "EXPIRED"}
    assert request_statuses(app, [bad.purchase_request_id]) == ["EXPIRED"]
    for tenant in (poisoned.tenant_id, healthy.tenant_id):
        assert_reconciled(engine, since=EARLIEST, tenant_id=tenant, now=NOW)


def test_a_non_database_error_ends_the_pass_and_rolls_back_that_reservation(
    app: psycopg.Connection, engine: sa.Engine
) -> None:
    agent = make_agent(app, EARLIEST)
    agent.bucket(created_at=CREATED, reserved=100 + 200)
    first = agent.reservation(100, created_at=CREATED, expires_at=DUE - timedelta(minutes=5))
    second = agent.reservation(200, created_at=CREATED, expires_at=DUE)
    store = TenantsStore(
        SqlReservationExpiryStore(engine), {agent.tenant_id}, first.purchase_request_id
    )

    with pytest.raises(RuntimeError, match="not a database error"):
        run(store)

    assert statuses(app, [first.id, second.id]) == {first.id: "HELD", second.id: "HELD"}
    assert request_statuses(app, [first.purchase_request_id, second.purchase_request_id]) == [
        "APPROVED",
        "APPROVED",
    ]
    assert agent.counters(period=CREATED.date()) == (300, 0)
    assert audit_count(app, agent.tenant_id) == 0

    cleanup = run(TenantsStore(SqlReservationExpiryStore(engine), {agent.tenant_id}))
    assert (cleanup.expired, cleanup.failed) == (2, 0)
    assert statuses(app, [first.id, second.id]) == {first.id: "EXPIRED", second.id: "EXPIRED"}
    assert agent.counters(period=CREATED.date()) == (0, 0)
    assert_reconciled(engine, since=EARLIEST, tenant_id=agent.tenant_id, now=NOW)
