"""Outbox and inbox retention against real PostgreSQL (task M6-03; ADR-140; DATA_MODEL §20.10;
FAILURE_MATRIX F-101).

Only published outbox rows at or older than ``OUTBOX_RETENTION_DAYS`` and inbox rows at or
older than ``INBOX_RETENTION_DAYS`` are deleted; an unpublished row of any age is kept, and a
direct delete of one is refused (``outbox_events_unpublished_kept``) as the app role and as the
migrator; a pass that stops after one batch has committed exactly that batch and the next pass
continues; an outbox row another transaction holds is skipped, not waited for; the inbox purge
takes no row lock (ADR-159), and two purges racing on the same inbox rows both succeed and
delete each row once. The purge is a whole-table job, so the module runs in a database of its
own.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import errors

from agentpay.application.purge_delivery_records import (
    DeliveryPurgeResult,
    purge_delivery_records,
)
from agentpay.infrastructure.db.delivery_retention import SqlDeliveryRecordRetention

from .conftest import PostgresInstance
from .outbox_support import (
    MovableClock,
    OutboxDatabase,
    add_event,
    add_tenant,
    execution_requested,
    own_database,
)

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
OUTBOX_DAYS = 7
INBOX_DAYS = 30
TICK = timedelta(microseconds=1)
CONSUMER = "test-retention"


@pytest.fixture(scope="module")
def database(postgres: PostgresInstance) -> Iterator[OutboxDatabase]:
    with own_database(postgres, "retention") as created:
        yield created


@pytest.fixture(scope="module")
def engine(database: OutboxDatabase) -> Iterator[sa.Engine]:
    built = database.engine()
    yield built
    built.dispose()


@pytest.fixture(autouse=True)
def _empty_tables(database: OutboxDatabase) -> Iterator[None]:
    yield
    with database.migrator() as migrator, migrator.transaction():
        migrator.execute(
            "UPDATE agentpay.outbox_events SET published_at = GREATEST(created_at, now())"
            " WHERE published_at IS NULL"
        )
        migrator.execute("DELETE FROM agentpay.outbox_events")
        migrator.execute("DELETE FROM agentpay.consumer_inbox")


def _published(app: psycopg.Connection, tenant: uuid.UUID, published_at: datetime) -> uuid.UUID:
    created_at = published_at - timedelta(minutes=1)
    event_id = add_event(app, execution_requested(tenant), created_at=created_at)
    app.execute(
        "UPDATE agentpay.outbox_events SET published_at = %s WHERE event_id = %s",
        (published_at, event_id),
    )
    return event_id


def _inbox(app: psycopg.Connection, processed_at: datetime) -> uuid.UUID:
    event_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.consumer_inbox (consumer_name, event_id, event_type, processed_at)"
        " VALUES (%s, %s, 'execution.requested', %s)",
        (CONSUMER, event_id, processed_at),
    )
    return event_id


def _outbox_ids(app: psycopg.Connection) -> set[uuid.UUID]:
    return {row[0] for row in app.execute("SELECT event_id FROM agentpay.outbox_events")}


def _inbox_ids(app: psycopg.Connection) -> set[uuid.UUID]:
    return {row[0] for row in app.execute("SELECT event_id FROM agentpay.consumer_inbox")}


def _purge(engine: sa.Engine, **kwargs: object) -> DeliveryPurgeResult:
    return purge_delivery_records(
        SqlDeliveryRecordRetention(engine),
        MovableClock(NOW),
        outbox_retention_days=OUTBOX_DAYS,
        inbox_retention_days=INBOX_DAYS,
        **kwargs,  # type: ignore[arg-type]
    )


def test_outbox_purge_removes_only_eligible_rows(
    database: OutboxDatabase, engine: sa.Engine
) -> None:
    outbox_cutoff = NOW - timedelta(days=OUTBOX_DAYS)
    with database.app() as app:
        tenant = add_tenant(app)
        old_published = _published(app, tenant, outbox_cutoff - timedelta(days=3))
        at_cutoff = _published(app, tenant, outbox_cutoff)
        just_inside = _published(app, tenant, outbox_cutoff + TICK)
        recent = _published(app, tenant, NOW - timedelta(hours=1))
        # Never delivered, a year old: kept (OB-2), whatever its age.
        unpublished = add_event(
            app, execution_requested(tenant), created_at=NOW - timedelta(days=365)
        )

    store = SqlDeliveryRecordRetention(engine)
    assert store.delete_published_events_batch(now=NOW, days=OUTBOX_DAYS, limit=500) == 2
    assert store.delete_published_events_batch(now=NOW, days=OUTBOX_DAYS, limit=500) == 0

    with database.app() as app:
        outbox = _outbox_ids(app)
    assert outbox == {just_inside, recent, unpublished}
    assert {old_published, at_cutoff}.isdisjoint(outbox)


def test_inbox_purge_removes_only_eligible_rows(
    database: OutboxDatabase, engine: sa.Engine
) -> None:
    inbox_cutoff = NOW - timedelta(days=INBOX_DAYS)
    with database.app() as app:
        old_inbox = _inbox(app, inbox_cutoff - timedelta(days=1))
        inbox_at_cutoff = _inbox(app, inbox_cutoff)
        inbox_inside = _inbox(app, inbox_cutoff + TICK)
        inbox_recent = _inbox(app, NOW)

    store = SqlDeliveryRecordRetention(engine)
    assert store.delete_processed_inbox_batch(now=NOW, days=INBOX_DAYS, limit=500) == 2

    with database.app() as app:
        inbox = _inbox_ids(app)
    assert inbox == {inbox_inside, inbox_recent}
    assert {old_inbox, inbox_at_cutoff}.isdisjoint(inbox)


@pytest.mark.parametrize("role", ["app", "migrator"])
def test_a_direct_delete_of_an_unpublished_row_is_refused(
    database: OutboxDatabase, role: str
) -> None:
    with database.app() as app:
        event_id = add_event(
            app, execution_requested(add_tenant(app)), created_at=NOW - timedelta(days=365)
        )
    connect = database.app if role == "app" else database.migrator
    with connect() as conn, pytest.raises(errors.CheckViolation) as refused:
        conn.execute("DELETE FROM agentpay.outbox_events WHERE event_id = %s", (event_id,))
    assert refused.value.diag.constraint_name == "outbox_events_unpublished_kept"
    with database.app() as app:
        assert event_id in _outbox_ids(app)


def test_a_pass_that_stops_after_one_batch_keeps_exactly_that_batch(
    database: OutboxDatabase, engine: sa.Engine
) -> None:
    old = NOW - timedelta(days=OUTBOX_DAYS + 1)
    with database.app() as app, app.transaction():
        tenant = add_tenant(app)
        ids = {_published(app, tenant, old) for _ in range(25)}
    checks = iter([False, True])

    stopped = _purge(engine, batch_size=10, should_stop=lambda: next(checks))

    assert stopped == DeliveryPurgeResult(
        outbox_deleted=10, inbox_deleted=0, batches=1, stopped_early=True
    )
    with database.app() as app:
        remaining = _outbox_ids(app)
    assert len(remaining) == 15 and remaining < ids


def test_the_next_full_pass_continues_through_both_tables(
    database: OutboxDatabase, engine: sa.Engine
) -> None:
    old = NOW - timedelta(days=OUTBOX_DAYS + 1)
    with database.app() as app, app.transaction():
        tenant = add_tenant(app)
        for _ in range(15):
            _published(app, tenant, old)
        inbox = {_inbox(app, NOW - timedelta(days=INBOX_DAYS + 1)) for _ in range(12)}

    resumed = _purge(engine, batch_size=10)

    # Outbox: 10 + 5 (short) = 2 batches; inbox: 10 + 2 (short) = 2 batches.
    assert resumed == DeliveryPurgeResult(
        outbox_deleted=15, inbox_deleted=12, batches=4, stopped_early=False
    )
    with database.app() as app:
        assert _outbox_ids(app) == set()
        assert _inbox_ids(app).isdisjoint(inbox)


def test_a_row_another_transaction_holds_is_skipped_not_waited_for(
    database: OutboxDatabase, engine: sa.Engine
) -> None:
    old = NOW - timedelta(days=OUTBOX_DAYS + 1)
    with database.app() as app:
        tenant = add_tenant(app)
        held = _published(app, tenant, old)
        free = _published(app, tenant, old)
    with database.app() as holder, holder.transaction():
        holder.execute(
            "SELECT 1 FROM agentpay.outbox_events WHERE event_id = %s FOR UPDATE", (held,)
        )
        deleted = SqlDeliveryRecordRetention(engine).delete_published_events_batch(
            now=NOW, days=OUTBOX_DAYS, limit=500
        )
        assert deleted == 1
    with database.app() as app:
        assert _outbox_ids(app) == {held}
        assert free not in _outbox_ids(app)


def test_two_purges_racing_on_the_same_inbox_rows_both_succeed(
    database: OutboxDatabase,
) -> None:
    """ADR-159: without a row lock both purges pick the same oldest rows; the second waits on
    the first's delete, finds the rows gone and deletes nothing. Both passes succeed (no lock
    timeout, no error), no row is counted twice, and a later pass finds nothing left (a pass
    that met a short batch from the race may end before the table is empty)."""
    old = NOW - timedelta(days=INBOX_DAYS + 1)
    with database.app() as app, app.transaction():
        rows = {_inbox(app, old) for _ in range(300)}
    engines = [database.engine(), database.engine()]
    start = threading.Barrier(2)
    results: list[DeliveryPurgeResult] = []
    failures: list[BaseException] = []

    def run(bound: sa.Engine) -> None:
        try:
            start.wait(timeout=10)
            results.append(_purge(bound, batch_size=20))
        except BaseException as error:  # reported on the main thread below
            failures.append(error)

    try:
        threads = [threading.Thread(target=run, args=(bound,)) for bound in engines]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        assert not any(thread.is_alive() for thread in threads), "a purge blocked"
        assert failures == []
        assert len(results) == 2
        with database.app() as app:
            remaining = _inbox_ids(app) & rows
        assert sum(r.inbox_deleted for r in results) == len(rows) - len(remaining)

        final = _purge(engines[0], batch_size=20)
        assert final.inbox_deleted == len(remaining)
        with database.app() as app:
            assert _inbox_ids(app).isdisjoint(rows)
    finally:
        for bound in engines:
            bound.dispose()
