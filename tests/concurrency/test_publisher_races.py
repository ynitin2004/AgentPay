"""Two outbox publishers at once against real PostgreSQL (task M6-03; DATA_MODEL §20.6 P-7;
FAILURE_MATRIX F-100).

The claim, the P3 mark and the P4 fence are database behaviour, so these tests drive
``SqlOutboxStore`` directly from threads (no broker: what a publisher produces does not change
which rows it may claim or move). The module runs in a database of its own, so no other module's
rows are claimed.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from datetime import timedelta

import pytest
import sqlalchemy as sa

from agentpay.application.publish_outbox import OutboxErrorCode, RetrySchedule
from agentpay.infrastructure.db.outbox_store import SqlOutboxStore
from tests.integration.conftest import PostgresInstance
from tests.integration.outbox_support import (
    MovableClock,
    OutboxDatabase,
    add_event,
    add_tenant,
    event_row,
    execution_requested,
    own_database,
)

pytestmark = pytest.mark.integration

LEASE = 30
ROWS = 600
BATCH = 25


@pytest.fixture(scope="module")
def database(postgres: PostgresInstance) -> Iterator[OutboxDatabase]:
    with own_database(postgres, "publisher_races") as created:
        yield created


@pytest.fixture(scope="module")
def engine(database: OutboxDatabase) -> Iterator[sa.Engine]:
    built = database.engine()
    yield built
    built.dispose()


def test_two_publishers_never_claim_one_row_within_a_lease(
    database: OutboxDatabase, engine: sa.Engine
) -> None:
    clock = MovableClock()
    with database.app() as app, app.transaction():
        tenant = add_tenant(app)
        ids = {
            add_event(app, execution_requested(tenant), created_at=clock.now()) for _ in range(ROWS)
        }
    claims: dict[str, list[uuid.UUID]] = {"a": [], "b": []}
    start = threading.Barrier(2)
    errors: list[BaseException] = []

    def publisher(name: str) -> None:
        store = SqlOutboxStore(engine)
        try:
            start.wait()
            while batch := store.claim_due(now=clock.now(), lease_seconds=LEASE, limit=BATCH):
                claims[name].extend(row.event_id for row in batch)
                assert all(row.attempt_count == 1 for row in batch)
        except BaseException as error:  # reported to the main thread below
            errors.append(error)

    threads = [threading.Thread(target=publisher, args=(name,)) for name in claims]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert not errors, errors
    a, b = set(claims["a"]), set(claims["b"])
    assert len(a) == len(claims["a"]) and len(b) == len(claims["b"])
    assert a.isdisjoint(b)
    assert a | b == ids
    assert a and b, "one publisher claimed everything; the race was not exercised"

    # Within the lease nothing is claimable again; after it, everything is (P-2 recovery).
    store = SqlOutboxStore(engine)
    clock.advance(LEASE - 1)
    assert store.claim_due(now=clock.now(), lease_seconds=LEASE, limit=ROWS) == []
    clock.advance(1)
    again = store.claim_due(now=clock.now(), lease_seconds=LEASE, limit=ROWS)
    assert {row.event_id for row in again} == ids
    assert {row.attempt_count for row in again} == {2}
    store.settle(now=clock.now(), acked=list(ids), retries=[])


def test_a_stalled_publishers_late_retry_is_fenced_and_its_late_mark_still_counts(
    database: OutboxDatabase, engine: sa.Engine
) -> None:
    """F-100: A claims and stalls past its lease; B re-claims. A's late P4 matches nothing (its
    ``attempt_count`` is stale); B's P4 moves the row; A's late ack still marks it (P3 is not
    fenced); a P4 after the mark matches nothing."""
    clock = MovableClock()
    with database.app() as app:
        event_id = add_event(app, execution_requested(add_tenant(app)), created_at=clock.now())
    a, b = SqlOutboxStore(engine), SqlOutboxStore(engine)

    (claim_a,) = a.claim_due(now=clock.now(), lease_seconds=LEASE, limit=10)
    clock.advance(LEASE)
    (claim_b,) = b.claim_due(now=clock.now(), lease_seconds=LEASE, limit=10)
    assert (claim_a.attempt_count, claim_b.attempt_count) == (1, 2)
    with database.app() as app:
        lease_b = event_row(app, event_id)["next_attempt_at"]

    def retry(attempt_count: int) -> RetrySchedule:
        return RetrySchedule(event_id, attempt_count, 1.0, OutboxErrorCode.DELIVERY_TIMEOUT)

    late = a.settle(now=clock.now(), acked=[], retries=[retry(claim_a.attempt_count)])
    assert late.rescheduled == frozenset()
    with database.app() as app:
        row = event_row(app, event_id)
    assert row["next_attempt_at"] == lease_b
    assert row["last_error_code"] is None

    moved = b.settle(now=clock.now(), acked=[], retries=[retry(claim_b.attempt_count)])
    assert moved.rescheduled == {event_id}
    with database.app() as app:
        row = event_row(app, event_id)
    assert row["next_attempt_at"] == clock.now() + timedelta(seconds=1)
    assert row["last_error_code"] == "DELIVERY_TIMEOUT"

    marked = a.settle(now=clock.now(), acked=[event_id], retries=[])
    assert marked.published == {event_id}
    with database.app() as app:
        row = event_row(app, event_id)
    assert row["published_at"] is not None
    assert row["last_error_code"] is None

    after = b.settle(now=clock.now(), acked=[event_id], retries=[retry(claim_b.attempt_count)])
    assert after == type(after)(published=frozenset(), rescheduled=frozenset())
