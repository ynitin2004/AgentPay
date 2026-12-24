"""Publisher crash points over real PostgreSQL and Redpanda (task M6-03; DATA_MODEL §20.6 P-2 and
P-4; FAILURE_MATRIX F-98, F-04).

A crash is a publisher that stops at the named point and never runs again: its claim (P1) has
committed, so the rows carry the lease in ``next_attempt_at``. A second publisher (new store
session, new producer: a restarted process) runs on a clock moved past the lease. The module
runs in a database of its own, so no other module's rows are claimed.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator, Sequence
from datetime import datetime

import pytest
import sqlalchemy as sa
from confluent_kafka import Consumer
from prometheus_client import CollectorRegistry

from agentpay.application.publish_outbox import (
    OutboxPublisher,
    RetrySchedule,
    SettleResult,
)
from agentpay.events.catalogue import Topic
from agentpay.events.envelope import decode
from agentpay.infrastructure.broker.producer import BrokerProducer
from agentpay.infrastructure.broker.topics import build_admin_client, ensure_topics, topic_specs
from agentpay.infrastructure.db.outbox_store import SqlOutboxStore
from agentpay.observability.metrics import OutboxPublisherMetrics
from apps.worker.publisher import BrokerEventProducer
from tests.integration.broker_support import RedpandaInstance, start_redpanda
from tests.integration.conftest import PostgresInstance
from tests.integration.outbox_support import (
    MovableClock,
    OutboxDatabase,
    UpperBound,
    add_event,
    add_tenant,
    event_row,
    execution_requested,
    own_database,
)

pytestmark = pytest.mark.integration

LEASE = 30
READ_SECONDS = 20.0
TEST_CONSUMER = "test-publisher-crash"


@pytest.fixture(scope="module")
def database(postgres: PostgresInstance) -> Iterator[OutboxDatabase]:
    with own_database(postgres, "publisher_crash") as created:
        yield created


@pytest.fixture(scope="module")
def engine(database: OutboxDatabase) -> Iterator[sa.Engine]:
    built = database.engine()
    yield built
    built.dispose()


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        ensure_topics(build_admin_client(instance.settings()), topic_specs(instance.settings()))
        yield instance


class Crash(BaseException):
    """The process dies here: not an ``Exception``, so nothing in the use case handles it."""


class CrashBeforeMark(SqlOutboxStore):
    def settle(
        self, *, now: datetime, acked: Sequence[uuid.UUID], retries: Sequence[RetrySchedule]
    ) -> SettleResult:
        raise Crash


def _publisher(
    store: SqlOutboxStore, clock: MovableClock, redpanda: RedpandaInstance
) -> OutboxPublisher:
    return OutboxPublisher(
        store=store,
        producer_factory=lambda: BrokerEventProducer(
            BrokerProducer.from_settings(redpanda.settings())
        ),
        clock=clock,
        rng=UpperBound(),
        metrics=OutboxPublisherMetrics(CollectorRegistry()),
        lease_seconds=LEASE,
    )


def _copies(redpanda: RedpandaInstance, event_id: uuid.UUID, expected: int) -> list[bytes]:
    """Every copy of ``event_id`` on the executions topic (reads until ``expected`` are seen,
    then a little longer so an extra copy would be counted too)."""
    consumer = Consumer(redpanda.consumer_config())
    consumer.subscribe([Topic.EXECUTIONS.value])
    copies: list[bytes] = []
    deadline = time.monotonic() + READ_SECONDS
    try:
        while time.monotonic() < deadline:
            message = consumer.poll(1.0)
            if message is None:
                if len(copies) >= expected:
                    break
                continue
            value = message.value()
            if (
                message.error() is None
                and isinstance(value, bytes)
                and decode(value).event_id == event_id
            ):
                copies.append(value)
    finally:
        consumer.close()
    return copies


def test_crash_after_claim_publishes_after_the_lease(
    database: OutboxDatabase, engine: sa.Engine, redpanda: RedpandaInstance
) -> None:
    """F-98 (P-2): claimed, never produced. Not due until the lease ends; then re-claimed with
    ``attempt_count + 1`` and published once."""
    clock = MovableClock()
    with database.app() as app:
        event_id = add_event(app, execution_requested(add_tenant(app)), created_at=clock.now())
    claimed = SqlOutboxStore(engine).claim_due(now=clock.now(), lease_seconds=LEASE, limit=100)
    assert [row.event_id for row in claimed] == [event_id]
    # ... and the process dies before producing.

    restarted = _publisher(SqlOutboxStore(engine), clock, redpanda)
    clock.advance(LEASE - 1)
    assert restarted.publish_batch().claimed == 0
    clock.advance(1)
    assert restarted.publish_batch().published == 1
    restarted.close()

    with database.app() as app:
        row = event_row(app, event_id)
    assert row["attempt_count"] == 2
    assert row["published_at"] is not None
    assert len(_copies(redpanda, event_id, expected=1)) == 1


def test_crash_after_ack_before_mark_republishes_and_the_consumer_dedupes(
    database: OutboxDatabase, engine: sa.Engine, redpanda: RedpandaInstance
) -> None:
    """F-04 (P-4): the broker acked, the mark never committed. After the lease the row is
    produced again with the same ``event_id`` and marked; the topic holds two copies, and a
    consumer's inbox insert (``consumer_inbox_pkey``, ON CONFLICT DO NOTHING, as §20.7) applies
    the event once."""
    clock = MovableClock()
    with database.app() as app:
        event_id = add_event(app, execution_requested(add_tenant(app)), created_at=clock.now())

    crashing = _publisher(CrashBeforeMark(engine), clock, redpanda)
    with pytest.raises(Crash):
        crashing.publish_batch()
    crashing.close()
    with database.app() as app:
        row = event_row(app, event_id)
    assert row["published_at"] is None
    assert row["attempt_count"] == 1

    clock.advance(LEASE)
    restarted = _publisher(SqlOutboxStore(engine), clock, redpanda)
    assert restarted.publish_batch().published == 1
    restarted.close()
    with database.app() as app:
        row = event_row(app, event_id)
    assert row["attempt_count"] == 2
    assert row["published_at"] is not None

    copies = _copies(redpanda, event_id, expected=2)
    assert len(copies) == 2
    applied = 0
    with database.app() as app:
        for value in copies:
            envelope = decode(value)
            inserted = app.execute(
                "INSERT INTO agentpay.consumer_inbox (consumer_name, event_id, event_type,"
                " processed_at) VALUES (%s, %s, %s, now())"
                " ON CONFLICT ON CONSTRAINT consumer_inbox_pkey DO NOTHING RETURNING event_id",
                (TEST_CONSUMER, envelope.event_id, envelope.event_type.value),
            ).fetchone()
            applied += inserted is not None
    assert applied == 1
