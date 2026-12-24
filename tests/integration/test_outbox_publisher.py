"""The outbox publisher against real PostgreSQL and Redpanda (task M6-03; ADR-141; DATA_MODEL
§20.6).

Acceptance (docs/TASKS.md M6-03, this file's part): rows are published once and marked, drained
in due order, with key = aggregate ID and the ADR-138 headers; nothing is marked published
without an ack (broker unreachable → rows stay unpublished with a §20.6 code and are retried, and
drain once a broker answers: nothing lost); a refused delivery (F-99, unknown topic) is
``DELIVERY_REJECTED`` and retried; no transaction is open and no connection checked out while the
producer is blocked (sampled from ``pg_stat_activity`` while a delivery to an unreachable broker
waits out its timeout); the backlog gauges count the unpublished rows.

The module runs in a database of its own (``outbox_support``), so the publisher here never
claims rows other modules wrote, and its counts are exact.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator, Sequence
from datetime import timedelta

import pytest
import sqlalchemy as sa
from confluent_kafka import Consumer, Message
from confluent_kafka.admin import AlterConfigOpType, ConfigEntry, ConfigResource, ResourceType
from prometheus_client import CollectorRegistry

from agentpay.application.publish_outbox import (
    DeliveryResult,
    OutboundMessage,
    OutboxPublisher,
)
from agentpay.events.catalogue import Topic
from agentpay.events.envelope import decode
from agentpay.infrastructure.broker.producer import BrokerProducer
from agentpay.infrastructure.broker.topics import build_admin_client, ensure_topics, topic_specs
from agentpay.infrastructure.db.outbox_store import SqlOutboxStore
from agentpay.observability.metrics import OutboxPublisherMetrics
from apps.worker.publisher import BrokerEventProducer

from .broker_support import RedpandaInstance, start_redpanda
from .conftest import PostgresInstance
from .outbox_support import (
    MovableClock,
    OutboxDatabase,
    UpperBound,
    add_event,
    add_tenant,
    event_row,
    execution_requested,
    own_database,
    policy_version_created,
)

pytestmark = pytest.mark.integration

LEASE = 30
TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
READ_TIMEOUT_SECONDS = 30.0
# Nothing listens here: the producer meets a refused connection (_TRANSPORT) or times out.
UNREACHABLE_BROKER = "127.0.0.1:1"


@pytest.fixture(scope="module")
def database(postgres: PostgresInstance) -> Iterator[OutboxDatabase]:
    with own_database(postgres, "publisher") as created:
        yield created


@pytest.fixture(scope="module")
def engine(database: OutboxDatabase) -> Iterator[sa.Engine]:
    built = database.engine()
    yield built
    built.dispose()


@pytest.fixture(scope="module")
def bare_redpanda() -> Iterator[RedpandaInstance]:
    """Auto-create off and no topics until ``redpanda`` (or the unknown-topic test, which runs
    first in this module) creates them."""
    with start_redpanda() as instance:
        yield instance


@pytest.fixture
def redpanda(bare_redpanda: RedpandaInstance) -> RedpandaInstance:
    settings = bare_redpanda.settings()
    ensure_topics(build_admin_client(settings), topic_specs(settings))
    return bare_redpanda


@pytest.fixture
def tenant(database: OutboxDatabase) -> uuid.UUID:
    with database.app() as app:
        return add_tenant(app)


@pytest.fixture(autouse=True)
def _drained_outbox(database: OutboxDatabase) -> Iterator[None]:
    """Each test starts and ends with no unpublished row in this module's database."""
    yield
    with database.migrator() as migrator:
        migrator.execute(
            "UPDATE agentpay.outbox_events SET published_at = GREATEST(created_at, now())"
            " WHERE published_at IS NULL"
        )


def _publisher(
    engine: sa.Engine,
    clock: MovableClock,
    producer: BrokerEventProducer | _Sampling,
    metrics: OutboxPublisherMetrics | None = None,
) -> OutboxPublisher:
    return OutboxPublisher(
        store=SqlOutboxStore(engine),
        producer_factory=lambda: producer,
        clock=clock,
        rng=UpperBound(),
        metrics=metrics or OutboxPublisherMetrics(CollectorRegistry()),
        lease_seconds=LEASE,
    )


def _producer(bootstrap_servers: str, redpanda: RedpandaInstance) -> BrokerEventProducer:
    settings = redpanda.settings(redpanda_bootstrap_servers=bootstrap_servers)
    return BrokerEventProducer(BrokerProducer.from_settings(settings))


def _read(redpanda: RedpandaInstance, topic: Topic, wanted: set[uuid.UUID]) -> list[Message]:
    """Every message of ``topic`` whose envelope's event ID is in ``wanted``, in partition
    order, reading until each wanted ID has been seen (or the timeout)."""
    consumer = Consumer(redpanda.consumer_config())
    consumer.subscribe([topic.value])
    found: list[Message] = []
    seen: set[uuid.UUID] = set()
    deadline = time.monotonic() + READ_TIMEOUT_SECONDS
    try:
        while seen != wanted and time.monotonic() < deadline:
            message = consumer.poll(1.0)
            if message is None or message.error() is not None:
                continue
            value = message.value()
            assert isinstance(value, bytes)
            event_id = decode(value).event_id
            if event_id in wanted:
                found.append(message)
                seen.add(event_id)
        # Collect any further copies already on the partition (duplicates).
        while (message := consumer.poll(2.0)) is not None:
            value = message.value()
            if (
                message.error() is None
                and isinstance(value, bytes)
                and decode(value).event_id in wanted
            ):
                found.append(message)
    finally:
        consumer.close()
    return found


def test_unknown_topic_times_out_and_is_retried(
    database: OutboxDatabase,
    engine: sa.Engine,
    bare_redpanda: RedpandaInstance,
    tenant: uuid.UUID,
) -> None:
    """A broker without the topic (auto-create off, no ``ensure_topics`` yet): librdkafka holds
    a message for an unknown topic until ``topic.metadata.propagation.max.ms`` (30 s), longer
    than the 10 s delivery timeout, so the report is ``_MSG_TIMED_OUT`` and the row is
    ``DELIVERY_TIMEOUT`` (observed; not ``DELIVERY_REJECTED``). It is kept, retried, and
    published once the topic exists. First in the module: no topic exists yet."""
    admin = build_admin_client(bare_redpanda.settings())
    assert Topic.POLICIES.value not in admin.list_topics(timeout=10).topics
    clock = MovableClock()
    with database.app() as app:
        event_id = add_event(app, policy_version_created(tenant), created_at=clock.now())
    publisher = _publisher(engine, clock, _producer(bare_redpanda.bootstrap_servers, bare_redpanda))

    result = publisher.publish_batch()

    assert (result.claimed, result.failed) == (1, 1)
    with database.app() as app:
        row = event_row(app, event_id)
    assert row["published_at"] is None
    assert row["last_error_code"] == "DELIVERY_TIMEOUT"

    ensure_topics(admin, topic_specs(bare_redpanda.settings()))
    clock.advance(1)
    assert publisher.publish_batch().published == 1
    publisher.close()
    with database.app() as app:
        row = event_row(app, event_id)
    assert row["attempt_count"] == 2
    assert row["published_at"] is not None
    assert row["last_error_code"] is None


def test_rows_are_published_once_marked_and_drained_in_due_order(
    database: OutboxDatabase, engine: sa.Engine, redpanda: RedpandaInstance, tenant: uuid.UUID
) -> None:
    clock = MovableClock()
    purchase = uuid.uuid4()
    with database.app() as app:
        # One purchase, so one partition: the read order is the produce order.
        ids = [
            add_event(
                app,
                execution_requested(tenant, purchase),
                created_at=clock.now() - timedelta(seconds=10 - index),
                trace_context=TRACEPARENT if index == 0 else None,
            )
            for index in range(5)
        ]
        policy_event = add_event(app, policy_version_created(tenant), created_at=clock.now())
    metrics = OutboxPublisherMetrics(CollectorRegistry())
    publisher = _publisher(engine, clock, _producer(redpanda.bootstrap_servers, redpanda), metrics)

    result = publisher.publish_batch()
    assert (result.claimed, result.published, result.failed) == (6, 6, 0)
    assert publisher.publish_batch().claimed == 0
    publisher.close()

    messages = _read(redpanda, Topic.EXECUTIONS, set(ids))
    values = [m.value() for m in messages]
    assert all(isinstance(v, bytes) for v in values)
    assert [decode(v).event_id for v in values if isinstance(v, bytes)] == ids
    assert {m.key() for m in messages} == {str(purchase).encode()}
    headers = dict(messages[0].headers() or [])
    assert headers == {
        "event_id": str(ids[0]).encode(),
        "event_type": b"execution.requested",
        "schema_version": b"1",
        "correlation_id": b"corr-outbox-test",
        "traceparent": TRACEPARENT.encode(),
    }
    assert len(_read(redpanda, Topic.POLICIES, {policy_event})) == 1
    with database.app() as app:
        for event_id in [*ids, policy_event]:
            row = event_row(app, event_id)
            assert row["attempt_count"] == 1
            assert row["last_error_code"] is None
            assert row["published_at"] == max(row["created_at"], clock.now())
    registry = metrics.registry
    executions = {"topic": "agentpay.executions.v1"}
    assert registry.get_sample_value("agentpay_outbox_published_total", executions) == 5
    policies = {"topic": "agentpay.policies.v1"}
    assert registry.get_sample_value("agentpay_outbox_published_total", policies) == 1


class _Sampling:
    """Wraps a producer; while ``send_batch`` runs, another thread samples this database's
    sessions of ``agentpay_app`` that have a transaction open, and the engine's checked-out
    connections."""

    def __init__(
        self, inner: BrokerEventProducer, database: OutboxDatabase, engine: sa.Engine
    ) -> None:
        self._inner = inner
        self._database = database
        self._engine = engine
        self.samples: list[tuple[int, int]] = []

    def send_batch(self, messages: Sequence[OutboundMessage]) -> Sequence[DeliveryResult]:
        done = threading.Event()

        def sample() -> None:
            with self._database.superuser() as superuser:
                while not done.is_set():
                    row = superuser.execute(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname = %s"
                        " AND usename = 'agentpay_app' AND xact_start IS NOT NULL",
                        (self._database.name,),
                    ).fetchone()
                    assert row is not None
                    self.samples.append((int(row[0]), self._engine.pool.checkedout()))  # type: ignore[attr-defined]
                    done.wait(0.2)

        sampler = threading.Thread(target=sample)
        sampler.start()
        started = time.monotonic()
        try:
            return self._inner.send_batch(messages)
        finally:
            self.blocked_seconds = time.monotonic() - started
            done.set()
            sampler.join()

    def close(self) -> int:
        return self._inner.close()


def test_broker_unreachable_rows_stay_unpublished_and_retry_and_no_transaction_is_open(
    database: OutboxDatabase, engine: sa.Engine, redpanda: RedpandaInstance, tenant: uuid.UUID
) -> None:
    clock = MovableClock()
    with database.app() as app:
        ids = [
            add_event(app, execution_requested(tenant), created_at=clock.now()) for _ in range(3)
        ]
    sampling = _Sampling(_producer(UNREACHABLE_BROKER, redpanda), database, engine)
    metrics = OutboxPublisherMetrics(CollectorRegistry())
    down = _publisher(engine, clock, sampling, metrics)

    result = down.publish_batch()

    assert (result.claimed, result.published, result.failed) == (3, 0, 3)
    # The delivery waited for its reports (the 10 s timeout or a refused connection) and
    # throughout it no app-role transaction was open and no pooled connection checked out.
    assert sampling.samples, "the sampler never ran"
    assert set(sampling.samples) == {(0, 0)}
    with database.app() as app:
        rows = [event_row(app, event_id) for event_id in ids]
    for row in rows:
        assert row["published_at"] is None
        assert row["attempt_count"] == 1
        assert row["last_error_code"] in {"BROKER_UNAVAILABLE", "DELIVERY_TIMEOUT"}
        # P4's first ceiling is 1 s: due again within a second, not left on the 30 s lease.
        assert clock.now() <= row["next_attempt_at"] <= clock.now() + timedelta(seconds=1)
    failures = sum(
        metrics.registry.get_sample_value("agentpay_outbox_publish_failures_total", {"cause": c})
        or 0
        for c in ("broker_unavailable", "delivery_timeout")
    )
    assert failures == 3
    down.refresh_backlog()
    assert metrics.registry.get_sample_value("agentpay_outbox_unpublished_events") == 3

    # The broker answers again (a publisher pointed at the running broker): every row drains.
    clock.advance(1)
    up = _publisher(engine, clock, _producer(redpanda.bootstrap_servers, redpanda), metrics)
    drained = up.publish_batch()
    up.close()
    assert drained.published == 3
    read_back = _read(redpanda, Topic.EXECUTIONS, set(ids))
    assert {decode(m.value()).event_id for m in read_back} == set(ids)  # type: ignore[arg-type]
    with database.app() as app:
        for event_id in ids:
            row = event_row(app, event_id)
            assert row["attempt_count"] == 2
            assert row["published_at"] is not None
            assert row["last_error_code"] is None
    up.refresh_backlog()
    assert metrics.registry.get_sample_value("agentpay_outbox_unpublished_events") == 0
    assert metrics.registry.get_sample_value("agentpay_outbox_oldest_unpublished_age_seconds") == 0


def _set_max_message_bytes(redpanda: RedpandaInstance, value: str | None) -> None:
    admin = build_admin_client(redpanda.settings())
    entry = (
        ConfigEntry("max.message.bytes", value, incremental_operation=AlterConfigOpType.SET)
        if value is not None
        else ConfigEntry("max.message.bytes", "", incremental_operation=AlterConfigOpType.DELETE)
    )
    resource = ConfigResource(ResourceType.TOPIC, Topic.POLICIES.value, incremental_configs=[entry])
    for future in admin.incremental_alter_configs([resource]).values():
        future.result(timeout=10)


def test_a_message_the_broker_refuses_is_delivery_rejected_and_retried(
    database: OutboxDatabase, engine: sa.Engine, redpanda: RedpandaInstance, tenant: uuid.UUID
) -> None:
    """F-99's refused delivery: the topic accepts at most 64 bytes, so the broker refuses the
    envelope with a permanent error (not a timeout). The row is ``DELIVERY_REJECTED`` and kept;
    acked rows of the same batch on another topic are marked; once the topic accepts it again
    the row is published."""
    clock = MovableClock()
    with database.app() as app:
        refused = add_event(app, policy_version_created(tenant), created_at=clock.now())
        accepted = add_event(app, execution_requested(tenant), created_at=clock.now())
    _set_max_message_bytes(redpanda, "64")
    try:
        publisher = _publisher(engine, clock, _producer(redpanda.bootstrap_servers, redpanda))
        result = publisher.publish_batch()
        assert (result.claimed, result.published, result.failed) == (2, 1, 1)
        with database.app() as app:
            refused_row = event_row(app, refused)
            accepted_row = event_row(app, accepted)
        assert refused_row["published_at"] is None
        assert refused_row["last_error_code"] == "DELIVERY_REJECTED"
        assert accepted_row["published_at"] is not None
    finally:
        _set_max_message_bytes(redpanda, None)
    clock.advance(1)
    assert publisher.publish_batch().published == 1
    publisher.close()
    with database.app() as app:
        assert event_row(app, refused)["published_at"] is not None
