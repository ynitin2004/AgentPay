"""Shared pieces for the consumer-base tests against real Redpanda and PostgreSQL (M6-04;
ADR-142; DATA_MODEL §20.7).

The test consumer's effect is one row in a test-only table that the fixture creates as the
migration role and grants to ``agentpay_app`` (``SELECT, INSERT`` only), so "one effect" is a
row count the database states. The table has no unique key on purpose: a second application of
the same event would show as a second row instead of failing.
"""

from __future__ import annotations

import os
import random
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import psycopg
import pytest
import sqlalchemy as sa
from confluent_kafka import Consumer, TopicPartition
from prometheus_client import CollectorRegistry
from psycopg import sql

from agentpay.application.consume_event import (
    ConsumeOutcome,
    DeadLetter,
    DeadLetterSink,
    EventConsumer,
    MessageSource,
)
from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.catalogue import TOPIC_PARTITIONS, EventType, Topic
from agentpay.events.envelope import Envelope, encode, kafka_headers
from agentpay.infrastructure.broker.consumer import BrokerConsumer
from agentpay.infrastructure.broker.dlq import DLQ_TOPIC, DlqWriter, RawProducer
from agentpay.infrastructure.broker.topics import build_admin_client, ensure_topics, topic_specs
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.inbox import SqlInboxStore, SqlInboxTransaction
from agentpay.infrastructure.settings import APP_ROLE, Settings
from agentpay.observability.metrics import ConsumerMetrics

from .broker_support import RedpandaInstance
from .conftest import REPO_ROOT, SCHEMA, PostgresInstance

DRAIN_TIMEOUT_SECONDS = 60.0
EXECUTIONS = Topic.EXECUTIONS.value


@dataclass(frozen=True)
class EffectTable:
    name: str
    identifier: sql.Identifier

    def count(self, connection: psycopg.Connection, event_id: UUID) -> int:
        row = connection.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE event_id = %s").format(self.identifier),
            (event_id,),
        ).fetchone()
        assert row is not None
        return int(row[0])


@pytest.fixture
def effect_table(migrator: psycopg.Connection) -> Iterator[EffectTable]:
    name = f"test_consumer_effect_{uuid.uuid4().hex[:12]}"
    identifier = sql.Identifier(SCHEMA, name)
    migrator.execute(
        sql.SQL("CREATE TABLE {} (event_id uuid NOT NULL, consumer_name text NOT NULL)").format(
            identifier
        )
    )
    migrator.execute(
        sql.SQL("GRANT SELECT, INSERT ON {} TO {}").format(identifier, sql.Identifier(APP_ROLE))
    )
    try:
        yield EffectTable(name=name, identifier=identifier)
    finally:
        migrator.execute(sql.SQL("DROP TABLE IF EXISTS {}").format(identifier))


@pytest.fixture
def app_engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@dataclass
class TableEffectHandler:
    """Inserts one effect row per applied event, in the inbox transaction."""

    table: EffectTable
    consumer_name: str
    event_types: frozenset[EventType] = frozenset({EventType.EXECUTION_REQUESTED})
    before_effect: Callable[[SqlInboxTransaction], None] | None = None
    applied: list[UUID] = field(default_factory=list)

    def apply(self, envelope: Envelope, tx: SqlInboxTransaction) -> None:
        if self.before_effect is not None:
            self.before_effect(tx)
        tx.connection.execute(
            sa.text(
                f'INSERT INTO "{SCHEMA}"."{self.table.name}" (event_id, consumer_name) '  # noqa: S608 -- fixture-made identifier
                "VALUES (:event_id, :consumer_name)"
            ),
            {"event_id": envelope.event_id, "consumer_name": self.consumer_name},
        )
        self.applied.append(envelope.event_id)


def new_consumer_name(redpanda: RedpandaInstance) -> str:
    """A consumer (and group) name of its own, positioned after every existing record."""
    name = f"test-consumer-{uuid.uuid4().hex[:12]}"
    start_group_at_end(redpanda, name)
    return name


@dataclass
class RunningConsumer:
    consumer: EventConsumer[SqlInboxTransaction]
    broker: BrokerConsumer
    metrics: ConsumerMetrics
    registry: CollectorRegistry

    def drain(
        self, count: int, timeout_seconds: float = DRAIN_TIMEOUT_SECONDS
    ) -> list[ConsumeOutcome]:
        """Handle records until ``count`` outcomes or the timeout."""
        outcomes: list[ConsumeOutcome] = []
        deadline = time.monotonic() + timeout_seconds
        while len(outcomes) < count and time.monotonic() < deadline:
            outcome = self.consumer.poll_once(0.5)
            if outcome is not None:
                outcomes.append(outcome)
        return outcomes

    def sample(self, name: str, labels: dict[str, str]) -> float:
        value = self.registry.get_sample_value(name, labels)
        assert value is not None, (name, labels)
        return value

    def close(self) -> None:
        self.broker.close()


def start_consumer(
    redpanda: RedpandaInstance,
    engine: sa.Engine,
    handler: TableEffectHandler,
    *,
    max_attempts: int = 3,
    dead_letters: DeadLetterSink | None = None,
    source: Callable[[BrokerConsumer], MessageSource] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> RunningConsumer:
    settings = redpanda.settings()
    broker = BrokerConsumer.open(settings, handler.consumer_name, [Topic.EXECUTIONS])
    registry = CollectorRegistry()
    metrics = ConsumerMetrics(registry, {handler.consumer_name: [Topic.EXECUTIONS.value]})
    consumer = EventConsumer(
        consumer_name=handler.consumer_name,
        handler=handler,
        store=SqlInboxStore(engine),
        source=source(broker) if source is not None else broker,
        dead_letters=dead_letters or DlqWriter.from_settings(settings),
        metrics=metrics,
        clock=SystemClock(),
        rng=random.Random(42),  # noqa: S311 -- backoff jitter, not a secret
        sleep=sleep,
        max_attempts=max_attempts,
    )
    return RunningConsumer(consumer=consumer, broker=broker, metrics=metrics, registry=registry)


def requested_envelope(
    *,
    event_id: UUID | None = None,
    occurred_at: datetime | None = None,
    merchant_id: str = "merchant-flipkart-demo",
) -> Envelope:
    purchase_request_id = uuid.uuid4()
    draft = payloads.execution_requested(
        tenant_id=uuid.uuid4(),
        purchase_request_id=purchase_request_id,
        agent_id=uuid.uuid4(),
        execution_id=uuid.uuid4(),
        grant_id=uuid.uuid4(),
        merchant_id=merchant_id,
        amount=PurchaseAmount(6_499_900, "INR"),
    )
    return Envelope.from_draft(
        draft,
        event_id=event_id or uuid.uuid4(),
        occurred_at=occurred_at or datetime.now(UTC),
        correlation_id="consumer-test",
    )


def produce(
    settings: Settings,
    *,
    value: bytes | None,
    key: bytes | None,
    topic: str = Topic.EXECUTIONS.value,
    headers: list[tuple[str, bytes]] | None = None,
) -> None:
    producer = RawProducer.from_settings(settings, "agentpay-test")
    error_code = producer.send(topic, key=key, value=value, headers=headers or [])
    assert error_code is None, error_code


def produce_envelope(settings: Settings, envelope: Envelope) -> None:
    produce(
        settings,
        value=encode(envelope),
        key=envelope.key.encode("ascii"),
        headers=kafka_headers(envelope, traceparent=None),
    )


def start_group_at_end(redpanda: RedpandaInstance, group: str, topic: str = EXECUTIONS) -> None:
    """Create the topics, then commit the partition ends for ``group``, so a consumer of that
    group reads only records produced after this call (the topics are shared by a module's
    tests, and a new group would otherwise start at the earliest record)."""
    settings = redpanda.settings()
    ensure_topics(build_admin_client(settings), topic_specs(settings))
    client = Consumer({"bootstrap.servers": redpanda.bootstrap_servers, "group.id": group})
    try:
        ends = []
        for index in range(TOPIC_PARTITIONS[Topic(topic)]):
            _, high = client.get_watermark_offsets(TopicPartition(topic, index), timeout=10)
            ends.append(TopicPartition(topic, index, high))
        client.commit(offsets=ends, asynchronous=False)
    finally:
        client.close()


def committed_offsets(redpanda: RedpandaInstance, group: str, topic: str) -> dict[int, int]:
    """The group's committed offset per partition (partitions with a commit only)."""
    reader = Consumer({"bootstrap.servers": redpanda.bootstrap_servers, "group.id": group})
    try:
        partitions = [
            TopicPartition(topic, index) for index in range(TOPIC_PARTITIONS[Topic(topic)])
        ]
        return {
            found.partition: found.offset
            for found in reader.committed(partitions, timeout=10)
            if found.offset >= 0
        }
    finally:
        reader.close()


@dataclass(frozen=True)
class ReadRecord:
    offset: int
    key: bytes | None
    value: bytes | None
    headers: dict[str, bytes]


def read_topic(redpanda: RedpandaInstance, topic: str, partition: int = 0) -> list[ReadRecord]:
    """Every record currently in one partition, read with a throwaway group."""
    reader = Consumer(redpanda.consumer_config())
    try:
        low, high = reader.get_watermark_offsets(TopicPartition(topic, partition), timeout=10)
        if high <= low:
            return []
        reader.assign([TopicPartition(topic, partition, low)])
        records: list[ReadRecord] = []
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            message = reader.poll(1.0)
            if message is None or message.error() is not None:
                continue
            raw = message.headers() or []
            pairs = raw.items() if isinstance(raw, dict) else raw
            records.append(
                ReadRecord(
                    offset=int(message.offset() or 0),
                    key=message.key(),
                    value=message.value(),
                    headers={str(k): v if isinstance(v, bytes) else b"" for k, v in pairs},
                )
            )
            if int(message.offset() or 0) >= high - 1:
                break
        return records
    finally:
        reader.close()


def read_dlq(redpanda: RedpandaInstance) -> list[ReadRecord]:
    return read_topic(redpanda, DLQ_TOPIC)


def records_with_event_id(redpanda: RedpandaInstance, topic: str, event_id: UUID) -> int:
    marker = str(event_id).encode("ascii")
    return sum(
        1
        for partition in range(TOPIC_PARTITIONS[Topic(topic)])
        for record in read_topic(redpanda, topic, partition)
        if record.headers.get("event_id") == marker
    )


class FlakyDlq:
    """The real DLQ writer behind ``failures`` refused sends; records the source group's
    committed offsets at each refusal, to show nothing was committed meanwhile."""

    def __init__(
        self, inner: DlqWriter, failures: int, observe: Callable[[], dict[int, int]]
    ) -> None:
        self._inner = inner
        self._failures = failures
        self._observe = observe
        self.committed_while_failing: list[dict[int, int]] = []

    def send(self, letter: DeadLetter) -> bool:
        if self._failures:
            self._failures -= 1
            self.committed_while_failing.append(self._observe())
            return False
        return self._inner.send(letter)


REPLAY_SCRIPT = REPO_ROOT / "scripts" / "replay_dlq.py"


def run_replay(
    redpanda: RedpandaInstance, workdir: Path, *arguments: str
) -> subprocess.CompletedProcess[str]:
    """``scripts/replay_dlq.py`` in a child process, as an operator runs it: broker settings
    only, no database settings, an empty working directory (no ``.env``)."""
    environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTPAY_")}
    environment.update(
        {
            "AGENTPAY_ENVIRONMENT": "test",
            "AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS": redpanda.bootstrap_servers,
        }
    )
    return subprocess.run(  # noqa: S603 -- fixed interpreter and script, test-chosen arguments
        [sys.executable, str(REPLAY_SCRIPT), *arguments],
        cwd=workdir,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
