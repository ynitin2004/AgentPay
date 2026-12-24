"""Consumer base against real Redpanda and PostgreSQL (M6-04; ADR-142; DATA_MODEL §20.7;
FAILURE_MATRIX F-103, F-104).

The consumer's effect is a row in a test-only table (``consumer_support.effect_table``). Offsets
are read back from the broker with the consumer's group ID, so "committed only after the DB
commit / the DLQ ack" is checked on the broker, not in the consumer's memory. Each test's group
starts after every record earlier tests left on the shared topics.
"""

from __future__ import annotations

import dataclasses
import uuid
from collections.abc import Iterator

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql

from agentpay.application.consume_event import ConsumeOutcome, DeadLetter
from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.envelope import Envelope, encode
from agentpay.infrastructure.broker.dlq import DlqWriter
from agentpay.infrastructure.db.inbox import SqlInboxTransaction

from .broker_support import RedpandaInstance, start_redpanda
from .consumer_support import (
    EXECUTIONS,
    EffectTable,
    FlakyDlq,
    TableEffectHandler,
    app_engine,
    committed_offsets,
    effect_table,
    new_consumer_name,
    produce,
    produce_envelope,
    read_dlq,
    requested_envelope,
    start_consumer,
)

pytestmark = pytest.mark.integration

__all__ = ["app_engine", "effect_table"]


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        yield instance


def _inbox_count(app: psycopg.Connection, consumer_name: str) -> int:
    row = app.execute(
        "SELECT count(*) FROM agentpay.consumer_inbox WHERE consumer_name = %s", (consumer_name,)
    ).fetchone()
    assert row is not None
    return int(row[0])


def _advanced(before: dict[int, int], after: dict[int, int]) -> int:
    return sum(after.get(partition, 0) - offset for partition, offset in before.items())


def test_a_duplicate_event_has_one_effect(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
    app: psycopg.Connection,
) -> None:
    name = new_consumer_name(redpanda)
    before = committed_offsets(redpanda, name, EXECUTIONS)
    envelope = requested_envelope()
    settings = redpanda.settings()
    produce_envelope(settings, envelope)
    produce_envelope(settings, envelope)
    running = start_consumer(redpanda, app_engine, TableEffectHandler(effect_table, name))
    try:
        assert running.drain(2) == [ConsumeOutcome.PROCESSED, ConsumeOutcome.DUPLICATE]
    finally:
        running.close()
    assert effect_table.count(app, envelope.event_id) == 1
    assert _inbox_count(app, name) == 1
    assert _advanced(before, committed_offsets(redpanda, name, EXECUTIONS)) == 2
    for outcome in ("processed", "duplicate"):
        labels = {"consumer": name, "outcome": outcome}
        assert running.sample("agentpay_consumer_events_total", labels) == 1


def test_lag_is_the_partition_end_minus_the_committed_offset(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
) -> None:
    name = new_consumer_name(redpanda)
    before = committed_offsets(redpanda, name, EXECUTIONS)
    first = requested_envelope()
    # Same aggregate, so the same key and partition; a new event ID.
    second = dataclasses.replace(first, event_id=uuid.uuid4())
    settings = redpanda.settings()
    produce_envelope(settings, first)
    produce_envelope(settings, second)
    running = start_consumer(redpanda, app_engine, TableEffectHandler(effect_table, name))
    try:
        assert running.drain(1) == [ConsumeOutcome.PROCESSED]
        after = committed_offsets(redpanda, name, EXECUTIONS)
        [partition] = [p for p, offset in after.items() if offset != before[p]]
        labels = {"consumer": name, "topic": EXECUTIONS, "partition": str(partition)}
        running.broker.refresh_lag(running.metrics)
        assert running.sample("agentpay_consumer_lag_messages", labels) == 1
        assert running.drain(1) == [ConsumeOutcome.PROCESSED]
        running.broker.refresh_lag(running.metrics)
        assert running.sample("agentpay_consumer_lag_messages", labels) == 0
    finally:
        running.close()


def test_poison_messages_go_to_the_dlq_and_unknown_types_are_ignored(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
    app: psycopg.Connection,
) -> None:
    """F-103: invalid envelope and unsupported version → DLQ at once, no inbox row, then the
    offset; an unhandled type → ignored, offset committed, no DLQ record."""
    name = new_consumer_name(redpanda)
    before = committed_offsets(redpanda, name, EXECUTIONS)
    settings = redpanda.settings()
    key = b"poison-key-" + uuid.uuid4().hex.encode("ascii")
    invalid = b'{"not": "an envelope", "amount_minor": 1.5}'
    unsupported = encode(requested_envelope()).replace(b'"schema_version":1', b'"schema_version":2')
    occurred_at = requested_envelope().occurred_at
    unhandled = Envelope.from_draft(
        payloads.grant_issued(
            tenant_id=uuid.uuid4(),
            purchase_request_id=uuid.uuid4(),
            agent_id=uuid.uuid4(),
            grant_id=uuid.uuid4(),
            expires_at=occurred_at,
            merchant_id="merchant-flipkart-demo",
            amount=PurchaseAmount(100, "INR"),
        ),
        event_id=uuid.uuid4(),
        occurred_at=occurred_at,
        correlation_id="consumer-test",
    )
    dlq_before = len(read_dlq(redpanda))
    for value in (invalid, unsupported, encode(unhandled)):
        produce(settings, value=value, key=key)
    running = start_consumer(redpanda, app_engine, TableEffectHandler(effect_table, name))
    try:
        outcomes = running.drain(3)
    finally:
        running.close()
    assert outcomes == [
        ConsumeOutcome.DEAD_LETTERED,
        ConsumeOutcome.DEAD_LETTERED,
        ConsumeOutcome.IGNORED,
    ]
    letters = read_dlq(redpanda)[dlq_before:]
    assert [(letter.key, letter.value) for letter in letters] == [
        (key, invalid),
        (key, unsupported),
    ]
    assert [letter.headers["dlq_reason"] for letter in letters] == [
        b"invalid_envelope",
        b"unsupported_schema_version",
    ]
    for letter in letters:
        assert letter.headers["dlq_consumer"] == name.encode()
        assert letter.headers["dlq_source_topic"] == EXECUTIONS.encode()
        assert letter.headers["dlq_attempts"] == b"0"
        assert letter.headers["dlq_error_class"] == b""
    assert _inbox_count(app, name) == 0
    assert _advanced(before, committed_offsets(redpanda, name, EXECUTIONS)) == 3
    for reason in ("invalid_envelope", "unsupported_schema_version"):
        labels = {"consumer": name, "reason": reason}
        assert running.sample("agentpay_dlq_events_total", labels) == 1
    labels = {"consumer": name, "outcome": "ignored"}
    assert running.sample("agentpay_consumer_events_total", labels) == 1


def test_exhausted_retries_dead_letter_after_the_dlq_ack(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
) -> None:
    """F-104: the handler hits a real lock timeout on every attempt; the DLQ refuses the first
    two produces. The source offset stays uncommitted until the DLQ ack."""
    name = new_consumer_name(redpanda)
    before = committed_offsets(redpanda, name, EXECUTIONS)
    envelope = requested_envelope()
    produce_envelope(redpanda.settings(), envelope)
    # Another session holds the effect table's lock for the whole sequence, so every attempt's
    # insert waits out the consumer transaction's 2 s lock_timeout.
    migrator.execute("BEGIN")
    migrator.execute(
        sql.SQL("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE").format(effect_table.identifier)
    )
    flaky = FlakyDlq(
        DlqWriter.from_settings(redpanda.settings()),
        failures=2,
        observe=lambda: committed_offsets(redpanda, name, EXECUTIONS),
    )
    dlq_before = len(read_dlq(redpanda))
    running = start_consumer(
        redpanda,
        app_engine,
        TableEffectHandler(effect_table, name),
        max_attempts=3,
        dead_letters=flaky,
    )
    try:
        outcomes = running.drain(1, timeout_seconds=90)
    finally:
        running.close()
        migrator.execute("ROLLBACK")
    assert outcomes == [ConsumeOutcome.DEAD_LETTERED]
    assert flaky.committed_while_failing == [before, before]
    assert _advanced(before, committed_offsets(redpanda, name, EXECUTIONS)) == 1
    [letter] = read_dlq(redpanda)[dlq_before:]
    assert letter.value == encode(envelope)
    assert letter.key == envelope.key.encode("ascii")
    assert letter.headers["dlq_reason"] == b"handler_failed"
    assert letter.headers["dlq_attempts"] == b"3"
    assert letter.headers["dlq_error_class"] == b"OperationalError"
    assert letter.headers["event_id"] == str(envelope.event_id).encode()
    assert effect_table.count(app, envelope.event_id) == 0
    assert _inbox_count(app, name) == 0
    labels = {"consumer": name, "outcome": "retried"}
    assert running.sample("agentpay_consumer_events_total", labels) == 2
    labels = {"consumer": name, "reason": "handler_failed"}
    assert running.sample("agentpay_dlq_events_total", labels) == 1


def test_no_database_transaction_is_open_during_the_dlq_produce(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
    app: psycopg.Connection,
) -> None:
    """AGENTS.md: no network call inside an open transaction. The handler fails after opening
    the consumer transaction; when the DLQ produce starts, that session is no longer in one."""
    name = new_consumer_name(redpanda)
    produce_envelope(redpanda.settings(), requested_envelope())
    backend_pids: list[int] = []
    states: list[str | None] = []
    inner = DlqWriter.from_settings(redpanda.settings())

    def fail(tx: SqlInboxTransaction) -> None:
        backend_pids.append(int(tx.connection.execute(sa.text("SELECT pg_backend_pid()")).one()[0]))
        raise RuntimeError("handler refuses")

    class Watching:
        def send(self, letter: DeadLetter) -> bool:
            row = app.execute(
                "SELECT state FROM pg_stat_activity WHERE pid = %s", (backend_pids[-1],)
            ).fetchone()
            states.append(None if row is None else str(row[0]))
            return inner.send(letter)

    handler = TableEffectHandler(effect_table, name, before_effect=fail)
    running = start_consumer(redpanda, app_engine, handler, max_attempts=1, dead_letters=Watching())
    try:
        assert running.drain(1) == [ConsumeOutcome.DEAD_LETTERED]
    finally:
        running.close()
    assert len(backend_pids) == 1
    # Back in the pool, idle; or closed. Never "idle in transaction".
    assert states in (["idle"], [None])
