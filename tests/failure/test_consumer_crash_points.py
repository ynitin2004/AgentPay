"""Consumer crash points against real Redpanda and PostgreSQL (M6-04; ADR-142; DATA_MODEL §20.7
C-a, C-b; FAILURE_MATRIX F-05, F-23).

A crash is a ``BaseException`` raised at the crash point, which no code under test catches,
followed by closing the broker client without a commit; a new consumer in the same group then
receives whatever the broker still holds as uncommitted.
"""

from __future__ import annotations

from collections.abc import Iterator

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.consume_event import ConsumeOutcome, MessageSource, ReceivedMessage
from agentpay.infrastructure.broker.consumer import BrokerConsumer
from agentpay.infrastructure.db.inbox import SqlInboxTransaction
from tests.integration.broker_support import RedpandaInstance, start_redpanda
from tests.integration.consumer_support import (
    EXECUTIONS,
    EffectTable,
    RunningConsumer,
    TableEffectHandler,
    app_engine,
    committed_offsets,
    effect_table,
    new_consumer_name,
    produce_envelope,
    requested_envelope,
    start_consumer,
)

pytestmark = pytest.mark.integration

__all__ = ["app_engine", "effect_table"]


class SimulatedCrash(BaseException):
    """The process dies here."""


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


class CrashOnCommit:
    """The broker side, dying at the offset commit (after the database commit)."""

    def __init__(self, inner: BrokerConsumer) -> None:
        self._inner = inner

    def poll(self, timeout_seconds: float) -> ReceivedMessage | None:
        return self._inner.poll(timeout_seconds)

    def commit(self, message: ReceivedMessage) -> None:
        raise SimulatedCrash


def _crash_on_commit(inner: BrokerConsumer) -> MessageSource:
    return CrashOnCommit(inner)


def _poll_until_crash(running_consumer: RunningConsumer) -> None:
    for _ in range(120):
        try:
            if running_consumer.consumer.poll_once(0.5) is not None:
                break
        except SimulatedCrash:
            return
    raise AssertionError("the consumer never reached the crash point")


def test_crash_after_db_commit_before_offset_commit_is_a_duplicate(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
    app: psycopg.Connection,
) -> None:
    """F-05 / C-b: inbox row and effect committed, offset not; the redelivery is a duplicate."""
    name = new_consumer_name(redpanda)
    before = committed_offsets(redpanda, name, EXECUTIONS)
    envelope = requested_envelope()
    produce_envelope(redpanda.settings(), envelope)

    crashing = start_consumer(
        redpanda, app_engine, TableEffectHandler(effect_table, name), source=_crash_on_commit
    )
    try:
        _poll_until_crash(crashing)
    finally:
        crashing.close()
    assert effect_table.count(app, envelope.event_id) == 1
    assert _inbox_count(app, name) == 1
    assert committed_offsets(redpanda, name, EXECUTIONS) == before

    restarted = start_consumer(redpanda, app_engine, TableEffectHandler(effect_table, name))
    try:
        assert restarted.drain(1) == [ConsumeOutcome.DUPLICATE]
    finally:
        restarted.close()
    assert effect_table.count(app, envelope.event_id) == 1
    assert _inbox_count(app, name) == 1
    after = committed_offsets(redpanda, name, EXECUTIONS)
    assert sum(after[p] - before[p] for p in before) == 1


def test_crash_before_db_commit_processes_on_redelivery(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
    app: psycopg.Connection,
) -> None:
    """F-23 / C-a: the backend is terminated after the inbox insert and the process dies;
    nothing committed, and the redelivery processes the event once."""
    name = new_consumer_name(redpanda)
    before = committed_offsets(redpanda, name, EXECUTIONS)
    envelope = requested_envelope()
    produce_envelope(redpanda.settings(), envelope)

    def terminate_then_crash(tx: SqlInboxTransaction) -> None:
        try:
            tx.connection.execute(sa.text("SELECT pg_terminate_backend(pg_backend_pid())"))
        except sa.exc.DBAPIError:
            raise SimulatedCrash from None
        raise AssertionError("the backend survived pg_terminate_backend")

    crashing = start_consumer(
        redpanda,
        app_engine,
        TableEffectHandler(effect_table, name, before_effect=terminate_then_crash),
    )
    try:
        _poll_until_crash(crashing)
    finally:
        crashing.close()
    assert effect_table.count(app, envelope.event_id) == 0
    assert _inbox_count(app, name) == 0
    assert committed_offsets(redpanda, name, EXECUTIONS) == before

    restarted = start_consumer(redpanda, app_engine, TableEffectHandler(effect_table, name))
    try:
        assert restarted.drain(1) == [ConsumeOutcome.PROCESSED]
    finally:
        restarted.close()
    assert effect_table.count(app, envelope.event_id) == 1
    assert _inbox_count(app, name) == 1
