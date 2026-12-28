"""Retries exhausted, dead-lettered, then replayed twice (M6-04; ADR-142 (2)-(4); DATA_MODEL
§20.7 C-c; FAILURE_MATRIX F-24).

The handler fails on every attempt of the first delivery, so the event lands in the DLQ; the
fault is then removed and ``scripts/replay_dlq.py replay --offset N`` runs twice. The effect is
applied once, and the second replay is a ``duplicate``.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.consume_event import ConsumeOutcome
from agentpay.infrastructure.db.inbox import SqlInboxTransaction
from tests.integration.broker_support import RedpandaInstance, start_redpanda
from tests.integration.consumer_support import (
    EXECUTIONS,
    EffectTable,
    TableEffectHandler,
    app_engine,
    effect_table,
    new_consumer_name,
    produce_envelope,
    read_dlq,
    records_with_event_id,
    requested_envelope,
    run_replay,
    start_consumer,
)

pytestmark = pytest.mark.integration

__all__ = ["app_engine", "effect_table"]


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        yield instance


class TransientFault(RuntimeError):
    pass


def test_dead_lettered_then_replayed_twice_applies_once(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
    app: psycopg.Connection,
    tmp_path: Path,
) -> None:
    name = new_consumer_name(redpanda)
    envelope = requested_envelope()
    produce_envelope(redpanda.settings(), envelope)
    fault = {"active": True}

    def maybe_fail(tx: SqlInboxTransaction) -> None:
        if fault["active"]:
            raise TransientFault

    handler = TableEffectHandler(effect_table, name, before_effect=maybe_fail)
    dlq_before = len(read_dlq(redpanda))
    running = start_consumer(redpanda, app_engine, handler, max_attempts=3)
    try:
        assert running.drain(1) == [ConsumeOutcome.DEAD_LETTERED]
        [letter] = read_dlq(redpanda)[dlq_before:]
        assert letter.headers["dlq_reason"] == b"handler_failed"
        assert letter.headers["dlq_error_class"] == b"TransientFault"
        assert effect_table.count(app, envelope.event_id) == 0

        fault["active"] = False
        for _ in range(2):
            result = run_replay(redpanda, tmp_path, "replay", "--offset", str(letter.offset))
            assert result.returncode == 0, result.stdout + result.stderr
        assert running.drain(2) == [ConsumeOutcome.PROCESSED, ConsumeOutcome.DUPLICATE]
    finally:
        running.close()
    # The original plus two replays reached the source topic, all with the same event ID.
    assert records_with_event_id(redpanda, EXECUTIONS, envelope.event_id) == 3
    assert effect_table.count(app, envelope.event_id) == 1
    row = app.execute(
        "SELECT count(*) FROM agentpay.consumer_inbox WHERE consumer_name = %s AND event_id = %s",
        (name, envelope.event_id),
    ).fetchone()
    assert row is not None and row[0] == 1
