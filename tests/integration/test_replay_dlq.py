"""``scripts/replay_dlq.py`` against real Redpanda and PostgreSQL (M6-04; ADR-142 (4);
FAILURE_MATRIX F-105; DATA_MODEL §20.17 DM-23, DM-24).

DLQ records are written exactly as the consumer base writes them (``dead_letter_headers``): one
replayable, one whose envelope does not parse, one older than ``INBOX_RETENTION_DAYS - 1``. The
script runs as a child process with broker settings only.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.consume_event import (
    ConsumeOutcome,
    DeadLetter,
    DlqReason,
    ReceivedMessage,
)
from agentpay.events.envelope import Envelope, encode, kafka_headers
from agentpay.infrastructure.broker.dlq import (
    DLQ_TOPIC,
    REPLAY_GROUP_ID,
    dead_letter_headers,
)

from .broker_support import RedpandaInstance, start_redpanda
from .consumer_support import (
    EXECUTIONS,
    EffectTable,
    TableEffectHandler,
    app_engine,
    effect_table,
    new_consumer_name,
    produce,
    read_dlq,
    read_topic,
    records_with_event_id,
    requested_envelope,
    run_replay,
    start_consumer,
    start_group_at_end,
)

pytestmark = pytest.mark.integration

__all__ = ["app_engine", "effect_table"]

SENTINEL_MERCHANT = "merchant-replay-sentinel"


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        yield instance


def _dead_letter(redpanda: RedpandaInstance, value: bytes, envelope: Envelope | None) -> int:
    """Write one DLQ record the way the consumer base does; return its DLQ offset."""
    headers = tuple(kafka_headers(envelope, traceparent=None)) if envelope is not None else ()
    source = ReceivedMessage(
        topic=EXECUTIONS,
        partition=1,
        offset=41,
        key=b"replay-key",
        value=value,
        headers=headers,
    )
    letter = DeadLetter(
        message=source,
        reason=DlqReason.HANDLER_FAILED,
        consumer_name="test-consumer-replay",
        attempts=5,
        error_class="OperationalError",
        failed_at=datetime.now(UTC),
    )
    before = len(read_dlq(redpanda))
    produce(
        redpanda.settings(),
        topic=DLQ_TOPIC,
        key=source.key,
        value=value,
        headers=dead_letter_headers(letter),
    )
    records = read_dlq(redpanda)
    assert len(records) == before + 1
    return records[-1].offset


def _lines_for(output: str, offsets: set[int]) -> list[str]:
    found = []
    for line in output.splitlines():
        match = re.search(r"\boffset=(\d+)\b", line)
        if match and int(match.group(1)) in offsets:
            found.append(line)
    return found


def test_replay_applies_once_and_refuses_unparseable_and_stale_records(
    redpanda: RedpandaInstance,
    app_engine: sa.Engine,
    effect_table: EffectTable,
    app: psycopg.Connection,
    tmp_path: Path,
) -> None:
    start_group_at_end(redpanda, REPLAY_GROUP_ID, DLQ_TOPIC)
    name = new_consumer_name(redpanda)
    fresh = requested_envelope(merchant_id=SENTINEL_MERCHANT)
    stale = requested_envelope(
        occurred_at=datetime.now(UTC) - timedelta(days=29, hours=1),
        merchant_id=SENTINEL_MERCHANT,
    )
    fresh_offset = _dead_letter(redpanda, encode(fresh), fresh)
    broken_offset = _dead_letter(redpanda, b'{"truncated": ', None)
    stale_offset = _dead_letter(redpanda, encode(stale), stale)
    ours = {fresh_offset, broken_offset, stale_offset}

    listed = run_replay(redpanda, tmp_path, "list")
    assert listed.returncode == 0, listed.stderr
    assert SENTINEL_MERCHANT not in listed.stdout
    assert "amount_minor" not in listed.stdout
    assert "replay-key" not in listed.stdout
    lines = _lines_for(listed.stdout, ours)
    assert len(lines) == 3
    assert f"event_id={fresh.event_id}" in lines[0]
    assert "reason=handler_failed" in lines[0]
    assert "consumer=test-consumer-replay" in lines[0]
    assert lines[0].endswith("replayable=yes")
    assert lines[1].endswith("replayable=no refusal=invalid_envelope")
    assert lines[2].endswith("replayable=no refusal=too_old")

    replay_all = run_replay(redpanda, tmp_path, "replay", "--all")
    assert replay_all.returncode == 1, replay_all.stdout + replay_all.stderr
    assert _lines_for(replay_all.stdout, ours) == [
        f"partition=0 offset={fresh_offset} result=replayed topic={EXECUTIONS}",
        f"partition=0 offset={broken_offset} result=refused refusal=invalid_envelope",
        f"partition=0 offset={stale_offset} result=refused refusal=too_old",
    ]
    assert replay_all.stdout.splitlines()[-1] == "replayed=1 refused=2 exit=1"

    # The replay group committed past every record it replayed or refused.
    again = run_replay(redpanda, tmp_path, "replay", "--all")
    assert again.returncode == 0, again.stdout + again.stderr
    assert again.stdout.splitlines()[-1] == "replayed=0 refused=0 exit=0"

    # The same record replayed a second time, by offset.
    by_offset = run_replay(redpanda, tmp_path, "replay", "--offset", str(fresh_offset))
    assert by_offset.returncode == 0, by_offset.stdout + by_offset.stderr
    refused = run_replay(redpanda, tmp_path, "replay", "--offset", str(stale_offset))
    assert refused.returncode == 1
    assert "result=refused refusal=too_old" in refused.stdout

    assert records_with_event_id(redpanda, EXECUTIONS, fresh.event_id) == 2
    assert records_with_event_id(redpanda, EXECUTIONS, stale.event_id) == 0

    running = start_consumer(redpanda, app_engine, TableEffectHandler(effect_table, name))
    try:
        outcomes = running.drain(2)
        assert running.drain(1, timeout_seconds=5) == []
    finally:
        running.close()
    assert outcomes == [ConsumeOutcome.PROCESSED, ConsumeOutcome.DUPLICATE]
    assert effect_table.count(app, fresh.event_id) == 1


def test_replay_marks_the_republished_record(redpanda: RedpandaInstance, tmp_path: Path) -> None:
    envelope = requested_envelope()
    offset = _dead_letter(redpanda, encode(envelope), envelope)
    result = run_replay(redpanda, tmp_path, "replay", "--offset", str(offset))
    assert result.returncode == 0, result.stdout + result.stderr
    copies = [
        record
        for partition in range(3)
        for record in read_topic(redpanda, EXECUTIONS, partition)
        if record.headers.get("event_id") == str(envelope.event_id).encode()
    ]
    assert len(copies) == 1
    [copy] = copies
    assert copy.value == encode(envelope)
    assert copy.key == b"replay-key"
    assert copy.headers["dlq_replayed_from"] == f"{DLQ_TOPIC}:0:{offset}".encode()
    assert not any(name.startswith("dlq_") and name != "dlq_replayed_from" for name in copy.headers)


@pytest.mark.parametrize(
    "arguments",
    [(), ("replay",), ("replay", "--all", "--offset", "1"), ("purge",)],
    ids=["none", "replay-without-target", "both-targets", "unknown-command"],
)
def test_usage_errors_exit_2(
    redpanda: RedpandaInstance, tmp_path: Path, arguments: tuple[str, ...]
) -> None:
    assert run_replay(redpanda, tmp_path, *arguments).returncode == 2


def test_an_offset_outside_the_dlq_is_a_failure(redpanda: RedpandaInstance, tmp_path: Path) -> None:
    result = run_replay(redpanda, tmp_path, "replay", "--offset", str(10**9))
    assert result.returncode == 1
    assert "error=no_such_offset" in result.stdout
