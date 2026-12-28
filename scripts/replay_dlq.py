"""DLQ operator command: list dead letters, replay them to their source topic (ADR-142 (4)).

    uv run python scripts/replay_dlq.py list
    uv run python scripts/replay_dlq.py replay --offset N [--partition P]
    uv run python scripts/replay_dlq.py replay --all

Broker access only (``AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS``), no database. ``list`` is read-only:
one line per DLQ record with its offset, consumer, reason, event type, event ID and age; never
the payload, key or error text. ``replay`` republishes a record to ``dlq_source_topic`` with the
same key and value (the same ``event_id``) and the header ``dlq_replayed_from``; every consumer
group of that topic receives it and each dedupes through its inbox (DM-23). ``replay --all``
starts at the ``agentpay-dlq-replay`` group's committed offset and commits after each record it
replayed or refused, stopping at the first failed produce.

A record is refused, and nothing is produced for it, when its envelope does not decode, its
version is not one this code reads, its source topic is not an event topic, or its
``occurred_at`` is older than ``AGENTPAY_INBOX_RETENTION_DAYS - 1`` days (the inbox could no
longer dedupe it, DM-24).

Exit status: 0 every record listed or replayed; 1 any record refused or failed, or the broker
could not be read; 2 a usage error or an invalid setting.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Final, TextIO

from pydantic import ValidationError

from agentpay.application.ports import Clock
from agentpay.events.envelope import Envelope
from agentpay.infrastructure.broker.dlq import (
    ATTEMPTS,
    CONSUMER,
    REASON,
    DlqReader,
    DlqReadError,
    DlqRecord,
    RawProducer,
    ReplayRefusal,
)
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.settings import Settings

PROGRAM = "replay_dlq"
REPLAY_PRODUCER_CLIENT_ID: Final = "agentpay-dlq-replay"

EXIT_OK: Final = 0
EXIT_REFUSED_OR_FAILED: Final = 1
EXIT_USAGE: Final = 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROGRAM, description="List or replay DLQ records.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="list DLQ records (read-only)")
    replay = commands.add_parser("replay", help="republish DLQ records to their source topic")
    which = replay.add_mutually_exclusive_group(required=True)
    which.add_argument("--offset", type=int, help="replay the record at this DLQ offset")
    which.add_argument(
        "--all", action="store_true", help="replay from the replay group's position to the end"
    )
    replay.add_argument("--partition", type=int, default=0, help="DLQ partition (default 0)")
    return parser


def _describe(record: DlqRecord, now: datetime, retention_days: int) -> str:
    envelope = record.envelope()
    if isinstance(envelope, Envelope):
        event_type = envelope.event_type.value
        event_id = str(envelope.event_id)
        age = str(int((now - envelope.occurred_at).total_seconds()))
    else:
        event_type = record.printable_header("event_type")
        event_id = record.printable_header("event_id")
        age = "-"
    refusal = record.refusal(now=now, inbox_retention_days=retention_days)
    return (
        f"partition={record.partition} offset={record.offset} "
        f"consumer={record.printable_header(CONSUMER)} reason={record.printable_header(REASON)} "
        f"attempts={record.printable_header(ATTEMPTS)} event_type={event_type} "
        f"event_id={event_id} age_seconds={age} "
        f"replayable={'no refusal=' + refusal.value if refusal is not None else 'yes'}"
    )


def _list(reader: DlqReader, out: TextIO, now: datetime, retention_days: int) -> int:
    count = 0
    for partition in reader.partitions():
        low, high = reader.watermarks(partition)
        for record in reader.read(partition, low, high):
            out.write(_describe(record, now, retention_days) + "\n")
            count += 1
    out.write(f"records={count} exit={EXIT_OK}\n")
    return EXIT_OK


def _replay_one(
    record: DlqRecord,
    producer: RawProducer,
    out: TextIO,
    now: datetime,
    retention_days: int,
) -> tuple[bool, bool]:
    """(replayed, produce_failed)."""
    position = f"partition={record.partition} offset={record.offset}"
    refusal: ReplayRefusal | None = record.refusal(now=now, inbox_retention_days=retention_days)
    if refusal is not None:
        out.write(f"{position} result=refused refusal={refusal.value}\n")
        return False, False
    source_topic = record.source_topic()
    if source_topic is None:  # refusal() already returned UNKNOWN_SOURCE_TOPIC for this case
        out.write(f"{position} result=refused refusal={ReplayRefusal.UNKNOWN_SOURCE_TOPIC.value}\n")
        return False, False
    error_code = producer.send(
        source_topic, key=record.key, value=record.value, headers=record.replay_headers()
    )
    if error_code is not None:
        out.write(f"{position} result=failed error_code={error_code}\n")
        return False, True
    out.write(f"{position} result=replayed topic={source_topic}\n")
    return True, False


def _replay_offset(
    reader: DlqReader,
    producer: RawProducer,
    out: TextIO,
    now: datetime,
    retention_days: int,
    *,
    partition: int,
    offset: int,
) -> int:
    if partition not in reader.partitions():
        out.write(f"partition={partition} result=failed error=no_such_partition\n")
        return EXIT_REFUSED_OR_FAILED
    low, high = reader.watermarks(partition)
    if not low <= offset < high:
        out.write(f"partition={partition} offset={offset} result=failed error=no_such_offset\n")
        return EXIT_REFUSED_OR_FAILED
    record = next(iter(reader.read(partition, offset, offset + 1)), None)
    if record is None or record.offset != offset:
        out.write(f"partition={partition} offset={offset} result=failed error=no_such_offset\n")
        return EXIT_REFUSED_OR_FAILED
    replayed, _ = _replay_one(record, producer, out, now, retention_days)
    return EXIT_OK if replayed else EXIT_REFUSED_OR_FAILED


def _replay_all(
    reader: DlqReader, producer: RawProducer, out: TextIO, now: datetime, retention_days: int
) -> int:
    replayed = refused = 0
    for partition in reader.partitions():
        low, high = reader.watermarks(partition)
        start = max(reader.committed(partition) or low, low)
        for record in reader.read(partition, start, high):
            ok, failed = _replay_one(record, producer, out, now, retention_days)
            if failed:
                out.write(f"replayed={replayed} refused={refused} exit={EXIT_REFUSED_OR_FAILED}\n")
                return EXIT_REFUSED_OR_FAILED
            # A refused record is passed too: refusing it again on every run would block the
            # records after it. It stays in the DLQ and can still be listed.
            reader.commit(partition, record.offset + 1)
            if ok:
                replayed += 1
            else:
                refused += 1
    status = EXIT_OK if refused == 0 else EXIT_REFUSED_OR_FAILED
    out.write(f"replayed={replayed} refused={refused} exit={status}\n")
    return status


def main(
    argv: Sequence[str] | None = None,
    *,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
    settings_factory: Callable[[], Settings] = Settings,
    clock: Clock | None = None,
) -> int:
    now = (clock or SystemClock()).now
    try:
        arguments = _parser().parse_args(argv)
    except SystemExit as exit_:
        return EXIT_USAGE if exit_.code else EXIT_OK
    try:
        settings = settings_factory()
    except ValidationError as error:
        fields = ", ".join(sorted({str(item["loc"][0]) for item in error.errors() if item["loc"]}))
        err.write(f"{PROGRAM}: invalid settings: {fields or 'unknown'}\n")
        return EXIT_USAGE
    retention_days = settings.inbox_retention_days
    reader = DlqReader.open(settings)
    try:
        if arguments.command == "list":
            return _list(reader, out, now(), retention_days)
        producer = RawProducer.from_settings(settings, REPLAY_PRODUCER_CLIENT_ID)
        try:
            if arguments.all:
                return _replay_all(reader, producer, out, now(), retention_days)
            return _replay_offset(
                reader,
                producer,
                out,
                now(),
                retention_days,
                partition=arguments.partition,
                offset=arguments.offset,
            )
        finally:
            producer.close()
    except DlqReadError as error:
        err.write(f"{PROGRAM}: {error}\n")
        return EXIT_REFUSED_OR_FAILED
    finally:
        reader.close()


if __name__ == "__main__":
    sys.exit(main())
