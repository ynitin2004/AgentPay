"""The DLQ: writing a dead letter, reading DLQ records, and the replay rules (ADR-142 (3), (4);
DATA_MODEL §20.7, §20.17 DM-23, DM-24).

A dead letter is the source record's key and value bytes unchanged, produced to
``agentpay.dlq.v1`` with the source headers (minus any earlier ``dlq_*``) plus the ``dlq_*``
headers below. ``DlqWriter.send`` returns ``True`` only after the broker acks, and the consumer
base commits the source offset only then.

Replay republishes a DLQ record to its ``dlq_source_topic`` with the same key, value (so the same
``event_id``) and source headers, plus ``dlq_replayed_from``. It is refused when the envelope does
not decode, or when ``occurred_at`` is older than ``INBOX_RETENTION_DAYS - 1`` days: the inbox
rows that dedupe a replay are purged after ``INBOX_RETENTION_DAYS``, so an older replay could
apply an effect twice. No database access lives here.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Final

from confluent_kafka import Consumer, KafkaError, KafkaException, Message, Producer, TopicPartition

from agentpay.application.consume_event import DeadLetter
from agentpay.events.catalogue import EVENT_TOPICS, Topic
from agentpay.events.envelope import Envelope, InvalidEnvelope, UnsupportedSchemaVersion, decode
from agentpay.events.payloads import format_instant
from agentpay.infrastructure.broker.config import (
    ADMIN_TIMEOUT_SECONDS,
    FLUSH_TIMEOUT_SECONDS,
    LIBRDKAFKA_LOGGER,
    bootstrap_servers,
    producer_config,
)
from agentpay.infrastructure.broker.producer import ProducerClient, report_from_delivery
from agentpay.infrastructure.settings import Settings

logger = logging.getLogger(__name__)

DLQ_TOPIC: Final = Topic.DLQ.value
DLQ_PRODUCER_CLIENT_ID: Final = "agentpay-dlq"
REPLAY_GROUP_ID: Final = "agentpay-dlq-replay"
"""The consumer group whose committed offset ``replay --all`` starts from."""

HEADER_PREFIX: Final = "dlq_"
REASON: Final = "dlq_reason"
CONSUMER: Final = "dlq_consumer"
SOURCE_TOPIC: Final = "dlq_source_topic"
SOURCE_PARTITION: Final = "dlq_source_partition"
SOURCE_OFFSET: Final = "dlq_source_offset"
ATTEMPTS: Final = "dlq_attempts"
ERROR_CLASS: Final = "dlq_error_class"
FAILED_AT: Final = "dlq_failed_at"
REPLAYED_FROM: Final = "dlq_replayed_from"

READ_TIMEOUT_SECONDS: Final = 30.0
"""Bound on reading a range of DLQ records."""

_EVENT_TOPIC_NAMES: Final = frozenset(topic.value for topic in EVENT_TOPICS)
# Header text printed by ``list`` must look like what the consumer base writes; anything else
# (a hand-made DLQ record) is shown as "?" rather than echoed.
_PRINTABLE = re.compile(r"[A-Za-z0-9._:-]{1,128}", re.ASCII)


def _ascii(value: object) -> bytes:
    return str(value).encode("ascii")


def dead_letter_headers(letter: DeadLetter) -> list[tuple[str, bytes]]:
    source = letter.message
    headers = [
        (name, value) for name, value in source.headers if not name.startswith(HEADER_PREFIX)
    ]
    headers.extend(
        [
            (REASON, _ascii(letter.reason.value)),
            (CONSUMER, _ascii(letter.consumer_name)),
            (SOURCE_TOPIC, source.topic.encode("utf-8")),
            (SOURCE_PARTITION, _ascii(source.partition)),
            (SOURCE_OFFSET, _ascii(source.offset)),
            (ATTEMPTS, _ascii(letter.attempts)),
            (ERROR_CLASS, _ascii(letter.error_class or "")),
            (FAILED_AT, _ascii(format_instant(letter.failed_at))),
        ]
    )
    return headers


class RawProducer:
    """Produces one record with raw key and value bytes and waits for its report. Separate from
    the publisher's ``BrokerProducer``, whose messages always carry an envelope and a text key;
    a dead letter carries whatever the source record held."""

    def __init__(
        self, client: ProducerClient, *, flush_timeout_seconds: float = FLUSH_TIMEOUT_SECONDS
    ) -> None:
        self._client = client
        self._flush_timeout_seconds = flush_timeout_seconds

    @classmethod
    def from_settings(cls, settings: Settings, client_id: str) -> RawProducer:
        return cls(
            Producer(producer_config(settings, client_id=client_id), logger=LIBRDKAFKA_LOGGER)
        )

    def send(
        self,
        topic: str,
        *,
        key: bytes | None,
        value: bytes | None,
        headers: Sequence[tuple[str, bytes]],
    ) -> str | None:
        """``None`` on an ack, else the librdkafka error code name. Never raises for a broker
        outage; the caller holds no database transaction."""
        reports: list[str | None] = []

        def on_delivery(error: KafkaError | None, delivered: Message[Any, Any] | None) -> None:
            reports.append(report_from_delivery(error, delivered).error_code)

        try:
            self._client.produce(
                topic,
                value=value,
                key=key,
                headers=[(name, header) for name, header in headers],
                on_delivery=on_delivery,
            )
        except BufferError:
            return "_QUEUE_FULL"
        except KafkaException as error:
            if error.args and isinstance(error.args[0], KafkaError):
                return str(error.args[0].name())
            return "_FAIL"
        self._client.flush(self._flush_timeout_seconds)
        if not reports:
            return "_MSG_TIMED_OUT"
        return reports[0]

    def close(self) -> int:
        return self._client.flush(self._flush_timeout_seconds)


class DlqWriter:
    """Implements ``agentpay.application.consume_event.DeadLetterSink``."""

    def __init__(self, producer: RawProducer) -> None:
        self._producer = producer

    @classmethod
    def from_settings(cls, settings: Settings) -> DlqWriter:
        return cls(RawProducer.from_settings(settings, DLQ_PRODUCER_CLIENT_ID))

    def send(self, letter: DeadLetter) -> bool:
        error_code = self._producer.send(
            DLQ_TOPIC,
            key=letter.message.key,
            value=letter.message.value,
            headers=dead_letter_headers(letter),
        )
        if error_code is not None:
            logger.warning("dlq.produce_failed", extra={"error_code": error_code})
            return False
        return True

    def close(self) -> int:
        return self._producer.close()


class ReplayRefusal(StrEnum):
    INVALID_ENVELOPE = "invalid_envelope"
    UNSUPPORTED_SCHEMA_VERSION = "unsupported_schema_version"
    TOO_OLD = "too_old"
    UNKNOWN_SOURCE_TOPIC = "unknown_source_topic"


def replay_age_limit(inbox_retention_days: int) -> timedelta:
    """ADR-142 (4): one day less than the inbox keeps its rows, so a replay finishes well before
    the row that dedupes it can be purged."""
    return timedelta(days=inbox_retention_days - 1)


@dataclass(frozen=True, slots=True)
class DlqRecord:
    partition: int
    offset: int
    key: bytes | None
    value: bytes | None
    headers: tuple[tuple[str, bytes], ...]

    def header(self, name: str) -> bytes | None:
        found: bytes | None = None
        for key, value in self.headers:
            if key == name:
                found = value
        return found

    def printable_header(self, name: str) -> str:
        raw = self.header(name)
        if raw is None:
            return "-"
        text = raw.decode("ascii", "replace")
        return text if _PRINTABLE.fullmatch(text) else "?"

    def envelope(self) -> Envelope | ReplayRefusal:
        if self.value is None:
            return ReplayRefusal.INVALID_ENVELOPE
        try:
            return decode(self.value)
        except UnsupportedSchemaVersion:
            return ReplayRefusal.UNSUPPORTED_SCHEMA_VERSION
        except InvalidEnvelope:
            return ReplayRefusal.INVALID_ENVELOPE

    def source_topic(self) -> str | None:
        raw = self.header(SOURCE_TOPIC)
        if raw is None:
            return None
        text = raw.decode("utf-8", "replace")
        return text if text in _EVENT_TOPIC_NAMES else None

    def refusal(self, *, now: datetime, inbox_retention_days: int) -> ReplayRefusal | None:
        """Why this record must not be replayed, or ``None``."""
        envelope = self.envelope()
        if isinstance(envelope, ReplayRefusal):
            return envelope
        if now - envelope.occurred_at > replay_age_limit(inbox_retention_days):
            return ReplayRefusal.TOO_OLD
        if self.source_topic() is None:
            return ReplayRefusal.UNKNOWN_SOURCE_TOPIC
        return None

    def replay_headers(self) -> list[tuple[str, bytes]]:
        headers = [
            (name, value) for name, value in self.headers if not name.startswith(HEADER_PREFIX)
        ]
        headers.append((REPLAYED_FROM, _ascii(f"{DLQ_TOPIC}:{self.partition}:{self.offset}")))
        return headers


class DlqReadError(RuntimeError):
    """The DLQ could not be read in time. The message holds code names only."""


def _code_name(error: KafkaError | KafkaException) -> str:
    if isinstance(error, KafkaException):
        if error.args and isinstance(error.args[0], KafkaError):
            return str(error.args[0].name())
        return type(error).__name__
    return str(error.name())


def _record(message: Message[Any, Any]) -> DlqRecord:
    raw_headers = message.headers() or []
    pairs = raw_headers.items() if isinstance(raw_headers, dict) else raw_headers
    headers = tuple(
        (str(name), value if isinstance(value, bytes) else str(value or "").encode("utf-8"))
        for name, value in pairs
    )
    return DlqRecord(
        partition=int(message.partition() or 0),
        offset=int(message.offset() or 0),
        key=message.key(),
        value=message.value(),
        headers=headers,
    )


class DlqReader:
    """Reads DLQ records by offset and keeps the replay group's position. Assigns partitions
    explicitly (no group rebalance); commits only through ``commit``."""

    def __init__(self, client: Consumer) -> None:
        self._client = client

    @classmethod
    def open(cls, settings: Settings, *, group_id: str = REPLAY_GROUP_ID) -> DlqReader:
        config = {
            "bootstrap.servers": bootstrap_servers(settings),
            "group.id": group_id,
            "client.id": "agentpay-dlq-replay",
            "enable.auto.commit": False,
            "enable.auto.offset.store": False,
            "auto.offset.reset": "earliest",
        }
        return cls(Consumer(config, logger=LIBRDKAFKA_LOGGER))

    def partitions(self) -> list[int]:
        try:
            metadata = self._client.list_topics(DLQ_TOPIC, timeout=ADMIN_TIMEOUT_SECONDS)
        except KafkaException as error:
            raise DlqReadError(f"cannot read DLQ metadata: {_code_name(error)}") from None
        topic = metadata.topics.get(DLQ_TOPIC)
        if topic is None or topic.error is not None:
            raise DlqReadError("the DLQ topic does not exist")
        return sorted(int(partition) for partition in topic.partitions)

    def watermarks(self, partition: int) -> tuple[int, int]:
        try:
            low, high = self._client.get_watermark_offsets(
                TopicPartition(DLQ_TOPIC, partition), timeout=ADMIN_TIMEOUT_SECONDS, cached=False
            )
        except KafkaException as error:
            raise DlqReadError(f"cannot read DLQ offsets: {_code_name(error)}") from None
        return int(low), int(high)

    def committed(self, partition: int) -> int | None:
        try:
            [found] = self._client.committed(
                [TopicPartition(DLQ_TOPIC, partition)], timeout=ADMIN_TIMEOUT_SECONDS
            )
        except KafkaException as error:
            raise DlqReadError(f"cannot read the replay position: {_code_name(error)}") from None
        return found.offset if found.offset >= 0 else None

    def commit(self, partition: int, next_offset: int) -> None:
        try:
            committed = self._client.commit(
                offsets=[TopicPartition(DLQ_TOPIC, partition, next_offset)], asynchronous=False
            )
        except KafkaException as error:
            raise DlqReadError(f"cannot commit the replay position: {_code_name(error)}") from None
        for found in committed:
            if found.error is not None:
                raise DlqReadError(f"cannot commit the replay position: {_code_name(found.error)}")

    def read(self, partition: int, start: int, end: int) -> Iterator[DlqRecord]:
        """Records with ``start <= offset < end`` in offset order."""
        if start >= end:
            return
        self._client.assign([TopicPartition(DLQ_TOPIC, partition, start)])
        deadline = time.monotonic() + READ_TIMEOUT_SECONDS
        try:
            while True:
                if time.monotonic() > deadline:
                    raise DlqReadError("timed out reading the DLQ")
                message = self._client.poll(1.0)
                if message is None:
                    continue
                error = message.error()
                if error is not None:
                    if error.code() == KafkaError._PARTITION_EOF:
                        continue
                    raise DlqReadError(f"cannot read the DLQ: {_code_name(error)}")
                record = _record(message)
                if record.offset >= start:
                    yield record
                    deadline = time.monotonic() + READ_TIMEOUT_SECONDS
                if record.offset >= end - 1:
                    return
        finally:
            self._client.unassign()

    def close(self) -> None:
        self._client.close()
