"""The outbox publisher (task M6-03; ADR-141; DATA_MODEL §20.6).

One batch is three steps, and no database transaction or connection is held across the broker:

- **P1 claim** (``OutboxStore.claim_due``, its own transaction): up to 100 due unpublished rows,
  ``FOR UPDATE SKIP LOCKED``, get ``attempt_count + 1`` and ``next_attempt_at = now + lease``.
  The lease is durable, so a crash anywhere later only delays the rows until it ends (P-2…P-4).
- **P2 produce** (``EventProducer.send_batch``): the rows, sorted by ``(created_at, event_id)``,
  as strict envelopes with the ADR-138 headers, keyed by aggregate ID. Each message gets an ack or
  a librdkafka error code name; a broker outage is a report, never an exception.
- **P3 mark / P4 retry** (``OutboxStore.settle``, one short transaction): acked rows get
  ``published_at`` where still unpublished (no fence: an ack proves the broker holds a copy,
  whoever claimed); failed rows get a full-jitter delay and a fixed ``last_error_code``, fenced on
  the ``attempt_count`` this claim set, so a publisher that stalled past its lease cannot move a
  row another publisher has re-claimed (F-100).

``run_publisher`` is the P4 loop: claimed rows → next batch at once; nothing due → wait the poll
interval; a batch with any failure → wait ``uniform(0, min(60, 2^(k-1)))`` s for ``k``
consecutive failed batches; the store unreachable → log and wait one interval (P-6). It refreshes
the backlog gauges every 5 s, during waits too, so the backlog alert keeps seeing numbers while
the broker is down. Nothing is ever dropped: there is no attempt limit and no publisher DLQ.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final, Protocol

from agentpay.application.ports import Clock
from agentpay.events.backoff import PUBLISHER_BACKOFF, Backoff, RandomSource
from agentpay.events.catalogue import AggregateType, EventType
from agentpay.events.envelope import (
    Envelope,
    InvalidEnvelope,
    UnsupportedSchemaVersion,
    encode,
    kafka_headers,
)
from agentpay.events.payloads import JsonValue

logger = logging.getLogger(__name__)

CLAIM_BATCH_SIZE: Final = 100
"""Rows per P1 claim (§20.6; a code constant, not a setting)."""

BACKLOG_REFRESH_SECONDS: Final = 5.0
"""How often the backlog gauges are refreshed (§20.6)."""

FATAL_ERROR_CODE: Final = "_FATAL"
"""librdkafka's code for a fatal producer error."""

ENVELOPE_INVALID_CODE: Final = "ENVELOPE_INVALID"
"""Logged (not stored) when a row cannot be turned into an envelope; stored as
``DELIVERY_REJECTED``. Not a librdkafka code: the row never reached the producer."""


class OutboxErrorCode(StrEnum):
    """``outbox_events.last_error_code`` values (``outbox_events_last_error_code_valid``)."""

    BROKER_UNAVAILABLE = "BROKER_UNAVAILABLE"
    DELIVERY_TIMEOUT = "DELIVERY_TIMEOUT"
    DELIVERY_REJECTED = "DELIVERY_REJECTED"

    @property
    def cause(self) -> str:
        """The ``agentpay_outbox_publish_failures_total{cause}`` label."""
        return self.value.lower()


_BROKER_UNAVAILABLE_CODES: Final = frozenset({"_TRANSPORT", "_ALL_BROKERS_DOWN", "_RESOLVE"})
_DELIVERY_TIMEOUT_CODES: Final = frozenset({"_MSG_TIMED_OUT"})


def error_code_for(librdkafka_code: str) -> OutboxErrorCode:
    """§20.6: ``_TRANSPORT``, ``_ALL_BROKERS_DOWN``, ``_RESOLVE`` → ``BROKER_UNAVAILABLE``;
    ``_MSG_TIMED_OUT`` → ``DELIVERY_TIMEOUT``; any other code → ``DELIVERY_REJECTED``."""
    if librdkafka_code in _BROKER_UNAVAILABLE_CODES:
        return OutboxErrorCode.BROKER_UNAVAILABLE
    if librdkafka_code in _DELIVERY_TIMEOUT_CODES:
        return OutboxErrorCode.DELIVERY_TIMEOUT
    return OutboxErrorCode.DELIVERY_REJECTED


# ---- ports -----------------------------------------------------------------------------------


class OutboxStoreUnavailable(Exception):
    """The store could not complete a statement (PostgreSQL down, lock timeout, any database
    error). The message holds the underlying error's class name only."""


@dataclass(frozen=True, slots=True)
class ClaimedEvent:
    """One row P1 returned, with the ``attempt_count`` this claim set (the P4 fence)."""

    event_id: uuid.UUID
    tenant_id: uuid.UUID
    aggregate_type: str
    aggregate_id: uuid.UUID
    event_type: str
    schema_version: int
    topic: str
    correlation_id: str
    trace_context: str | None
    payload: Mapping[str, JsonValue]
    """As the database returned it; ``Envelope`` validates it against the §20.4 schema."""
    created_at: datetime
    attempt_count: int


@dataclass(frozen=True, slots=True)
class RetrySchedule:
    """One P4 row: due again ``delay_seconds`` after ``now``, if still at ``attempt_count``."""

    event_id: uuid.UUID
    attempt_count: int
    delay_seconds: float
    error_code: OutboxErrorCode


@dataclass(frozen=True, slots=True)
class SettleResult:
    published: frozenset[uuid.UUID]
    """Rows P3 marked (acked and still unpublished)."""
    rescheduled: frozenset[uuid.UUID]
    """Rows P4 moved (the fence still held)."""


@dataclass(frozen=True, slots=True)
class Backlog:
    unpublished: int
    oldest_created_at: datetime | None


class OutboxStore(Protocol):
    """``infrastructure/db/outbox_store.py``. Every method is one short transaction of its own,
    committed before it returns; none is open while the producer runs."""

    def claim_due(
        self, *, now: datetime, lease_seconds: int, limit: int
    ) -> Sequence[ClaimedEvent]: ...

    def settle(
        self, *, now: datetime, acked: Sequence[uuid.UUID], retries: Sequence[RetrySchedule]
    ) -> SettleResult: ...

    def backlog(self) -> Backlog: ...


@dataclass(frozen=True, slots=True)
class OutboundMessage:
    topic: str
    key: str
    value: bytes
    headers: tuple[tuple[str, bytes], ...]


class DeliveryResult(Protocol):
    """``error_code`` is ``None`` for an ack, else the librdkafka code name."""

    @property
    def error_code(self) -> str | None: ...


class EventProducer(Protocol):
    def send_batch(self, messages: Sequence[OutboundMessage]) -> Sequence[DeliveryResult]:
        """One result per message, in input order; never raises for a broker outage."""
        ...

    def close(self) -> int:
        """Bounded flush; returns the count left undelivered."""
        ...


class PublisherMetrics(Protocol):
    """``agentpay.observability.metrics.OutboxPublisherMetrics`` matches."""

    def set_backlog(self, *, unpublished: int, oldest_age_seconds: float) -> None: ...

    def record_published(self, topic: str, count: int = 1) -> None: ...

    def record_failure(self, cause: str, count: int = 1) -> None: ...


class StopSignal(Protocol):
    """``threading.Event`` matches."""

    def is_set(self) -> bool: ...

    def wait(self, timeout: float | None = None) -> bool: ...


# ---- one batch ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BatchResult:
    claimed: int
    published: int
    """Rows this batch marked published."""
    failed: int
    """Rows whose delivery failed (rescheduled, or fenced off because another claim moved on)."""
    producer_rebuilt: bool

    @property
    def any_failure(self) -> bool:
        return self.failed > 0


def _envelope(row: ClaimedEvent) -> Envelope:
    try:
        event_type = EventType(row.event_type)
        aggregate_type = AggregateType(row.aggregate_type)
    except ValueError:
        raise InvalidEnvelope("event or aggregate type is not in the catalogue") from None
    return Envelope(
        event_id=row.event_id,
        event_type=event_type,
        schema_version=row.schema_version,
        tenant_id=row.tenant_id,
        aggregate_type=aggregate_type,
        aggregate_id=row.aggregate_id,
        occurred_at=row.created_at,
        correlation_id=row.correlation_id,
        payload=row.payload,
    )


def _message(row: ClaimedEvent) -> OutboundMessage:
    envelope = _envelope(row)
    return OutboundMessage(
        topic=row.topic,
        key=envelope.key,
        value=encode(envelope),
        headers=tuple(kafka_headers(envelope, traceparent=row.trace_context)),
    )


class OutboxPublisher:
    """P1 to P3/P4 for one batch. Not thread-safe: one per process (the producer it holds is one
    long-lived idempotent producer)."""

    def __init__(
        self,
        *,
        store: OutboxStore,
        producer_factory: Callable[[], EventProducer],
        clock: Clock,
        rng: RandomSource,
        metrics: PublisherMetrics,
        lease_seconds: int,
        batch_size: int = CLAIM_BATCH_SIZE,
        backoff: Backoff = PUBLISHER_BACKOFF,
    ) -> None:
        if type(lease_seconds) is not int or lease_seconds < 1:
            raise ValueError("lease_seconds must be a positive integer")
        if type(batch_size) is not int or batch_size < 1:
            raise ValueError("batch_size must be a positive integer")
        self._store = store
        self._producer_factory = producer_factory
        self._producer = producer_factory()
        self._clock = clock
        self._rng = rng
        self._metrics = metrics
        self._lease_seconds = lease_seconds
        self._batch_size = batch_size
        self._backoff = backoff

    def publish_batch(self) -> BatchResult:
        """Raises ``OutboxStoreUnavailable`` when P1 or P3/P4 cannot complete; whatever P1 had
        committed is then recovered by the lease (P-2…P-4)."""
        claimed = self._store.claim_due(
            now=self._clock.now(), lease_seconds=self._lease_seconds, limit=self._batch_size
        )
        if not claimed:
            return BatchResult(claimed=0, published=0, failed=0, producer_rebuilt=False)
        rows = sorted(claimed, key=lambda row: (row.created_at, row.event_id))

        failures: dict[uuid.UUID, str] = {}
        sendable: list[tuple[ClaimedEvent, OutboundMessage]] = []
        for row in rows:
            try:
                sendable.append((row, _message(row)))
            except (InvalidEnvelope, UnsupportedSchemaVersion, ValueError) as error:
                # A row the database accepted but this code cannot encode is a bug, not a
                # broker answer. It is kept and retried like any rejection, so a fixed
                # deployment publishes it; reconciliation (g) reports it meanwhile.
                logger.error(
                    "outbox.event_unencodable",
                    extra={"event_id": str(row.event_id), "error_class": type(error).__name__},
                )
                failures[row.event_id] = ENVELOPE_INVALID_CODE

        # P2: no transaction is open and the store holds no connection here.
        results = self._producer.send_batch([message for _, message in sendable])
        if len(results) != len(sendable):
            raise RuntimeError("the producer returned a different number of delivery results")
        acked: list[uuid.UUID] = []
        for (row, _), result in zip(sendable, results, strict=True):
            if result.error_code is None:
                acked.append(row.event_id)
            else:
                failures[row.event_id] = result.error_code

        retries: list[RetrySchedule] = []
        for row in rows:
            code = failures.get(row.event_id)
            if code is None:
                continue
            if code == ENVELOPE_INVALID_CODE:
                stored = OutboxErrorCode.DELIVERY_REJECTED
            else:
                stored = error_code_for(code)
                if stored is OutboxErrorCode.DELIVERY_REJECTED:
                    logger.error(
                        "outbox.delivery_rejected",
                        extra={"event_id": str(row.event_id), "librdkafka_code": code},
                    )
            retries.append(
                RetrySchedule(
                    event_id=row.event_id,
                    attempt_count=row.attempt_count,
                    delay_seconds=self._backoff.delay(row.attempt_count, self._rng),
                    error_code=stored,
                )
            )

        rebuilt = False
        if FATAL_ERROR_CODE in failures.values():
            # A fatal error leaves an idempotent librdkafka producer unusable: every later
            # produce fails with _FATAL until the process makes a new one (its producer ID and
            # sequence state cannot be repaired in place). Rebuilding before the next batch
            # keeps the publisher draining without a restart; the new producer ID loses the
            # broker-side dedupe of the old one's in-flight messages, which only means possible
            # duplicates, and consumers dedupe by event_id (ADR-142).
            self._rebuild_producer()
            rebuilt = True

        settled = self._store.settle(now=self._clock.now(), acked=acked, retries=retries)

        by_topic: dict[str, int] = {}
        for row in rows:
            if row.event_id in settled.published:
                by_topic[row.topic] = by_topic.get(row.topic, 0) + 1
        for topic, count in sorted(by_topic.items()):
            self._metrics.record_published(topic, count)
        by_cause: dict[str, int] = {}
        for retry in retries:
            if retry.event_id in settled.rescheduled:
                cause = retry.error_code.cause
                by_cause[cause] = by_cause.get(cause, 0) + 1
        for cause, count in sorted(by_cause.items()):
            self._metrics.record_failure(cause, count)

        return BatchResult(
            claimed=len(rows),
            published=len(settled.published),
            failed=len(retries),
            producer_rebuilt=rebuilt,
        )

    def refresh_backlog(self) -> None:
        """Set both backlog gauges from one index-only read. Raises ``OutboxStoreUnavailable``."""
        backlog = self._store.backlog()
        age = 0.0
        if backlog.oldest_created_at is not None:
            age = max((self._clock.now() - backlog.oldest_created_at).total_seconds(), 0.0)
        self._metrics.set_backlog(unpublished=backlog.unpublished, oldest_age_seconds=age)

    def close(self) -> int:
        return self._producer.close()

    def _rebuild_producer(self) -> None:
        old = self._producer
        self._producer = self._producer_factory()
        logger.warning("outbox.producer_rebuilt", extra={"librdkafka_code": FATAL_ERROR_CODE})
        try:
            old.close()
        except Exception as error:
            # The old producer is discarded either way; a failure to flush it must not stop
            # the publisher from using the new one (its rows are retried after the lease).
            logger.warning(
                "outbox.producer_close_failed", extra={"error_class": type(error).__name__}
            )


# ---- the loop ----------------------------------------------------------------------------------


Monotonic = Callable[[], float]


class _Gauges:
    """Backlog refresh at most every ``BACKLOG_REFRESH_SECONDS`` of monotonic time."""

    def __init__(self, publisher: OutboxPublisher, monotonic: Monotonic) -> None:
        self._publisher = publisher
        self._monotonic = monotonic
        self._next_at: float | None = None

    def refresh_if_due(self) -> None:
        now = self._monotonic()
        if self._next_at is not None and now < self._next_at:
            return
        self._next_at = now + BACKLOG_REFRESH_SECONDS
        try:
            self._publisher.refresh_backlog()
        except OutboxStoreUnavailable as error:
            logger.warning("outbox.backlog_refresh_failed", extra={"error_class": str(error)})

    def seconds_until_due(self) -> float:
        if self._next_at is None:
            return 0.0
        return max(self._next_at - self._monotonic(), 0.0)


def run_publisher(
    publisher: OutboxPublisher,
    *,
    poll_interval_seconds: float,
    stop: StopSignal,
    rng: RandomSource,
    monotonic: Monotonic,
    prepare: Callable[[], bool] | None = None,
    backoff: Backoff = PUBLISHER_BACKOFF,
) -> None:
    """Run batches until ``stop`` is set (see the module docstring).

    ``prepare`` runs before each batch until it first returns ``True`` (the composition root's
    topic check); a ``False`` counts as a failed batch, so it is retried with the loop backoff
    while the gauges keep refreshing. Any exception other than ``OutboxStoreUnavailable`` is a
    bug and ends the process.
    """
    if poll_interval_seconds <= 0:
        raise ValueError("poll_interval_seconds must be positive")
    gauges = _Gauges(publisher, monotonic)
    pending_prepare = prepare
    # k of §20.6. Only a batch that claimed rows and delivered them all resets it; an empty
    # claim does not, because the failed rows of an outage are simply not due yet.
    failed_batches = 0

    def wait(seconds: float) -> None:
        deadline = monotonic() + seconds
        while not stop.is_set():
            gauges.refresh_if_due()
            remaining = deadline - monotonic()
            if remaining <= 0:
                return
            stop.wait(min(remaining, max(gauges.seconds_until_due(), 0.001)))

    while not stop.is_set():
        gauges.refresh_if_due()
        if pending_prepare is not None:
            if not pending_prepare():
                failed_batches += 1
                wait(backoff.delay(failed_batches, rng))
                continue
            pending_prepare = None
        try:
            result = publisher.publish_batch()
        except OutboxStoreUnavailable as error:
            logger.warning("outbox.store_unavailable", extra={"error_class": str(error)})
            wait(poll_interval_seconds)
            continue
        if result.claimed == 0:
            wait(poll_interval_seconds)
        elif result.any_failure:
            failed_batches += 1
            logger.info(
                "outbox.batch_failed",
                extra={
                    "claimed": result.claimed,
                    "published": result.published,
                    "failed": result.failed,
                    "consecutive_failed_batches": failed_batches,
                },
            )
            wait(backoff.delay(failed_batches, rng))
        else:
            failed_batches = 0
