"""The consumer base: one broker message, start to offset commit (ADR-142; DATA_MODEL §20.7).

Per message: strict decode; an envelope that does not decode goes to the DLQ at once
(``invalid_envelope``); an event type this consumer does not handle is ``ignored`` (offset
committed, nothing else); a handled type at a version this code cannot read goes to the DLQ
(``unsupported_schema_version``). Otherwise ``process`` runs one database transaction: the inbox
insert (``ON CONFLICT DO NOTHING``) and, only if it inserted, the handler's effect; a conflict is a
``duplicate`` and rolls back. The offset is committed only after that transaction commits.

A failing transaction is retried in process with ``CONSUMER_BACKOFF`` up to ``max_attempts``,
then the original record goes to the DLQ (``handler_failed``). The source offset is committed
only after the DLQ acks; while the DLQ cannot be written the offset stays uncommitted and the DLQ
produce is retried, so nothing is dropped (C-e). A stop request during a wait returns
``STOPPED`` with the offset uncommitted: the record is redelivered after restart.

No broker call happens inside the database transaction: decoding, the transaction, the offset
commit and the DLQ produce are strictly sequential, and the transaction has ended before either
broker call starts (AGENTS.md).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final, Protocol, TypeVar
from uuid import UUID

from agentpay.application.ports import Clock
from agentpay.events.backoff import CONSUMER_BACKOFF, Backoff, RandomSource
from agentpay.events.catalogue import EventType
from agentpay.events.envelope import (
    Envelope,
    InvalidEnvelope,
    UnsupportedSchemaVersion,
    decode,
)

logger = logging.getLogger(__name__)

LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""``SET LOCAL lock_timeout`` in every consumer transaction (DATA_MODEL §20.1)."""


class ConsumeOutcome(StrEnum):
    """What happened to one message. All but ``STOPPED`` end with the offset committed and are
    the ``agentpay_consumer_events_total`` outcomes of the same name."""

    PROCESSED = "processed"
    DUPLICATE = "duplicate"
    IGNORED = "ignored"
    DEAD_LETTERED = "dead_lettered"
    STOPPED = "stopped"


RETRIED_OUTCOME: Final = "retried"
"""Counted once per failed attempt that is followed by another attempt."""


class DlqReason(StrEnum):
    INVALID_ENVELOPE = "invalid_envelope"
    UNSUPPORTED_SCHEMA_VERSION = "unsupported_schema_version"
    HANDLER_FAILED = "handler_failed"


@dataclass(frozen=True, slots=True)
class ReceivedMessage:
    """One record as the broker delivered it. ``key`` and ``value`` are the raw bytes, kept so a
    DLQ record carries them unchanged (ADR-142 (3))."""

    topic: str
    partition: int
    offset: int
    key: bytes | None
    value: bytes | None
    headers: tuple[tuple[str, bytes], ...]


@dataclass(frozen=True, slots=True)
class DeadLetter:
    """A DLQ record to write. ``error_class`` is an exception class name only, never its
    message, which can carry row values (ADR-142 (3))."""

    message: ReceivedMessage
    reason: DlqReason
    consumer_name: str
    attempts: int
    error_class: str | None
    failed_at: datetime


class OffsetCommitFailed(RuntimeError):
    """The broker did not confirm an offset commit. Raised by ``MessageSource.commit``."""


class MessageSource(Protocol):
    """The consumer's broker side (``infrastructure.broker.consumer.BrokerConsumer``)."""

    def poll(self, timeout_seconds: float) -> ReceivedMessage | None:
        """The next record, or ``None`` when none arrived within the timeout."""
        ...

    def commit(self, message: ReceivedMessage) -> None:
        """Commit the offset after ``message`` synchronously; ``OffsetCommitFailed`` if the
        broker does not confirm it."""
        ...


class DeadLetterSink(Protocol):
    """``infrastructure.broker.dlq.DlqWriter``."""

    def send(self, letter: DeadLetter) -> bool:
        """Produce to the DLQ topic and wait for the ack; ``True`` only on an ack."""
        ...


class InboxTransaction(Protocol):
    """The open consumer transaction. Handlers write their effect through the same object (the
    SQL adapter exposes its connection), so effect and inbox row commit together."""

    def insert_inbox_row(
        self, *, consumer_name: str, event_id: UUID, event_type: EventType, processed_at: datetime
    ) -> bool:
        """``INSERT ... ON CONFLICT ON CONSTRAINT consumer_inbox_pkey DO NOTHING``; ``True`` when
        the row was inserted, ``False`` on a conflict (already processed)."""
        ...


TxT_co = TypeVar("TxT_co", bound=InboxTransaction, covariant=True)
TxT_contra = TypeVar("TxT_contra", bound=InboxTransaction, contravariant=True)


class InboxStore(Protocol[TxT_co]):
    def transaction(self) -> AbstractContextManager[TxT_co]:
        """One database transaction: committed when the block exits normally, rolled back when
        it raises. The commit itself raising counts as a failed attempt."""
        ...


class EventHandler(Protocol[TxT_contra]):
    """A consumer's effect. ``apply`` runs inside the inbox transaction, after the inbox row, and
    takes its locks after it (DATA_MODEL §20.12). It makes no network call."""

    @property
    def event_types(self) -> frozenset[EventType]:
        """The event types this consumer handles; others are ``ignored``."""
        ...

    def apply(self, envelope: Envelope, tx: TxT_contra) -> None: ...


class ConsumerEventCounter(Protocol):
    """``observability.metrics.ConsumerMetrics`` satisfies this structurally."""

    def record(self, consumer: str, outcome: str) -> None: ...

    def record_dead_letter(self, consumer: str, reason: str) -> None: ...


class _AlreadyProcessed(Exception):
    """Raised inside the transaction block on an inbox conflict, so the store rolls back."""


def process[TxT: InboxTransaction](
    envelope: Envelope,
    consumer_name: str,
    handler: EventHandler[TxT],
    store: InboxStore[TxT],
    *,
    now: datetime,
) -> ConsumeOutcome:
    """Inbox insert and the handler's effect in one transaction (§20.7). Returns ``PROCESSED``
    after the commit or ``DUPLICATE`` after a rollback; any other failure raises."""
    try:
        with store.transaction() as tx:
            inserted = tx.insert_inbox_row(
                consumer_name=consumer_name,
                event_id=envelope.event_id,
                event_type=envelope.event_type,
                processed_at=now,
            )
            if not inserted:
                raise _AlreadyProcessed
            handler.apply(envelope, tx)
    except _AlreadyProcessed:
        return ConsumeOutcome.DUPLICATE
    return ConsumeOutcome.PROCESSED


@dataclass(frozen=True, slots=True)
class Decoded:
    envelope: Envelope


@dataclass(frozen=True, slots=True)
class Ignore:
    pass


@dataclass(frozen=True, slots=True)
class DeadLetterNow:
    reason: DlqReason


def classify(
    value: bytes | None, handled: frozenset[EventType]
) -> Decoded | Ignore | DeadLetterNow:
    """The decode step of ADR-142 (1): invalid → DLQ, unhandled type → ignore, unsupported
    version of a handled type → DLQ, else the envelope."""
    if value is None:
        return DeadLetterNow(DlqReason.INVALID_ENVELOPE)
    try:
        envelope = decode(value)
    except UnsupportedSchemaVersion as error:
        if error.event_type not in handled:
            return Ignore()
        return DeadLetterNow(DlqReason.UNSUPPORTED_SCHEMA_VERSION)
    except InvalidEnvelope:
        return DeadLetterNow(DlqReason.INVALID_ENVELOPE)
    if envelope.event_type not in handled:
        return Ignore()
    return Decoded(envelope)


class EventConsumer[TxT: InboxTransaction]:
    """One named consumer (a ``consumer_inbox.consumer_name`` and its consumer group). Not
    thread-safe: one loop calls it."""

    def __init__(
        self,
        *,
        consumer_name: str,
        handler: EventHandler[TxT],
        store: InboxStore[TxT],
        source: MessageSource,
        dead_letters: DeadLetterSink,
        metrics: ConsumerEventCounter,
        clock: Clock,
        rng: RandomSource,
        sleep: Callable[[float], None],
        max_attempts: int,
        should_stop: Callable[[], bool] = lambda: False,
        backoff: Backoff = CONSUMER_BACKOFF,
    ) -> None:
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        self._name = consumer_name
        self._handler = handler
        self._handled = frozenset(handler.event_types)
        self._store = store
        self._source = source
        self._dead_letters = dead_letters
        self._metrics = metrics
        self._clock = clock
        self._rng = rng
        self._sleep = sleep
        self._max_attempts = max_attempts
        self._should_stop = should_stop
        self._backoff = backoff

    @property
    def consumer_name(self) -> str:
        return self._name

    def poll_once(self, timeout_seconds: float) -> ConsumeOutcome | None:
        """Wait up to ``timeout_seconds`` for one record and handle it; ``None`` when none came
        (the execution worker runs its poll iteration then, ADR-143)."""
        message = self._source.poll(timeout_seconds)
        if message is None:
            return None
        return self.handle(message)

    def run(self, *, poll_timeout_seconds: float) -> None:
        """Handle records until ``should_stop`` is true."""
        while not self._should_stop():
            self.poll_once(poll_timeout_seconds)

    def handle(self, message: ReceivedMessage) -> ConsumeOutcome:
        decision = classify(message.value, self._handled)
        if isinstance(decision, DeadLetterNow):
            return self._dead_letter(message, decision.reason, attempts=0, error_class=None)
        if isinstance(decision, Ignore):
            return self._finish(message, ConsumeOutcome.IGNORED)
        return self._apply(message, decision.envelope)

    def _apply(self, message: ReceivedMessage, envelope: Envelope) -> ConsumeOutcome:
        error_class: str | None = None
        for attempt in range(1, self._max_attempts + 1):
            try:
                outcome = process(
                    envelope, self._name, self._handler, self._store, now=self._clock.now()
                )
            # Every failure of the transaction (database down, lock timeout, a handler error)
            # is retried the same way and finally dead-lettered; only the class name is kept.
            except Exception as error:
                error_class = type(error).__name__
                logger.warning(
                    "consumer.attempt_failed",
                    extra={
                        "consumer": self._name,
                        "event_id": str(envelope.event_id),
                        "event_type": envelope.event_type.value,
                        "attempt": attempt,
                        "error_class": error_class,
                    },
                )
                if attempt == self._max_attempts:
                    break
                self._metrics.record(self._name, RETRIED_OUTCOME)
                if self._wait(self._backoff.delay(attempt, self._rng)):
                    return ConsumeOutcome.STOPPED
                continue
            return self._finish(message, outcome)
        return self._dead_letter(
            message, DlqReason.HANDLER_FAILED, attempts=self._max_attempts, error_class=error_class
        )

    def _dead_letter(
        self,
        message: ReceivedMessage,
        reason: DlqReason,
        *,
        attempts: int,
        error_class: str | None,
    ) -> ConsumeOutcome:
        letter = DeadLetter(
            message=message,
            reason=reason,
            consumer_name=self._name,
            attempts=attempts,
            error_class=error_class,
            failed_at=self._clock.now(),
        )
        failures = 0
        while not self._dead_letters.send(letter):
            failures += 1
            logger.warning(
                "consumer.dlq_unavailable",
                extra={
                    "consumer": self._name,
                    "source_topic": message.topic,
                    "source_partition": message.partition,
                    "source_offset": message.offset,
                    "failures": failures,
                },
            )
            if self._wait(self._backoff.delay(failures, self._rng)):
                return ConsumeOutcome.STOPPED
        self._metrics.record_dead_letter(self._name, reason.value)
        logger.warning(
            "consumer.dead_lettered",
            extra={
                "consumer": self._name,
                "reason": reason.value,
                "source_topic": message.topic,
                "source_partition": message.partition,
                "source_offset": message.offset,
                "attempts": attempts,
                "error_class": error_class,
            },
        )
        return self._finish(message, ConsumeOutcome.DEAD_LETTERED)

    def _finish(self, message: ReceivedMessage, outcome: ConsumeOutcome) -> ConsumeOutcome:
        try:
            self._source.commit(message)
        except OffsetCommitFailed as error:
            # The work is durable (database commit or DLQ ack); an uncommitted offset only means
            # a redelivery, which the inbox dedupes. A later commit covers this offset too.
            logger.warning(
                "consumer.offset_commit_failed",
                extra={
                    "consumer": self._name,
                    "source_topic": message.topic,
                    "source_partition": message.partition,
                    "source_offset": message.offset,
                    "error_class": type(error).__name__,
                },
            )
        self._metrics.record(self._name, outcome.value)
        return outcome

    def _wait(self, seconds: float) -> bool:
        """Sleep, then report whether a stop was requested."""
        if self._should_stop():
            return True
        self._sleep(seconds)
        return self._should_stop()
