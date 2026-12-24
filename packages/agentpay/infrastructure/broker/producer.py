"""The producer wrapper the outbox publisher's P2 step uses (ADR-141; DATA_MODEL §20.6).

It produces messages with their key and headers unchanged, waits a bounded time for every
delivery report, and returns one ``DeliveryReport`` per message in input order: an ack with its
partition and offset, or the librdkafka error code name (``_MSG_TIMED_OUT``, ``_TRANSPORT``, ...).
A broker outage is a report, never an exception and never a hang. Mapping codes to outbox causes
(``BROKER_UNAVAILABLE``, ``DELIVERY_TIMEOUT``, ``DELIVERY_REJECTED``) is the publisher's job.

The caller holds no database transaction or connection while calling ``send``/``send_batch``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Protocol

from confluent_kafka import KafkaError, KafkaException, Message, Producer

from agentpay.infrastructure.broker.config import (
    FLUSH_TIMEOUT_SECONDS,
    LIBRDKAFKA_LOGGER,
    producer_config,
)
from agentpay.infrastructure.settings import Settings

if TYPE_CHECKING:
    # ``Message`` is generic only in the stubs; the C type is not subscriptable at runtime.
    DeliveryCallback = Callable[[KafkaError | None, Message[Any, Any] | None], None]

PENDING_AFTER_FLUSH: Final = "_MSG_TIMED_OUT"
"""Reported for a message still without a report when the flush bound ends. The delivery timeout
is shorter than the bound, so this only happens if librdkafka is late; treating it as a timeout
retries the row, and a late ack only means a duplicate the consumers dedupe."""

QUEUE_FULL: Final = "_QUEUE_FULL"
"""Reported when the local librdkafka queue refuses the message (``BufferError``)."""


class ProducerClient(Protocol):
    """The part of ``confluent_kafka.Producer`` the wrapper uses."""

    def produce(
        self,
        topic: str,
        value: str | bytes | None = ...,
        key: str | bytes | None = ...,
        partition: int = ...,
        callback: Callable[[Any | None, Any], None] | None = ...,
        on_delivery: Callable[[Any | None, Any], None] | None = ...,
        timestamp: int = ...,
        headers: list[tuple[str, str | bytes | None]] | None = ...,
    ) -> None: ...

    def poll(self, timeout: float = ...) -> int: ...

    def flush(self, timeout: float = ...) -> int: ...


@dataclass(frozen=True)
class OutgoingMessage:
    topic: str
    key: str
    value: bytes
    headers: tuple[tuple[str, bytes], ...]

    def __post_init__(self) -> None:
        if not isinstance(self.value, bytes):
            raise TypeError("value must be bytes")
        for name, header in self.headers:
            if not isinstance(name, str) or not isinstance(header, bytes):
                raise TypeError("headers must be (str, bytes) pairs")


@dataclass(frozen=True)
class DeliveryReport:
    """``error_code`` is ``None`` for an ack, else the librdkafka code name. No error text is
    kept: it can echo broker or payload detail."""

    error_code: str | None
    partition: int | None
    offset: int | None

    @property
    def acked(self) -> bool:
        return self.error_code is None


def report_from_delivery(
    error: KafkaError | None, message: Message[Any, Any] | None
) -> DeliveryReport:
    if error is not None:
        return DeliveryReport(error_code=error.name(), partition=None, offset=None)
    if message is None:
        # librdkafka always passes the message with a success report; refusing to call it an
        # ack without one keeps "acked" meaning "the broker reported an offset".
        return DeliveryReport(error_code=PENDING_AFTER_FLUSH, partition=None, offset=None)
    return DeliveryReport(error_code=None, partition=message.partition(), offset=message.offset())


def _produce_error_code(error: KafkaException) -> str:
    if error.args and isinstance(error.args[0], KafkaError):
        return error.args[0].name()
    return "_FAIL"


class BrokerProducer:
    """One long-lived librdkafka producer per process (the idempotent producer's sequence state
    lives in it). Not thread-safe: one caller at a time."""

    def __init__(
        self, client: ProducerClient, *, flush_timeout_seconds: float = FLUSH_TIMEOUT_SECONDS
    ) -> None:
        self._client = client
        self._flush_timeout_seconds = flush_timeout_seconds

    @classmethod
    def from_settings(cls, settings: Settings) -> BrokerProducer:
        return cls(Producer(producer_config(settings), logger=LIBRDKAFKA_LOGGER))

    def send(self, message: OutgoingMessage) -> DeliveryReport:
        return self.send_batch([message])[0]

    def send_batch(self, messages: Sequence[OutgoingMessage]) -> list[DeliveryReport]:
        """Produce every message, then one bounded flush. Reports are in input order."""
        reports: list[DeliveryReport | None] = [None] * len(messages)
        if not messages:
            return []

        def on_delivery_for(index: int) -> DeliveryCallback:
            def on_delivery(error: KafkaError | None, delivered: Message[Any, Any] | None) -> None:
                # A report after the flush bound lands in this batch's list, which nobody reads
                # any more: the row was already scheduled for retry.
                reports[index] = report_from_delivery(error, delivered)

            return on_delivery

        for index, message in enumerate(messages):
            try:
                self._client.produce(
                    message.topic,
                    value=message.value,
                    key=message.key,
                    headers=list(message.headers),
                    on_delivery=on_delivery_for(index),
                )
            except BufferError:
                reports[index] = DeliveryReport(error_code=QUEUE_FULL, partition=None, offset=None)
            except KafkaException as error:
                reports[index] = DeliveryReport(
                    error_code=_produce_error_code(error), partition=None, offset=None
                )
            # Serve callbacks of earlier messages so the local queue keeps draining.
            self._client.poll(0)

        self._client.flush(self._flush_timeout_seconds)
        return [
            report
            if report is not None
            else DeliveryReport(error_code=PENDING_AFTER_FLUSH, partition=None, offset=None)
            for report in reports
        ]

    def close(self) -> int:
        """Bounded flush of anything still queued; returns the count left undelivered."""
        return self._client.flush(self._flush_timeout_seconds)
