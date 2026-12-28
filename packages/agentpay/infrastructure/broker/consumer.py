"""The consumer side of the broker: client settings, poll, synchronous offset commits, lag
(ADR-142 (1); DATA_MODEL §20.7, §20.14).

Offsets are committed only by ``commit``, explicitly, after the caller's database commit or DLQ
ack: ``enable.auto.commit=false`` (librdkafka never commits on its own) and
``enable.auto.offset.store=false`` (polling a message never marks it done). The consumer group
is the consumer name, the same name the inbox rows carry. No database access lives here.

Implements ``agentpay.application.consume_event.MessageSource``.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from typing import Any, Final, Protocol

from confluent_kafka import Consumer, KafkaError, KafkaException, TopicPartition

from agentpay.application.consume_event import OffsetCommitFailed, ReceivedMessage
from agentpay.events.catalogue import EVENT_TOPICS, Topic
from agentpay.infrastructure.broker.config import (
    ADMIN_TIMEOUT_SECONDS,
    LIBRDKAFKA_LOGGER,
    ClientConfig,
    bootstrap_servers,
)
from agentpay.infrastructure.broker.topics import build_admin_client, ensure_topics, topic_specs
from agentpay.infrastructure.settings import Settings

logger = logging.getLogger(__name__)

COMMIT_TIMEOUT_SECONDS: Final = 10.0
"""Bound on ``committed`` and watermark reads for the lag gauge."""


class LagGauge(Protocol):
    """``observability.metrics.ConsumerMetrics.set_lag``."""

    def set_lag(self, consumer: str, topic: str, partition: int, lag: int) -> None: ...


def consumer_config(settings: Settings, consumer_name: str) -> ClientConfig:
    """ADR-142 (1). ``group.id`` is the consumer name; ``auto.offset.reset=earliest`` so a new
    group starts at the oldest retained record rather than skipping a backlog."""
    return {
        "bootstrap.servers": bootstrap_servers(settings),
        "group.id": consumer_name,
        "client.id": f"agentpay-{consumer_name}",
        "enable.auto.commit": False,
        "enable.auto.offset.store": False,
        "auto.offset.reset": "earliest",
    }


def _code_name(error: KafkaError | KafkaException | None) -> str:
    if isinstance(error, KafkaException):
        if error.args and isinstance(error.args[0], KafkaError):
            return error.args[0].name()
        return type(error).__name__
    if error is None:
        return "_UNKNOWN"
    return error.name()


def _headers(
    raw: Iterable[tuple[str, Any]] | dict[str, Any] | None,
) -> tuple[tuple[str, bytes], ...]:
    if raw is None:
        return ()
    pairs = raw.items() if isinstance(raw, dict) else raw
    result: list[tuple[str, bytes]] = []
    for name, value in pairs:
        if value is None:
            # A null header value is kept as empty bytes; no AgentPay producer writes one.
            result.append((str(name), b""))
        elif isinstance(value, bytes):
            result.append((str(name), value))
        else:
            result.append((str(name), str(value).encode("utf-8")))
    return tuple(result)


class BrokerConsumer:
    """One librdkafka consumer subscribed to a consumer's topics. Not thread-safe."""

    def __init__(self, client: Consumer, consumer_name: str) -> None:
        self._client = client
        self._name = consumer_name

    @classmethod
    def open(
        cls, settings: Settings, consumer_name: str, topics: Iterable[Topic]
    ) -> BrokerConsumer:
        """Create the topics if missing (ADR-139: at consumer start), then subscribe.
        ``TopicSetupError`` when the broker cannot confirm the topics."""
        chosen = sorted({Topic(topic) for topic in topics})
        if not chosen or not set(chosen) <= EVENT_TOPICS:
            raise ValueError("a consumer reads one or more event topics")
        ensure_topics(build_admin_client(settings), topic_specs(settings))
        client = Consumer(consumer_config(settings, consumer_name), logger=LIBRDKAFKA_LOGGER)
        client.subscribe([topic.value for topic in chosen])
        return cls(client, consumer_name)

    @property
    def consumer_name(self) -> str:
        return self._name

    def poll(self, timeout_seconds: float) -> ReceivedMessage | None:
        message = self._client.poll(timeout_seconds)
        if message is None:
            return None
        error = message.error()
        if error is not None:
            # Consumer-level errors (broker down, partition errors) arrive as messages; they carry
            # no record to process. librdkafka reconnects on its own.
            logger.warning(
                "consumer.poll_error",
                extra={"consumer": self._name, "error_code": _code_name(error)},
            )
            return None
        topic, partition, offset = message.topic(), message.partition(), message.offset()
        if topic is None or partition is None or offset is None:
            logger.warning("consumer.poll_error", extra={"consumer": self._name})
            return None
        return ReceivedMessage(
            topic=topic,
            partition=partition,
            offset=offset,
            key=message.key(),
            value=message.value(),
            headers=_headers(message.headers()),
        )

    def commit(self, message: ReceivedMessage) -> None:
        """Synchronous commit of ``offset + 1`` for the message's partition."""
        offsets = [TopicPartition(message.topic, message.partition, message.offset + 1)]
        try:
            committed = self._client.commit(offsets=offsets, asynchronous=False)
        except KafkaException as error:
            raise OffsetCommitFailed(_code_name(error)) from None
        for partition in committed:
            if partition.error is not None:
                raise OffsetCommitFailed(_code_name(partition.error))

    def refresh_lag(self, gauge: LagGauge) -> None:
        """Set ``agentpay_consumer_lag_messages`` for every partition assigned to this member:
        partition end minus the group's committed offset (the start of the log when nothing
        is committed). Broker errors leave the previous values in place."""
        assignment = self._client.assignment()
        if not assignment:
            return
        try:
            committed = self._client.committed(assignment, timeout=COMMIT_TIMEOUT_SECONDS)
            for partition in committed:
                low, high = self._client.get_watermark_offsets(
                    TopicPartition(partition.topic, partition.partition),
                    timeout=ADMIN_TIMEOUT_SECONDS,
                    cached=False,
                )
                # OFFSET_INVALID (and any other negative sentinel): the group has no commit yet.
                start = partition.offset if partition.offset >= 0 else low
                gauge.set_lag(
                    self._name, partition.topic, partition.partition, max(high - start, 0)
                )
        except KafkaException as error:
            logger.warning(
                "consumer.lag_unavailable",
                extra={"consumer": self._name, "error_code": _code_name(error)},
            )

    def close(self) -> None:
        """Leave the group. Commits nothing: auto-commit is off."""
        self._client.close()
