"""Producer wrapper: per-message reports and librdkafka error mapping (ADR-141; DATA_MODEL §20.6).

The client is a fake that records ``produce`` calls and fires the delivery callbacks on
``flush``, as librdkafka does, so every mapping path runs without a broker. The real broker
path is ``tests/integration/test_broker_producer.py``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import pytest
from confluent_kafka import KafkaError, KafkaException

from agentpay.infrastructure.broker.config import FLUSH_TIMEOUT_SECONDS
from agentpay.infrastructure.broker.producer import (
    PENDING_AFTER_FLUSH,
    BrokerProducer,
    DeliveryReport,
    OutgoingMessage,
    report_from_delivery,
)

Callback = Callable[[KafkaError | None, Any], None]


@dataclass
class _Delivered:
    partition_number: int
    offset_number: int

    def partition(self) -> int:
        return self.partition_number

    def offset(self) -> int:
        return self.offset_number


@dataclass
class _FakeClient:
    """``outcomes[i]``: ``None`` → ack, a ``KafkaError`` → that report, ``"pending"`` → no report
    by the end of ``flush``, an exception instance → raised by ``produce``."""

    outcomes: list[object]
    produced: list[dict[str, Any]] = field(default_factory=list)
    flush_timeouts: list[float] = field(default_factory=list)
    _callbacks: list[tuple[object, Callback]] = field(default_factory=list)

    def produce(self, topic: str, **kwargs: Any) -> None:
        outcome = self.outcomes[len(self.produced)]
        self.produced.append({"topic": topic, **kwargs})
        if isinstance(outcome, BaseException):
            raise outcome
        self._callbacks.append((outcome, kwargs["on_delivery"]))

    def poll(self, timeout: float = -1) -> int:
        return 0

    def flush(self, timeout: float = -1) -> int:
        self.flush_timeouts.append(timeout)
        remaining = 0
        for offset, (outcome, callback) in enumerate(self._callbacks):
            # isinstance, not ==: KafkaError.__eq__ against a str leaves a pending C exception.
            if isinstance(outcome, str):
                remaining += 1
            elif outcome is None:
                callback(None, _Delivered(partition_number=2, offset_number=40 + offset))
            else:
                callback(outcome, None)  # type: ignore[arg-type]
        self._callbacks.clear()
        return remaining


def _message(index: int = 0) -> OutgoingMessage:
    return OutgoingMessage(
        topic="agentpay.executions.v1",
        key=f"0194a000-0000-7000-8000-00000000000{index}",
        value=b'{"event_id":"x"}',
        headers=(("event_id", b"x"), ("schema_version", b"1")),
    )


def test_send_returns_an_ack_with_partition_and_offset() -> None:
    client = _FakeClient(outcomes=[None])

    report = BrokerProducer(client).send(_message())

    assert report == DeliveryReport(error_code=None, partition=2, offset=40)
    assert report.acked


def test_send_passes_topic_key_value_and_headers_unchanged() -> None:
    client = _FakeClient(outcomes=[None])
    message = _message()

    BrokerProducer(client).send(message)

    produced = client.produced[0]
    assert produced["topic"] == message.topic
    assert produced["key"] == message.key
    assert produced["value"] == message.value
    assert produced["headers"] == list(message.headers)


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (KafkaError._MSG_TIMED_OUT, "_MSG_TIMED_OUT"),
        (KafkaError._TRANSPORT, "_TRANSPORT"),
        (KafkaError._ALL_BROKERS_DOWN, "_ALL_BROKERS_DOWN"),
        (KafkaError._RESOLVE, "_RESOLVE"),
        (KafkaError.MSG_SIZE_TOO_LARGE, "MSG_SIZE_TOO_LARGE"),
        (KafkaError.TOPIC_AUTHORIZATION_FAILED, "TOPIC_AUTHORIZATION_FAILED"),
    ],
)
def test_a_failed_delivery_report_carries_the_librdkafka_code_name(code: int, name: str) -> None:
    client = _FakeClient(outcomes=[KafkaError(code)])

    report = BrokerProducer(client).send(_message())

    assert report == DeliveryReport(error_code=name, partition=None, offset=None)
    assert not report.acked


def test_report_from_delivery_never_carries_the_error_text() -> None:
    report = report_from_delivery(KafkaError(KafkaError._TRANSPORT, "secret-looking reason"), None)

    assert report.error_code == "_TRANSPORT"
    assert "secret" not in repr(report)


def test_batch_reports_are_per_message_in_input_order() -> None:
    client = _FakeClient(outcomes=[None, KafkaError(KafkaError._MSG_TIMED_OUT), None])

    reports = BrokerProducer(client).send_batch([_message(0), _message(1), _message(2)])

    assert [report.error_code for report in reports] == [None, "_MSG_TIMED_OUT", None]
    assert [report.offset for report in reports] == [40, None, 42]
    assert len(client.flush_timeouts) == 1


def test_flush_is_bounded_and_an_unreported_message_counts_as_timed_out() -> None:
    client = _FakeClient(outcomes=[None, "pending"])

    reports = BrokerProducer(client).send_batch([_message(0), _message(1)])

    assert client.flush_timeouts == [FLUSH_TIMEOUT_SECONDS]
    assert reports[0].acked
    assert reports[1] == DeliveryReport(error_code=PENDING_AFTER_FLUSH, partition=None, offset=None)
    assert PENDING_AFTER_FLUSH == "_MSG_TIMED_OUT"


def test_a_full_local_queue_is_reported_not_raised() -> None:
    client = _FakeClient(outcomes=[None, BufferError("queue full")])

    reports = BrokerProducer(client).send_batch([_message(0), _message(1)])

    assert reports[0].acked
    assert reports[1].error_code == "_QUEUE_FULL"


def test_a_produce_time_kafka_exception_is_reported_by_code() -> None:
    client = _FakeClient(outcomes=[KafkaException(KafkaError(KafkaError._UNKNOWN_TOPIC))])

    report = BrokerProducer(client).send(_message())

    assert report.error_code == "_UNKNOWN_TOPIC"


def test_an_empty_batch_produces_and_flushes_nothing() -> None:
    client = _FakeClient(outcomes=[])

    assert BrokerProducer(client).send_batch([]) == []
    assert client.flush_timeouts == []


def test_outgoing_message_refuses_non_bytes_header_values() -> None:
    with pytest.raises(TypeError):
        OutgoingMessage(
            topic="agentpay.executions.v1",
            key="k",
            value=b"{}",
            headers=(("event_id", "not-bytes"),),  # type: ignore[arg-type]
        )
