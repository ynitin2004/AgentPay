"""Broker client basics against a real Redpanda (M6-02d; ADR-139, ADR-141; DATA_MODEL §20.6).

Acceptance (docs/TASKS.md M6-02d): ``ensure_topics`` twice creates the four topics once; a
produced envelope is read back with key = aggregate ID and the ADR-138 headers; a stopped broker
yields a ``_MSG_TIMED_OUT``/``_TRANSPORT`` report within 12 s, not an exception.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from uuid import UUID

import pytest
from confluent_kafka import Consumer, TopicPartition
from confluent_kafka.admin import AdminClient, ConfigResource, ResourceType

from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.catalogue import TOPIC_PARTITIONS, Topic
from agentpay.events.envelope import Envelope, decode, encode, kafka_headers
from agentpay.infrastructure.broker.config import FLUSH_TIMEOUT_SECONDS
from agentpay.infrastructure.broker.producer import BrokerProducer, OutgoingMessage
from agentpay.infrastructure.broker.topics import (
    build_admin_client,
    ensure_topics,
    topic_specs,
)

from .broker_support import REDPANDA_IMAGE, RedpandaInstance, start_redpanda
from .conftest import REPO_ROOT

pytestmark = pytest.mark.integration

DAY_MS = 24 * 60 * 60 * 1000
TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
READ_BACK_TIMEOUT_SECONDS = 30.0


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    # Module scope: the first ensure_topics below must meet a broker with no topics.
    with start_redpanda() as instance:
        yield instance


@pytest.fixture(scope="module")
def admin(redpanda: RedpandaInstance) -> AdminClient:
    return build_admin_client(redpanda.settings())


def _envelope(occurred_at: datetime | None = None) -> Envelope:
    purchase_request_id = UUID("0194a2b3-0000-7000-8000-000000000001")
    draft = payloads.execution_requested(
        tenant_id=UUID("0194a2b3-0000-7000-8000-0000000000aa"),
        purchase_request_id=purchase_request_id,
        agent_id=UUID("0194a2b3-0000-7000-8000-0000000000bb"),
        execution_id=UUID("0194a2b3-0000-7000-8000-0000000000cc"),
        grant_id=UUID("0194a2b3-0000-7000-8000-0000000000dd"),
        merchant_id="merchant-flipkart-demo",
        amount=PurchaseAmount(6_499_900, "INR"),
    )
    return Envelope.from_draft(
        draft,
        event_id=UUID("0194a2b3-0000-7000-8000-0000000000ee"),
        occurred_at=occurred_at or datetime(2026, 12, 24, 10, 21, 3, 123456, tzinfo=UTC),
        correlation_id="c0ffee-42",
    )


def _message(envelope: Envelope) -> OutgoingMessage:
    return OutgoingMessage(
        topic=envelope.topic.value,
        key=envelope.key,
        value=encode(envelope),
        headers=tuple(kafka_headers(envelope, traceparent=TRACEPARENT)),
    )


def test_broker_support_uses_the_same_redpanda_image_as_compose() -> None:
    compose = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
    images = re.findall(r"^\s+image:\s*(\S*redpanda\S*)\s*$", compose, flags=re.MULTILINE)
    assert images == [REDPANDA_IMAGE]


def test_ensure_topics_twice_creates_the_four_topics_once(
    redpanda: RedpandaInstance, admin: AdminClient
) -> None:
    specs = topic_specs(redpanda.settings(inbox_retention_days=30))
    assert not {t.value for t in Topic} & set(admin.list_topics(timeout=10).topics)

    first = ensure_topics(admin, specs)
    second = ensure_topics(admin, specs)

    assert sorted(first) == sorted(Topic)
    assert second == ()
    metadata = admin.list_topics(timeout=10).topics
    for topic in Topic:
        assert len(metadata[topic.value].partitions) == TOPIC_PARTITIONS[topic]

    resources = [ConfigResource(ResourceType.TOPIC, topic.value) for topic in Topic]
    retention = {
        resource.name: int(future.result(timeout=15)["retention.ms"].value)
        for resource, future in admin.describe_configs(resources).items()
    }
    assert retention == {
        Topic.PURCHASE_REQUESTS.value: 7 * DAY_MS,
        Topic.EXECUTIONS.value: 7 * DAY_MS,
        Topic.POLICIES.value: 7 * DAY_MS,
        Topic.DLQ.value: 30 * DAY_MS,
    }


def test_a_produced_envelope_is_read_back_with_key_and_headers_intact(
    redpanda: RedpandaInstance, admin: AdminClient
) -> None:
    ensure_topics(admin, topic_specs(redpanda.settings()))
    envelope = _envelope()
    message = _message(envelope)
    producer = BrokerProducer.from_settings(redpanda.settings())

    report = producer.send(message)

    assert report.acked, report
    assert report.partition is not None and report.offset is not None
    assert 0 <= report.partition < TOPIC_PARTITIONS[Topic.EXECUTIONS]

    consumer = Consumer(redpanda.consumer_config())
    try:
        consumer.assign([TopicPartition(message.topic, report.partition, report.offset)])
        deadline = time.monotonic() + READ_BACK_TIMEOUT_SECONDS
        received = None
        while received is None and time.monotonic() < deadline:
            polled = consumer.poll(1.0)
            if polled is not None and polled.error() is None:
                received = polled
    finally:
        consumer.close()

    assert received is not None, "message not read back within the timeout"
    assert received.key() == str(envelope.aggregate_id).encode("ascii")
    assert received.value() == message.value
    assert received.headers() == list(message.headers)
    assert [name for name, _ in received.headers() or []] == [
        "event_id",
        "event_type",
        "schema_version",
        "correlation_id",
        "traceparent",
    ]
    assert decode(received.value() or b"") == envelope


def test_one_key_always_lands_on_one_partition(
    redpanda: RedpandaInstance, admin: AdminClient
) -> None:
    ensure_topics(admin, topic_specs(redpanda.settings()))
    message = _message(_envelope())

    reports = BrokerProducer.from_settings(redpanda.settings()).send_batch([message] * 5)

    assert all(report.acked for report in reports), reports
    assert len({report.partition for report in reports}) == 1
    offsets = [report.offset for report in reports]
    assert offsets == sorted(offsets) and len(set(offsets)) == 5


def test_a_stopped_broker_yields_an_error_report_within_the_flush_bound() -> None:
    # Its own broker: the module's broker must stay up for the other tests.
    with start_redpanda() as broker:
        settings = broker.settings()
        ensure_topics(build_admin_client(settings), topic_specs(settings))
        producer = BrokerProducer.from_settings(settings)
        assert producer.send(_message(_envelope())).acked

        broker.stop()
        started = time.monotonic()
        report = producer.send(_message(_envelope()))
        elapsed = time.monotonic() - started

        assert report.error_code in {"_MSG_TIMED_OUT", "_TRANSPORT"}, report
        assert report.partition is None and report.offset is None
        assert elapsed < FLUSH_TIMEOUT_SECONDS, elapsed
