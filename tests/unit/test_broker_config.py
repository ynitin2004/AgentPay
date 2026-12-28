"""Broker client settings (ADR-139, ADR-141; DATA_MODEL §20.6, §20.13)."""

from __future__ import annotations

import pytest

from agentpay.events.catalogue import TOPIC_PARTITIONS, Topic
from agentpay.infrastructure.broker.config import (
    DELIVERY_TIMEOUT_MS,
    FLUSH_TIMEOUT_SECONDS,
    admin_config,
    bootstrap_servers,
    producer_config,
)
from agentpay.infrastructure.broker.topics import (
    EVENT_RETENTION_DAYS,
    REPLICATION_FACTOR,
    topic_specs,
)
from agentpay.infrastructure.settings import Settings

DAY_MS = 24 * 60 * 60 * 1000


def _settings(**values: object) -> Settings:
    return Settings(environment="test", **values)  # type: ignore[arg-type]


def test_producer_config_is_idempotent_acks_all_with_the_adr_141_settings() -> None:
    config = producer_config(_settings(redpanda_bootstrap_servers="rp-0:9092,rp-1:19092"))

    assert config["bootstrap.servers"] == "rp-0:9092,rp-1:19092"
    assert config["enable.idempotence"] is True
    assert config["acks"] == "all"
    assert config["message.timeout.ms"] == 10_000
    assert config["linger.ms"] == 5
    assert config["partitioner"] == "murmur2_random"


def test_producer_config_has_no_transactional_id() -> None:
    # The package holds no transaction anywhere (M6-02d): an idempotent producer only.
    assert not any(name.startswith("transaction") for name in producer_config(_settings()))


def test_delivery_timeout_is_shorter_than_the_smallest_outbox_lease_by_the_margin() -> None:
    # ADR-141: a row is never re-claimed while its delivery is still pending. The settings
    # lower bound on the lease is the delivery timeout + 5 s (DATA_MODEL §20.13).
    lease_minimum = next(
        meta.ge
        for meta in Settings.model_fields["outbox_lease_seconds"].metadata
        if hasattr(meta, "ge")
    )
    assert lease_minimum == DELIVERY_TIMEOUT_MS // 1000 + 5


def test_flush_bound_exceeds_the_delivery_timeout() -> None:
    # Every message gets its own report (ack or _MSG_TIMED_OUT) before the bounded flush ends.
    assert DELIVERY_TIMEOUT_MS / 1000 < FLUSH_TIMEOUT_SECONDS


def test_producer_config_refuses_a_lease_not_longer_than_delivery_plus_margin() -> None:
    settings = Settings.model_construct(
        redpanda_bootstrap_servers="localhost:9092", outbox_lease_seconds=14
    )

    with pytest.raises(ValueError, match="outbox_lease_seconds"):
        producer_config(settings)


def test_admin_config_uses_the_same_bootstrap_list() -> None:
    settings = _settings(redpanda_bootstrap_servers="redpanda:9092")

    assert admin_config(settings)["bootstrap.servers"] == "redpanda:9092"
    assert bootstrap_servers(settings) == "redpanda:9092"


def test_topic_specs_follow_the_catalogue_partitions_and_retention() -> None:
    specs = {spec.topic: spec for spec in topic_specs(_settings(inbox_retention_days=21))}

    assert set(specs) == set(Topic)
    for topic, spec in specs.items():
        assert spec.partitions == TOPIC_PARTITIONS[topic]
        assert spec.replication_factor == REPLICATION_FACTOR == 1
    for topic in (Topic.PURCHASE_REQUESTS, Topic.EXECUTIONS, Topic.POLICIES):
        assert specs[topic].retention_ms == EVENT_RETENTION_DAYS * DAY_MS == 7 * DAY_MS
    # ADR-139: DLQ retention is INBOX_RETENTION_DAYS.
    assert specs[Topic.DLQ].retention_ms == 21 * DAY_MS


def test_topic_specs_new_topic_carries_retention_as_topic_config() -> None:
    spec = next(spec for spec in topic_specs(_settings()) if spec.topic is Topic.DLQ)

    new_topic = spec.new_topic()

    assert new_topic.topic == "agentpay.dlq.v1"
    assert new_topic.num_partitions == 1
    assert new_topic.replication_factor == 1
    assert new_topic.config == {"retention.ms": str(30 * DAY_MS), "cleanup.policy": "delete"}
