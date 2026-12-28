"""Idempotent topic creation at publisher and consumer start (ADR-139; ARCHITECTURE §16).

Partition counts come from ``agentpay.events.catalogue``. Event topics keep 7 days; the DLQ keeps
``INBOX_RETENTION_DAYS``, so a DLQ record is never older than the inbox rows that dedupe its
replay (ADR-142 (4)). An existing topic is left as it is unless its partition count differs from
the catalogue, which is refused: keys would map to other partitions than consumers expect.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from confluent_kafka import KafkaError, KafkaException
from confluent_kafka.admin import AdminClient

# cimpl is NewTopic's defining module; confluent_kafka.admin re-exports it without __all__, which
# strict mypy (no implicit re-export) refuses.
from confluent_kafka.cimpl import NewTopic

from agentpay.events.catalogue import TOPIC_PARTITIONS, Topic
from agentpay.infrastructure.broker.config import (
    ADMIN_TIMEOUT_SECONDS,
    LIBRDKAFKA_LOGGER,
    admin_config,
)
from agentpay.infrastructure.settings import Settings

EVENT_RETENTION_DAYS: Final = 7
REPLICATION_FACTOR: Final = 1
"""Single local broker (ADR-139). A multi-broker deployment is not an M6 target."""

_DAY_MS: Final = 24 * 60 * 60 * 1000


class TopicSetupError(RuntimeError):
    """``ensure_topics`` could not confirm every topic. The message holds topic names, partition
    counts and librdkafka code names only."""


@dataclass(frozen=True)
class TopicSpec:
    topic: Topic
    partitions: int
    replication_factor: int
    retention_ms: int

    def new_topic(self) -> NewTopic:
        return NewTopic(
            self.topic.value,
            num_partitions=self.partitions,
            replication_factor=self.replication_factor,
            config={"retention.ms": str(self.retention_ms), "cleanup.policy": "delete"},
        )


def topic_specs(settings: Settings) -> tuple[TopicSpec, ...]:
    def retention_days(topic: Topic) -> int:
        return settings.inbox_retention_days if topic is Topic.DLQ else EVENT_RETENTION_DAYS

    return tuple(
        TopicSpec(
            topic=topic,
            partitions=TOPIC_PARTITIONS[topic],
            replication_factor=REPLICATION_FACTOR,
            retention_ms=retention_days(topic) * _DAY_MS,
        )
        for topic in Topic
    )


def build_admin_client(settings: Settings) -> AdminClient:
    return AdminClient(admin_config(settings), logger=LIBRDKAFKA_LOGGER)


def _code_name(error: object) -> str:
    if isinstance(error, KafkaException) and error.args and isinstance(error.args[0], KafkaError):
        return error.args[0].name()
    return type(error).__name__


def _existing_partitions(admin: AdminClient, timeout_seconds: float) -> dict[str, int]:
    try:
        metadata = admin.list_topics(timeout=timeout_seconds)
    except KafkaException as error:
        raise TopicSetupError(f"cannot read topic metadata: {_code_name(error)}") from None
    return {name: len(topic.partitions) for name, topic in metadata.topics.items()}


def ensure_topics(
    admin: AdminClient,
    specs: Iterable[TopicSpec],
    *,
    timeout_seconds: float = ADMIN_TIMEOUT_SECONDS,
) -> tuple[Topic, ...]:
    """Create the missing topics; return the ones this call created (empty on a re-run).

    Another process creating the same topic at the same moment counts as present. Raises
    ``TopicSetupError`` when the broker cannot be reached in time, a creation fails, or an existing
    topic's partition count differs from its spec.
    """
    wanted = tuple(specs)
    existing = _existing_partitions(admin, timeout_seconds)
    for spec in wanted:
        found = existing.get(spec.topic.value)
        if found is not None and found != spec.partitions:
            raise TopicSetupError(
                f"topic {spec.topic.value} has {found} partitions, expected {spec.partitions}"
            )
    missing = [spec for spec in wanted if spec.topic.value not in existing]
    if not missing:
        return ()
    futures = admin.create_topics(
        [spec.new_topic() for spec in missing],
        operation_timeout=timeout_seconds,
        request_timeout=timeout_seconds,
    )
    created: list[Topic] = []
    for spec in missing:
        try:
            futures[spec.topic.value].result(timeout=timeout_seconds + 5)
        except KafkaException as error:
            if _code_name(error) == "TOPIC_ALREADY_EXISTS":
                continue
            raise TopicSetupError(
                f"cannot create topic {spec.topic.value}: {_code_name(error)}"
            ) from None
        except TimeoutError:
            raise TopicSetupError(f"cannot create topic {spec.topic.value}: timed out") from None
        created.append(spec.topic)
    return tuple(created)
