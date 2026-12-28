"""The event catalogue: types, schema versions, topics, aggregate types and keys (ADR-138,
ADR-139; DATA_MODEL §20.3, §20.4; ARCHITECTURE §16.1).

``TOPIC_FOR`` and ``AGGREGATE_FOR`` state the database's ``outbox_events_topic_matches_type``
``CHECK`` in code: the builders take topic and aggregate from here, so a row the database would
refuse is never built. Partition counts are the ADR-139 code constants ``ensure_topics`` creates
and the consumer-lag gauge pre-exports (one series per partition).
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final
from uuid import UUID


class EventType(StrEnum):
    POLICY_VERSION_CREATED = "policy.version_created"
    PURCHASE_REQUEST_CREATED = "purchase_request.created"
    PURCHASE_REQUEST_APPROVED = "purchase_request.approved"
    PURCHASE_REQUEST_DENIED = "purchase_request.denied"
    PURCHASE_REQUEST_CANCELLED = "purchase_request.cancelled"
    PURCHASE_REQUEST_EXPIRED = "purchase_request.expired"
    GRANT_ISSUED = "grant.issued"
    EXECUTION_REQUESTED = "execution.requested"
    EXECUTION_SUCCEEDED = "execution.succeeded"
    EXECUTION_FAILED = "execution.failed"
    EXECUTION_RECONCILIATION_REQUIRED = "execution.reconciliation_required"


class AggregateType(StrEnum):
    SPENDING_POLICY = "spending_policy"
    PURCHASE_REQUEST = "purchase_request"


class Topic(StrEnum):
    PURCHASE_REQUESTS = "agentpay.purchase-requests.v1"
    EXECUTIONS = "agentpay.executions.v1"
    POLICIES = "agentpay.policies.v1"
    DLQ = "agentpay.dlq.v1"


EVENT_TOPICS: Final = frozenset({Topic.PURCHASE_REQUESTS, Topic.EXECUTIONS, Topic.POLICIES})
"""Topics the publisher produces to; the DLQ is written only by the consumer base (ADR-142)."""

TOPIC_PARTITIONS: Final[Mapping[Topic, int]] = MappingProxyType(
    {Topic.PURCHASE_REQUESTS: 3, Topic.EXECUTIONS: 3, Topic.POLICIES: 1, Topic.DLQ: 1}
)

SUPPORTED_VERSIONS: Final[Mapping[EventType, frozenset[int]]] = MappingProxyType(
    {event_type: frozenset({1}) for event_type in EventType}
)
"""Every schema version this code can build and decode. Version 1 for all (ADR-138 (1))."""

CURRENT_VERSION: Final[Mapping[EventType, int]] = MappingProxyType(
    {event_type: 1 for event_type in EventType}
)
"""The version the builders write."""


def _topic(event_type: EventType) -> Topic:
    if event_type is EventType.POLICY_VERSION_CREATED:
        return Topic.POLICIES
    if event_type.value.startswith("execution."):
        return Topic.EXECUTIONS
    return Topic.PURCHASE_REQUESTS


def _aggregate(event_type: EventType) -> AggregateType:
    if event_type is EventType.POLICY_VERSION_CREATED:
        return AggregateType.SPENDING_POLICY
    return AggregateType.PURCHASE_REQUEST


TOPIC_FOR: Final[Mapping[EventType, Topic]] = MappingProxyType(
    {event_type: _topic(event_type) for event_type in EventType}
)
AGGREGATE_FOR: Final[Mapping[EventType, AggregateType]] = MappingProxyType(
    {event_type: _aggregate(event_type) for event_type in EventType}
)


def partition_key(aggregate_id: UUID) -> str:
    """The Kafka key: the aggregate ID as the lower-case hyphenated UUID string (ADR-139), so
    every event of one purchase lands on one partition."""
    if not isinstance(aggregate_id, UUID):
        raise TypeError("aggregate_id must be a UUID")
    return str(aggregate_id)
