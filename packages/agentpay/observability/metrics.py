"""Prometheus metrics (ADR-012, ADR-064, ADR-070). M1 has three counters: security events,
``503 authentication_unavailable`` responses, and lost rejection records. M5 adds the execution
worker's reconciliation-required counter.

Each class satisfies its ``agentpay.application.ports`` counter protocol structurally; the
application layer never imports this module (ARCHITECTURE §4 rule 3). Exposure over HTTP
(``/metrics``) is task M6-07; until then the counters are read from their registry, which the
composition root creates once per process and passes to all three, so tests can use a
private one.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Final

from prometheus_client import CollectorRegistry, Counter, Gauge

from agentpay.events.catalogue import EVENT_TOPICS, TOPIC_PARTITIONS, Topic

SECURITY_EVENTS_METRIC = "agentpay_security_events"
"""Exported as ``agentpay_security_events_total`` (DATA_MODEL §11.2)."""
AUTHENTICATION_UNAVAILABLE_METRIC = "agentpay_authentication_unavailable"
"""Exported as ``agentpay_authentication_unavailable_total`` (ADR-070)."""
REJECTION_RECORD_FAILURES_METRIC = "agentpay_rejection_record_failures"
"""Exported as ``agentpay_rejection_record_failures_total`` (ADR-070)."""


class SecurityEventMetrics:
    """``agentpay_security_events_total{reason}``.

    The label set is fixed at construction: the composition root passes the security-event
    reason catalogue (DATA_MODEL §11.2), which this module cannot import (it may depend on
    ``domain`` only). An unlisted reason is a programming error and raises, so request data
    can never become a label value and the series count stays bounded. Every listed reason is
    exported at zero from the start, so a rate query does not miss the first event.
    """

    @classmethod
    def with_private_registry(cls, reasons: Iterable[str]) -> SecurityEventMetrics:
        """A counter on a registry of its own, as the API process uses: building the app more
        than once in one process (tests) then never registers a series twice."""
        return cls(CollectorRegistry(), reasons)

    def __init__(self, registry: CollectorRegistry, reasons: Iterable[str]) -> None:
        self._reasons = frozenset(str(reason) for reason in reasons)
        if not self._reasons:
            raise ValueError("the security-event counter needs at least one reason")
        self._registry = registry
        self._counter = Counter(
            SECURITY_EVENTS_METRIC,
            "Security events recorded, by reason (counted before the insert).",
            ["reason"],
            registry=registry,
        )
        for reason in sorted(self._reasons):
            self._counter.labels(reason=reason)

    @property
    def registry(self) -> CollectorRegistry:
        """Where the counter is registered; ``/metrics`` (M6-07) exposes this registry."""
        return self._registry

    def increment(self, reason: str) -> None:
        label = str(reason)
        if label not in self._reasons:
            raise ValueError("not a security-event reason this counter was built with")
        self._counter.labels(reason=label).inc()


def _label_values(values: Iterable[str], what: str) -> frozenset[str]:
    labels = frozenset(str(value) for value in values)
    if not labels:
        raise ValueError(f"the counter needs at least one {what}")
    return labels


class AuthenticationUnavailableMetrics:
    """``agentpay_authentication_unavailable_total{principal_type, cause}`` (ADR-070).

    Satisfies ``AuthenticationUnavailableCounter``. Both label sets come from the composition
    root, are closed, and every combination is exported at zero from the start; an unlisted
    value raises, as in ``SecurityEventMetrics``.
    """

    def __init__(
        self,
        registry: CollectorRegistry,
        principal_types: Iterable[str],
        causes: Iterable[str],
    ) -> None:
        self._principal_types = _label_values(principal_types, "principal type")
        self._causes = _label_values(causes, "cause")
        self.registry = registry
        self._counter = Counter(
            AUTHENTICATION_UNAVAILABLE_METRIC,
            "503 authentication_unavailable responses, by principal type and cause.",
            ["principal_type", "cause"],
            registry=registry,
        )
        for principal_type in sorted(self._principal_types):
            for cause in sorted(self._causes):
                self._counter.labels(principal_type=principal_type, cause=cause)

    def increment(self, principal_type: str, cause: str) -> None:
        principal_label, cause_label = str(principal_type), str(cause)
        if principal_label not in self._principal_types or cause_label not in self._causes:
            raise ValueError("not a principal type and cause this counter was built with")
        self._counter.labels(principal_type=principal_label, cause=cause_label).inc()


class RejectionRecordFailureMetrics:
    """``agentpay_rejection_record_failures_total{table}`` (ADR-070).

    Satisfies ``RejectionRecordFailureCounter``. Closed label set from the composition root,
    exported at zero from the start; an unlisted table raises.
    """

    def __init__(self, registry: CollectorRegistry, tables: Iterable[str]) -> None:
        self._tables = _label_values(tables, "table")
        self.registry = registry
        self._counter = Counter(
            REJECTION_RECORD_FAILURES_METRIC,
            "Rejection records lost when their own transaction failed (the 4xx still stood).",
            ["table"],
            registry=registry,
        )
        for table in sorted(self._tables):
            self._counter.labels(table=table)

    def increment(self, table: str) -> None:
        label = str(table)
        if label not in self._tables:
            raise ValueError("not a table this counter was built with")
        self._counter.labels(table=label).inc()


EXECUTIONS_RECONCILIATION_REQUIRED_METRIC = "agentpay_executions_reconciliation_required"
"""Exported as ``agentpay_executions_reconciliation_required_total`` (M5-06, ADR-052, ADR-130)."""


class ReconciliationRequiredMetrics:
    """``agentpay_executions_reconciliation_required_total`` (M5-06): executions the worker
    settled ``RECONCILIATION_REQUIRED``, counted after the commit. No labels, so no execution
    data can become a series. Satisfies
    ``agentpay.application.dispatch_executions.ReconciliationRequiredCounter``."""

    def __init__(self, registry: CollectorRegistry) -> None:
        self.registry = registry
        self._counter = Counter(
            EXECUTIONS_RECONCILIATION_REQUIRED_METRIC,
            "Executions settled RECONCILIATION_REQUIRED (hold kept; ADR-052 alert).",
            registry=registry,
        )

    def increment(self) -> None:
        self._counter.inc()


@dataclass(frozen=True, slots=True)
class AuthenticationMetrics:
    """The three authentication-path counters on one registry (ADR-070)."""

    registry: CollectorRegistry
    security_events: SecurityEventMetrics
    authentication_unavailable: AuthenticationUnavailableMetrics
    rejection_record_failures: RejectionRecordFailureMetrics

    @classmethod
    def with_private_registry(
        cls,
        *,
        reasons: Iterable[str],
        principal_types: Iterable[str],
        causes: Iterable[str],
        tables: Iterable[str],
    ) -> AuthenticationMetrics:
        """One registry of its own for the process: building the app more than once in one
        process (tests) then never registers a series twice. Label values come from the
        composition root, which can import the catalogues this module cannot."""
        registry = CollectorRegistry()
        return cls(
            registry=registry,
            security_events=SecurityEventMetrics(registry, reasons),
            authentication_unavailable=AuthenticationUnavailableMetrics(
                registry, principal_types, causes
            ),
            rejection_record_failures=RejectionRecordFailureMetrics(registry, tables),
        )


# ======================================================================================
# M6 (M6-02b): event path, rate limits, reconciliation (DATA_MODEL §20.14). Every label set
# is closed and every series is exported at zero from construction (ADR-070 rule); no
# tenant, ID or path is a label. Each class takes the process's shared registry.
# ======================================================================================

OUTBOX_UNPUBLISHED_EVENTS_METRIC = "agentpay_outbox_unpublished_events"
OUTBOX_OLDEST_UNPUBLISHED_AGE_METRIC = "agentpay_outbox_oldest_unpublished_age_seconds"
OUTBOX_PUBLISHED_METRIC = "agentpay_outbox_published"
"""Exported as ``agentpay_outbox_published_total``."""
OUTBOX_PUBLISH_FAILURES_METRIC = "agentpay_outbox_publish_failures"
"""Exported as ``agentpay_outbox_publish_failures_total``."""
CONSUMER_EVENTS_METRIC = "agentpay_consumer_events"
"""Exported as ``agentpay_consumer_events_total``."""
CONSUMER_LAG_METRIC = "agentpay_consumer_lag_messages"
DLQ_EVENTS_METRIC = "agentpay_dlq_events"
"""Exported as ``agentpay_dlq_events_total``."""
EXECUTIONS_AWAITING_RECONCILIATION_METRIC = "agentpay_executions_awaiting_reconciliation"
"""The ADR-144 (5) gauge, named apart from the M5 counter
``agentpay_executions_reconciliation_required_total`` so both register on one registry
(ADR-150)."""
RECONCILIATION_DISCREPANCIES_METRIC = "agentpay_reconciliation_discrepancies"
RATE_LIMITED_METRIC = "agentpay_rate_limited"
"""Exported as ``agentpay_rate_limited_total``."""
RATE_LIMIT_UNAVAILABLE_METRIC = "agentpay_rate_limit_unavailable"
"""Exported as ``agentpay_rate_limit_unavailable_total``."""

PUBLISH_FAILURE_CAUSES: Final = ("broker_unavailable", "delivery_timeout", "delivery_rejected")
CONSUMER_OUTCOMES: Final = ("processed", "duplicate", "ignored", "retried", "dead_lettered")
DLQ_REASONS: Final = ("invalid_envelope", "unsupported_schema_version", "handler_failed")
RECONCILIATION_CHECKS: Final = ("a", "b", "c_prime", "d_prime", "e")
RATE_LIMIT_UNAVAILABLE_OUTCOMES: Final = ("refused", "allowed")
EVENT_TOPICS_TEXT: Final = frozenset(topic.value for topic in EVENT_TOPICS)

# consumer_inbox_consumer_name_format: consumer names are fixed code constants.
_CONSUMER_NAME = re.compile(r"[a-z][a-z0-9-]{0,62}", re.ASCII)


def _count(value: int, what: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{what} must be a non-negative integer")
    return value


def _require(value: str, allowed: frozenset[str] | tuple[str, ...], what: str) -> str:
    label = str(value)
    if label not in allowed:
        raise ValueError(f"not a {what} this metric was built with")
    return label


class OutboxPublisherMetrics:
    """The publisher's backlog gauges and result counters (ADR-141; DATA_MODEL §20.6):
    ``agentpay_outbox_unpublished_events``, ``agentpay_outbox_oldest_unpublished_age_seconds``
    (0 when none), ``agentpay_outbox_published_total{topic}`` over the three event topics, and
    ``agentpay_outbox_publish_failures_total{cause}``."""

    def __init__(self, registry: CollectorRegistry) -> None:
        self.registry = registry
        self._topics = tuple(sorted(topic.value for topic in EVENT_TOPICS))
        self._unpublished = Gauge(
            OUTBOX_UNPUBLISHED_EVENTS_METRIC,
            "Outbox rows not yet published.",
            registry=registry,
        )
        self._oldest_age = Gauge(
            OUTBOX_OLDEST_UNPUBLISHED_AGE_METRIC,
            "Age of the oldest unpublished outbox row (0 when none).",
            registry=registry,
        )
        self._published = Counter(
            OUTBOX_PUBLISHED_METRIC,
            "Outbox rows marked published after a broker ack, by topic.",
            ["topic"],
            registry=registry,
        )
        self._failures = Counter(
            OUTBOX_PUBLISH_FAILURES_METRIC,
            "Outbox deliveries that failed and were rescheduled, by cause.",
            ["cause"],
            registry=registry,
        )
        for topic in self._topics:
            self._published.labels(topic)
        for cause in PUBLISH_FAILURE_CAUSES:
            self._failures.labels(cause)

    def set_backlog(self, *, unpublished: int, oldest_age_seconds: float) -> None:
        count = _count(unpublished, "unpublished")
        if (
            isinstance(oldest_age_seconds, bool)
            or not isinstance(oldest_age_seconds, int | float)
            or not math.isfinite(oldest_age_seconds)
            or oldest_age_seconds < 0
        ):
            raise ValueError("oldest_age_seconds must be a non-negative finite number")
        self._unpublished.set(count)
        self._oldest_age.set(oldest_age_seconds if count else 0)

    def record_published(self, topic: str, count: int = 1) -> None:
        self._published.labels(_require(topic, self._topics, "topic")).inc(_count(count, "count"))

    def record_failure(self, cause: str, count: int = 1) -> None:
        label = _require(cause, PUBLISH_FAILURE_CAUSES, "publish failure cause")
        self._failures.labels(label).inc(_count(count, "count"))


class ConsumerMetrics:
    """The consumer base's counters and lag gauge (ADR-142; DATA_MODEL §20.7):
    ``agentpay_consumer_events_total{consumer, outcome}``,
    ``agentpay_dlq_events_total{consumer, reason}`` and
    ``agentpay_consumer_lag_messages{consumer, topic, partition}``.

    ``subscriptions`` maps each consumer name (a code constant) to the topics it reads; lag
    series exist for every partition of those topics (ADR-139 counts), so the series count is
    bounded by code, never by traffic.
    """

    def __init__(
        self, registry: CollectorRegistry, subscriptions: Mapping[str, Iterable[str]]
    ) -> None:
        self.registry = registry
        topics_by_consumer: dict[str, frozenset[str]] = {}
        known_topics = {topic.value: topic for topic in Topic}
        for consumer, topics in subscriptions.items():
            if not isinstance(consumer, str) or _CONSUMER_NAME.fullmatch(consumer) is None:
                raise ValueError("a consumer name must match the consumer_inbox format")
            chosen = frozenset(str(topic) for topic in topics)
            if not chosen or not chosen <= EVENT_TOPICS_TEXT:
                raise ValueError("a consumer reads one or more event topics")
            topics_by_consumer[consumer] = chosen
        if not topics_by_consumer:
            raise ValueError("the consumer metrics need at least one consumer")
        self._subscriptions = topics_by_consumer
        self._events = Counter(
            CONSUMER_EVENTS_METRIC,
            "Messages handled by a consumer, by outcome.",
            ["consumer", "outcome"],
            registry=registry,
        )
        self._dead_letters = Counter(
            DLQ_EVENTS_METRIC,
            "Messages a consumer sent to the DLQ (after the DLQ ack), by reason.",
            ["consumer", "reason"],
            registry=registry,
        )
        self._lag = Gauge(
            CONSUMER_LAG_METRIC,
            "Messages between a consumer group's committed offset and the partition end.",
            ["consumer", "topic", "partition"],
            registry=registry,
        )
        self._partitions: dict[str, tuple[str, ...]] = {}
        for consumer in sorted(topics_by_consumer):
            for outcome in CONSUMER_OUTCOMES:
                self._events.labels(consumer, outcome)
            for reason in DLQ_REASONS:
                self._dead_letters.labels(consumer, reason)
            for topic in sorted(topics_by_consumer[consumer]):
                count = TOPIC_PARTITIONS[known_topics[topic]]
                self._partitions[topic] = tuple(str(index) for index in range(count))
                for partition in self._partitions[topic]:
                    self._lag.labels(consumer, topic, partition)

    @property
    def consumers(self) -> frozenset[str]:
        return frozenset(self._subscriptions)

    def record(self, consumer: str, outcome: str) -> None:
        name = _require(consumer, tuple(self._subscriptions), "consumer")
        self._events.labels(name, _require(outcome, CONSUMER_OUTCOMES, "consumer outcome")).inc()

    def record_dead_letter(self, consumer: str, reason: str) -> None:
        name = _require(consumer, tuple(self._subscriptions), "consumer")
        self._dead_letters.labels(name, _require(reason, DLQ_REASONS, "DLQ reason")).inc()

    def set_lag(self, consumer: str, topic: str, partition: int, lag: int) -> None:
        name = _require(consumer, tuple(self._subscriptions), "consumer")
        topic_label = _require(topic, tuple(self._subscriptions[name]), "topic")
        if type(partition) is not int:
            raise ValueError("partition must be an integer")
        partition_label = _require(str(partition), self._partitions[topic_label], "partition")
        self._lag.labels(name, topic_label, partition_label).set(_count(lag, "lag"))


class ExecutionsAwaitingReconciliationGauge:
    """``agentpay_executions_awaiting_reconciliation`` (ADR-144 (5), ADR-150): the current
    number of ``RECONCILIATION_REQUIRED`` executions, set by the execution worker. No labels."""

    def __init__(self, registry: CollectorRegistry) -> None:
        self.registry = registry
        self._gauge = Gauge(
            EXECUTIONS_AWAITING_RECONCILIATION_METRIC,
            "Executions currently RECONCILIATION_REQUIRED (awaiting an operator).",
            registry=registry,
        )

    def set(self, count: int) -> None:
        self._gauge.set(_count(count, "count"))


class ReconciliationDiscrepancyMetrics:
    """``agentpay_reconciliation_discrepancies{check}`` (ADR-146): rows each invariant check
    found on the janitor's last run; the five checks are a fixed label set."""

    def __init__(self, registry: CollectorRegistry) -> None:
        self.registry = registry
        self._gauge = Gauge(
            RECONCILIATION_DISCREPANCIES_METRIC,
            "Rows found by each reconciliation invariant check on its last run.",
            ["check"],
            registry=registry,
        )
        for check in RECONCILIATION_CHECKS:
            self._gauge.labels(check)

    def set(self, check: str, count: int) -> None:
        label = _require(check, RECONCILIATION_CHECKS, "reconciliation check")
        self._gauge.labels(label).set(_count(count, "count"))


class RateLimitMetrics:
    """``agentpay_rate_limited_total{class, principal_type}`` and
    ``agentpay_rate_limit_unavailable_total{class, outcome}`` (ADR-145). Classes and principal
    types come from the composition root (``apps/api/rate_limits.py``); outcomes are fixed."""

    def __init__(
        self,
        registry: CollectorRegistry,
        classes: Iterable[str],
        principal_types: Iterable[str],
    ) -> None:
        self.registry = registry
        self._classes = _label_values(classes, "rate-limit class")
        self._principal_types = _label_values(principal_types, "principal type")
        self._limited = Counter(
            RATE_LIMITED_METRIC,
            "Requests refused with 429 rate_limited, by class and principal type.",
            ["class", "principal_type"],
            registry=registry,
        )
        self._unavailable = Counter(
            RATE_LIMIT_UNAVAILABLE_METRIC,
            "Rate-limit checks that could not reach the backend, by class and outcome.",
            ["class", "outcome"],
            registry=registry,
        )
        for limit_class in sorted(self._classes):
            for principal_type in sorted(self._principal_types):
                self._limited.labels(limit_class, principal_type)
            for outcome in RATE_LIMIT_UNAVAILABLE_OUTCOMES:
                self._unavailable.labels(limit_class, outcome)

    def record_limited(self, limit_class: str, principal_type: str) -> None:
        class_label = _require(limit_class, self._classes, "rate-limit class")
        principal_label = _require(principal_type, self._principal_types, "principal type")
        self._limited.labels(class_label, principal_label).inc()

    def record_unavailable(self, limit_class: str, outcome: str) -> None:
        class_label = _require(limit_class, self._classes, "rate-limit class")
        outcome_label = _require(outcome, RATE_LIMIT_UNAVAILABLE_OUTCOMES, "outcome")
        self._unavailable.labels(class_label, outcome_label).inc()
