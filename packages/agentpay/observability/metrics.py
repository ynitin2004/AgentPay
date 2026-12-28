"""Prometheus metrics (ADR-012, ADR-064, ADR-070). M1 has three counters: security events,
``503 authentication_unavailable`` responses, and lost rejection records. M5 adds the execution
worker's reconciliation-required counter.

Each class satisfies its ``agentpay.application.ports`` counter protocol structurally; the
application layer never imports this module (ARCHITECTURE §4 rule 3). M6-07 adds the HTTP,
purchase-path and execution-worker families below and exposes each process's registry:
``GET /metrics`` on the API, ``serve_metrics`` on a port for the workers
(``docs/OBSERVABILITY.md`` is the catalogue). The composition root creates one registry per
process and passes it to every family, so tests can use a private one. No label is ever a
tenant, agent, request, grant or execution ID.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Final

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    start_http_server,
)

from agentpay.events.catalogue import EVENT_TOPICS, TOPIC_PARTITIONS, Topic
from agentpay.events.webhook_delivery import DeliveryFailure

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


class ClosedLabelCounter:
    """A counter with one label whose values are fixed at construction (the ADR-070 rule):
    every series is exported at zero from the start and an unlisted value raises, so request
    data can never become a series."""

    def __init__(
        self,
        registry: CollectorRegistry,
        name: str,
        documentation: str,
        label: str,
        values: Iterable[str],
    ) -> None:
        self._label = label
        self._values = _label_values(values, label)
        self._counter = Counter(name, documentation, [label], registry=registry)
        for value in sorted(self._values):
            self._counter.labels(value)

    def increment(self, value: str, amount: int = 1) -> None:
        label = str(value)
        if label not in self._values:
            raise ValueError(f"not a {self._label} this counter was built with")
        self._counter.labels(label).inc(amount)


HTTP_REQUESTS_METRIC = "agentpay_http_requests"
HTTP_REQUEST_DURATION_METRIC = "agentpay_http_request_duration_seconds"

# Buckets for a database-backed request path measured in milliseconds to a few seconds. Bucket
# edges are a resolution choice, not a latency target (plan §11: no target before a baseline).
LATENCY_BUCKETS_SECONDS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)


def _status_class(status: int) -> str:
    return f"{status // 100}xx" if 100 <= status <= 599 else "other"


class HttpMetrics:
    """``agentpay_http_requests_total{method, route, status_class}`` and
    ``agentpay_http_request_duration_seconds{method, route}``.

    ``route`` is the matched route *template* or ``unmatched`` (never a raw path, so IDs and
    scanner paths cannot become series), ``method`` a closed set, ``status_class`` ``1xx`` to
    ``5xx``. Series appear on first use; the route set is bounded by the app's routes.
    Satisfies ``agentpay.observability.tracing.HttpRequestObserver``.
    """

    def __init__(self, registry: CollectorRegistry) -> None:
        self.registry = registry
        self._requests = Counter(
            HTTP_REQUESTS_METRIC,
            "HTTP requests answered, by method, route template and status class.",
            ["method", "route", "status_class"],
            registry=registry,
        )
        self._duration = Histogram(
            HTTP_REQUEST_DURATION_METRIC,
            "HTTP request duration in seconds, by method and route template.",
            ["method", "route"],
            buckets=LATENCY_BUCKETS_SECONDS,
            registry=registry,
        )

    def observe(self, method: str, route: str, status: int, seconds: float) -> None:
        self._requests.labels(method, route, _status_class(status)).inc()
        self._duration.labels(method, route).observe(seconds)


PURCHASE_DECISIONS_METRIC = "agentpay_purchase_decisions"
AUDIT_EVENTS_METRIC = "agentpay_audit_events"
RESERVATIONS_METRIC = "agentpay_reservation_transitions"
GRANTS_METRIC = "agentpay_grant_transitions"
EXECUTIONS_METRIC = "agentpay_executions_settled"


@dataclass(frozen=True, slots=True)
class BusinessMetricCatalogue:
    """The closed label sets of ``BusinessMetrics``. The composition root builds it from the
    domain and audit catalogues, which this module does not import."""

    audit_actions: Iterable[str]
    decisions: Iterable[str]
    reservation_transitions: Iterable[str]
    grant_transitions: Iterable[str]
    execution_outcomes: Iterable[str]


class BusinessMetrics:
    """Purchase-path counters, incremented only for committed transactions (ADR-152).

    - ``agentpay_audit_events_total{action}``: committed audit records, by action.
    - ``agentpay_purchase_decisions_total{decision}``: policy decisions at creation.
    - ``agentpay_reservation_transitions_total{transition}``: ``held``, ``committed``,
      ``released``, ``expired``.
    - ``agentpay_grant_transitions_total{transition}``: issued, reissued, claimed, consumed,
      revoked, expired, rejected.
    - ``agentpay_executions_settled_total{outcome}``: the worker's settled outcome.
    """

    def __init__(self, registry: CollectorRegistry, catalogue: BusinessMetricCatalogue) -> None:
        self.registry = registry
        self.audit_events = ClosedLabelCounter(
            registry,
            AUDIT_EVENTS_METRIC,
            "Committed audit records, by action.",
            "action",
            catalogue.audit_actions,
        )
        self.decisions = ClosedLabelCounter(
            registry,
            PURCHASE_DECISIONS_METRIC,
            "Policy decisions on created purchase requests (committed, replays excluded).",
            "decision",
            catalogue.decisions,
        )
        self.reservations = ClosedLabelCounter(
            registry,
            RESERVATIONS_METRIC,
            "Budget reservation transitions (committed).",
            "transition",
            catalogue.reservation_transitions,
        )
        self.grants = ClosedLabelCounter(
            registry,
            GRANTS_METRIC,
            "Authorization grant transitions (committed).",
            "transition",
            catalogue.grant_transitions,
        )
        self.executions = ClosedLabelCounter(
            registry,
            EXECUTIONS_METRIC,
            "Executions settled by the execution worker, by outcome (committed).",
            "outcome",
            catalogue.execution_outcomes,
        )


EXECUTION_DISPATCHES_METRIC = "agentpay_execution_dispatches"
EXECUTION_DISPATCH_DURATION_METRIC = "agentpay_execution_dispatch_duration_seconds"
SIMULATOR_CALLS_METRIC = "agentpay_simulator_calls"
SIMULATOR_CALL_DURATION_METRIC = "agentpay_simulator_call_duration_seconds"


class ExecutionWorkerMetrics:
    """The execution worker's own counters.

    - ``agentpay_execution_dispatches_total{outcome}``: one per dispatch that claimed a row;
      ``outcome="retry_scheduled"`` is the worker retry count.
    - ``agentpay_execution_dispatch_duration_seconds``: claim to settle (or retry scheduled).
    - ``agentpay_simulator_calls_total{answer}``: classified simulator answers.
    - ``agentpay_simulator_call_duration_seconds``: one ``POST /v1/executions`` call.
    """

    def __init__(
        self,
        registry: CollectorRegistry,
        *,
        dispatch_outcomes: Iterable[str],
        simulator_answers: Iterable[str],
    ) -> None:
        self.registry = registry
        self.dispatches = ClosedLabelCounter(
            registry,
            EXECUTION_DISPATCHES_METRIC,
            "Execution dispatches that claimed a row, by outcome.",
            "outcome",
            dispatch_outcomes,
        )
        self.simulator_calls = ClosedLabelCounter(
            registry,
            SIMULATOR_CALLS_METRIC,
            "Merchant simulator calls, by classified answer.",
            "answer",
            simulator_answers,
        )
        self._dispatch_duration = Histogram(
            EXECUTION_DISPATCH_DURATION_METRIC,
            "Execution dispatch duration in seconds, claim to settle or retry.",
            buckets=LATENCY_BUCKETS_SECONDS,
            registry=registry,
        )
        self._simulator_duration = Histogram(
            SIMULATOR_CALL_DURATION_METRIC,
            "Merchant simulator call duration in seconds.",
            buckets=LATENCY_BUCKETS_SECONDS,
            registry=registry,
        )

    def observe_dispatch(self, outcome: str, seconds: float) -> None:
        self.dispatches.increment(outcome)
        self._dispatch_duration.observe(seconds)

    def observe_simulator_call(self, answer: str, seconds: float) -> None:
        self.simulator_calls.increment(answer)
        self._simulator_duration.observe(seconds)


def render_metrics(registry: CollectorRegistry) -> tuple[bytes, str]:
    """The Prometheus text exposition of ``registry`` and its content type, for ``/metrics``."""
    return generate_latest(registry), CONTENT_TYPE_LATEST


def serve_metrics(registry: CollectorRegistry, port: int, host: str) -> None:
    """Expose ``registry`` on ``host:port`` from a daemon thread (the workers, which have no
    HTTP server of their own). Compose binds ``0.0.0.0`` so Prometheus can scrape over the
    Compose network, and publishes no host port for it."""
    start_http_server(port, addr=host, registry=registry)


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


# ======================================================================================
# M8 (M8-06c): the webhook sender (DATA_MODEL §22.13; ADR-186). No tenant, endpoint, URL or
# host label; every series is exported at zero from construction.
# ======================================================================================

WEBHOOK_DELIVERIES_CREATED_METRIC = "agentpay_webhook_deliveries_created"
"""Exported as ``agentpay_webhook_deliveries_created_total``."""
WEBHOOK_ATTEMPTS_METRIC = "agentpay_webhook_attempts"
"""Exported as ``agentpay_webhook_attempts_total``."""
WEBHOOK_DELIVERIES_COMPLETED_METRIC = "agentpay_webhook_deliveries_completed"
"""Exported as ``agentpay_webhook_deliveries_completed_total``."""
WEBHOOK_PENDING_DELIVERIES_METRIC = "agentpay_webhook_pending_deliveries"
WEBHOOK_OLDEST_PENDING_AGE_METRIC = "agentpay_webhook_oldest_pending_age_seconds"

WEBHOOK_ATTEMPT_RESULTS: Final = ("succeeded", *(failure.value for failure in DeliveryFailure))
WEBHOOK_COMPLETED_STATUSES: Final = ("SUCCEEDED", "DEAD", "CANCELLED")


class WebhookSenderMetrics:
    """The ``webhook-sender``'s families (DATA_MODEL §22.13). ``CANCELLED`` is a label of the
    completed counter but the sender never increments it: a cancellation is the API's disable
    (DATA_MODEL §22.6 W-D), not a sender outcome, so the series stays 0 here."""

    def __init__(self, registry: CollectorRegistry) -> None:
        self.registry = registry
        self._created = Counter(
            WEBHOOK_DELIVERIES_CREATED_METRIC,
            "Webhook deliveries created by the fan-out consumer (after its commit).",
            registry=registry,
        )
        self._attempts = Counter(
            WEBHOOK_ATTEMPTS_METRIC,
            "Webhook delivery attempts, by result (succeeded or the last_failure code).",
            ["result"],
            registry=registry,
        )
        self._completed = Counter(
            WEBHOOK_DELIVERIES_COMPLETED_METRIC,
            "Webhook deliveries that reached a terminal status, by status.",
            ["status"],
            registry=registry,
        )
        self._pending = Gauge(
            WEBHOOK_PENDING_DELIVERIES_METRIC,
            "Webhook deliveries currently PENDING.",
            registry=registry,
        )
        self._oldest_age = Gauge(
            WEBHOOK_OLDEST_PENDING_AGE_METRIC,
            "Age of the oldest PENDING webhook delivery (0 when none).",
            registry=registry,
        )
        for result in WEBHOOK_ATTEMPT_RESULTS:
            self._attempts.labels(result)
        for status in WEBHOOK_COMPLETED_STATUSES:
            self._completed.labels(status)

    def record_created(self, count: int = 1) -> None:
        self._created.inc(_count(count, "count"))

    def record_attempt(self, result: str) -> None:
        self._attempts.labels(_require(result, WEBHOOK_ATTEMPT_RESULTS, "attempt result")).inc()

    def record_completed(self, status: str, count: int = 1) -> None:
        label = _require(status, WEBHOOK_COMPLETED_STATUSES, "completed status")
        self._completed.labels(label).inc(_count(count, "count"))

    def set_backlog(self, *, pending: int, oldest_age_seconds: float) -> None:
        count = _count(pending, "pending")
        if (
            isinstance(oldest_age_seconds, bool)
            or not isinstance(oldest_age_seconds, int | float)
            or not math.isfinite(oldest_age_seconds)
            or oldest_age_seconds < 0
        ):
            raise ValueError("oldest_age_seconds must be a non-negative finite number")
        self._pending.set(count)
        self._oldest_age.set(oldest_age_seconds if count else 0)
