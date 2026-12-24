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

from collections.abc import Iterable
from dataclasses import dataclass

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
    start_http_server,
)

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
    """Purchase-path counters, incremented only for committed transactions (ADR-M6-07-2).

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
