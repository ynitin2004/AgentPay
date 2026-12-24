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

from collections.abc import Iterable
from dataclasses import dataclass

from prometheus_client import CollectorRegistry, Counter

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
