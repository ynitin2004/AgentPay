"""Prometheus metrics (ADR-012, ADR-064). M1 has one: the security-event counter.

``SecurityEventMetrics`` satisfies ``agentpay.application.ports.SecurityEventCounter``
structurally; the application layer never imports this module (ARCHITECTURE §4 rule 3).
Exposure over HTTP (``/metrics``) is task M6-07; until then the counter is read from its
registry, which the composition root passes in so tests can use a private one.
"""

from __future__ import annotations

from collections.abc import Iterable

from prometheus_client import CollectorRegistry, Counter

SECURITY_EVENTS_METRIC = "agentpay_security_events"
"""Exported as ``agentpay_security_events_total`` (DATA_MODEL §11.2)."""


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
