"""A ``SqlUnitOfWork`` that feeds the purchase-path metrics and names worker spans (M6-07).

Counting from committed audit records (ADR-M6-07-2): every business transition already writes
an ``audit_events`` row in the transaction that makes it (AGENTS.md, INV-8), so counting the
records a unit of work added, **after** its commit returned, counts exactly the transitions that
happened: a rolled-back transaction counts nothing, an idempotent replay writes no record and
counts nothing, and no use case needs a metrics dependency. Labels come only from the audit
action and, for creation, the closed ``Decision`` value; never from IDs or free text.

Worker span names: the execution worker's store opens one span per transaction; the first
execution-attempt statement of the transaction names it (``execution.claim``,
``execution.settle``, ``execution.schedule_retry``, ``execution.finalize_scan``).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from typing import Any, Final, Self

import sqlalchemy as sa
from opentelemetry import trace

from agentpay.application.repositories import (
    DispatchedExecution,
    ExhaustedExecution,
    SettledExecution,
)
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.actions import AuditAction
from agentpay.audit.records import AuditRecord
from agentpay.domain.execution import ExecutionStatus
from agentpay.domain.purchase import Decision
from agentpay.infrastructure.db.repositories import (
    SqlAuditEventRepository,
    SqlExecutionAttemptRepository,
)
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.observability.metrics import BusinessMetricCatalogue, BusinessMetrics
from agentpay.observability.tracing import mark_idle, set_attributes

logger = logging.getLogger(__name__)

RESERVATION_TRANSITIONS: Final = ("held", "committed", "released", "expired")
GRANT_TRANSITIONS: Final = (
    "issued",
    "reissued",
    "claimed",
    "consumed",
    "revoked",
    "expired",
    "rejected",
)
EXECUTION_OUTCOMES: Final = tuple(
    status.value for status in ExecutionStatus if status is not ExecutionStatus.PENDING
)

# Which committed audit action is which reservation transition. A hold is made only at
# creation (when a reservation was made) and leaves HELD exactly once (INV-2): committed by a
# successful execution; released by an approver's deny, a re-evaluation deny at approve, issue
# or execute, a cancel at a boundary, a revoke, or a failed execution; expired by the janitor
# or a late call (``reservation.expired`` is written in each case).
_RESERVATION_BY_ACTION: Final[Mapping[AuditAction, str]] = {
    AuditAction.EXECUTION_SUCCEEDED: "committed",
    AuditAction.APPROVAL_DENIED: "released",
    AuditAction.APPROVAL_REVALIDATION_DENIED: "released",
    AuditAction.PURCHASE_REQUEST_REVALIDATION_DENIED: "released",
    AuditAction.PURCHASE_REQUEST_CANCELLED: "released",
    AuditAction.GRANT_REVOKED: "released",
    AuditAction.EXECUTION_FAILED: "released",
    AuditAction.RESERVATION_EXPIRED: "expired",
}

_GRANT_BY_ACTION: Final[Mapping[AuditAction, str]] = {
    AuditAction.GRANT_ISSUED: "issued",
    AuditAction.GRANT_REISSUED: "reissued",
    AuditAction.EXECUTION_REQUESTED: "claimed",
    AuditAction.EXECUTION_SUCCEEDED: "consumed",
    AuditAction.EXECUTION_FAILED: "consumed",
    AuditAction.GRANT_REVOKED: "revoked",
    AuditAction.GRANT_EXPIRED: "expired",
    AuditAction.GRANT_REJECTED: "rejected",
}
# A boundary re-evaluation also revokes the request's ISSUED grant when there is one; its
# audit record names it in ``grant_id`` (DATA_MODEL §19.16).
_BOUNDARY_ACTIONS: Final = frozenset(
    {AuditAction.PURCHASE_REQUEST_REVALIDATION_DENIED, AuditAction.PURCHASE_REQUEST_CANCELLED}
)

_EXECUTION_BY_ACTION: Final[Mapping[AuditAction, str]] = {
    AuditAction.EXECUTION_SUCCEEDED: ExecutionStatus.SUCCEEDED.value,
    AuditAction.EXECUTION_FAILED: ExecutionStatus.FAILED.value,
    AuditAction.EXECUTION_RECONCILIATION_REQUIRED: ExecutionStatus.RECONCILIATION_REQUIRED.value,
}

_DECISIONS: Final = frozenset(decision.value for decision in Decision)


def business_metric_catalogue() -> BusinessMetricCatalogue:
    """The closed label sets, from the audit and domain catalogues."""
    return BusinessMetricCatalogue(
        audit_actions=[action.value for action in AuditAction],
        decisions=sorted(_DECISIONS),
        reservation_transitions=RESERVATION_TRANSITIONS,
        grant_transitions=GRANT_TRANSITIONS,
        execution_outcomes=EXECUTION_OUTCOMES,
    )


def record_committed(records: Iterable[AuditRecord], metrics: BusinessMetrics) -> None:
    """Count the audit records of one committed transaction. Never raises: the transaction
    has committed, and a metrics bug must not turn a done change into an error."""
    for record in records:
        try:
            action = record.action
            metrics.audit_events.increment(action.value)
            if action is AuditAction.PURCHASE_REQUEST_CREATED:
                decision = record.metadata.get("decision")
                if decision in _DECISIONS:
                    metrics.decisions.increment(str(decision))
                if record.metadata.get("reservation_id") is not None:
                    metrics.reservations.increment("held")
            reservation = _RESERVATION_BY_ACTION.get(action)
            if reservation is not None:
                metrics.reservations.increment(reservation)
            grant = _GRANT_BY_ACTION.get(action)
            if grant is not None:
                metrics.grants.increment(grant)
            elif action in _BOUNDARY_ACTIONS and record.metadata.get("grant_id") is not None:
                metrics.grants.increment("revoked")
            outcome = _EXECUTION_BY_ACTION.get(action)
            if outcome is not None:
                metrics.executions.increment(outcome)
        except Exception:
            logger.exception("metrics.audit_count_failed")


class _RecordingAuditEvents(SqlAuditEventRepository):
    def __init__(self, connection: sa.Connection, written: list[AuditRecord]) -> None:
        super().__init__(connection)
        self._written = written

    def add(self, record: AuditRecord) -> None:
        super().add(record)
        self._written.append(record)


def _name_current_span(name: str) -> None:
    trace.get_current_span().update_name(name)


class _SpanNamingExecutionAttempts(SqlExecutionAttemptRepository):
    """Names the transaction span opened by the execution worker's store."""

    def claim_due(self, *args: Any, **kwargs: Any) -> DispatchedExecution | None:
        _name_current_span("execution.claim")
        claimed = super().claim_due(*args, **kwargs)
        if claimed is None:
            mark_idle(trace.get_current_span())
        else:
            set_attributes(trace.get_current_span(), {"agentpay.execution_id": str(claimed.id)})
        return claimed

    def exhausted(self, *args: Any, **kwargs: Any) -> list[ExhaustedExecution]:
        _name_current_span("execution.finalize_scan")
        rows = super().exhausted(*args, **kwargs)
        if not rows:
            mark_idle(trace.get_current_span())
        return rows

    def schedule_retry(self, *args: Any, **kwargs: Any) -> bool:
        _name_current_span("execution.schedule_retry")
        return super().schedule_retry(*args, **kwargs)

    def settle(self, *args: Any, **kwargs: Any) -> SettledExecution | None:
        _name_current_span("execution.settle")
        return super().settle(*args, **kwargs)


class ObservedSqlUnitOfWork(SqlUnitOfWork):
    """``SqlUnitOfWork`` plus commit-time counting and, with ``name_worker_spans``, span naming.
    Behaviour is otherwise identical: same statements, same transaction, same errors."""

    def __init__(
        self,
        engine: sa.Engine,
        metrics: BusinessMetrics | None,
        *,
        name_worker_spans: bool = False,
    ) -> None:
        super().__init__(engine)
        self._metrics = metrics
        self._name_worker_spans = name_worker_spans
        self._written: list[AuditRecord] = []

    def __enter__(self) -> Self:
        super().__enter__()
        connection = self._require_connection()
        if self._metrics is not None:
            self._audit_events = _RecordingAuditEvents(connection, self._written)
        if self._name_worker_spans:
            self._execution_attempts = _SpanNamingExecutionAttempts(connection)
        return self

    def commit(self) -> None:
        super().commit()
        if self._metrics is not None:
            record_committed(self._written, self._metrics)
            self._written.clear()


def observed_unit_of_work_factory(engine: sa.Engine, metrics: BusinessMetrics) -> UnitOfWorkFactory:
    """What the API's composition root passes to the use cases instead of
    ``sql_unit_of_work_factory`` (same protocol)."""

    def factory() -> ObservedSqlUnitOfWork:
        return ObservedSqlUnitOfWork(engine, metrics)

    return factory
