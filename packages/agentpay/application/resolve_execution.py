"""Resolving a ``RECONCILIATION_REQUIRED`` execution (M6-00b; DATA_MODEL §20.9, §20.15;
ADR-144; closes DM-17, DM-21).

Run only by the platform operator's ``scripts/agentpay_admin.py resolve-execution`` (no API
route). The evidence is the simulator's own durable record, read with no transaction open; with
``send_if_unknown`` and no outcome on record, one re-send with the same ``execution_id`` and
binding (the simulator dedupes, so at most one effect ever). Only ``SUCCEEDED`` or ``DECLINED``
settles anything; every other answer is a refusal that changes nothing, and the absence of a
record never releases budget (ADR-052).

The settlement is one short transaction in TX-B order (request -> grant -> execution ->
reservation -> bucket, §20.12), fenced on ``status = 'RECONCILIATION_REQUIRED'``, so a second
resolver changes nothing. Audit ``execution.reconciliation_resolved`` (actor operator) and the
outbox event (``settled_by: operator``) commit with the change or not at all.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final, Protocol

from agentpay.application.dispatch_executions import ExecutionDispatchStore
from agentpay.application.errors import InvariantViolationError
from agentpay.application.outbox import record_event
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.repositories import ExecutionRow
from agentpay.application.settle_reservation import commit_reservation, release_reservation
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.domain.execution import ExecutionStatus, FailureCode
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import PurchaseStatus
from agentpay.domain.reservation import SettleOutcome
from agentpay.events.payloads import execution_failed, execution_succeeded
from agentpay.execution.outcome import (
    Answer,
    AnswerKind,
    RecordKind,
    RecordReading,
    RecordRefusal,
    SentExecution,
)

logger = logging.getLogger(__name__)

_SETTLED_EXECUTION_STATUSES: Final = frozenset({ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED})
_SETTLED_REQUEST_STATUSES: Final = frozenset({PurchaseStatus.SUCCEEDED, PurchaseStatus.FAILED})


class SimulatorRecordReader(Protocol):
    """The operator command's route to the merchant simulator (§20.16). Neither call raises for
    a transport failure or an HTTP status; the caller holds no transaction during either."""

    def read_record(self, sent: SentExecution) -> RecordReading:
        """``GET /v1/executions/{id}`` with the service token, classified against ``sent``."""
        ...

    def execute(self, sent: SentExecution) -> Answer:
        """``POST /v1/executions`` with the same ID and binding, classified per §19.10.1."""
        ...


class Evidence(StrEnum):
    """``evidence`` in the audit metadata (§20.15)."""

    SIMULATOR_RECORD = "simulator_record"
    SIMULATOR_RESEND = "simulator_resend"


class ResolutionOutcome(StrEnum):
    RESOLVED = "resolved"
    UNCHANGED = "unchanged"
    """Already settled, or another resolver won: nothing written (exit 0)."""
    REFUSED = "refused"
    """No evidence, or nothing to resolve: nothing written (exit 1)."""


class RefusalReason(StrEnum):
    """Fixed text the CLI prints after ``refused:``; never echoes simulator text."""

    NO_SUCH_EXECUTION = "no such execution"
    STILL_DISPATCHING = "still being dispatched"
    NO_OUTCOME = "the simulator has no outcome"
    BINDING_MISMATCH = "the simulator's record has a different binding"
    AUTH_REJECTED = "the simulator refused the service token"
    UNREACHABLE = "the simulator could not be reached"
    UNPARSEABLE = "the simulator's answer could not be read"
    UNEXPECTED_STATUS = "the simulator gave an unexpected answer"
    RESEND_NOT_DEFINITIVE = "the re-sent execution got no definitive answer"


_RECORD_REFUSALS: Final = {
    RecordRefusal.BINDING_MISMATCH: RefusalReason.BINDING_MISMATCH,
    RecordRefusal.AUTH_REJECTED: RefusalReason.AUTH_REJECTED,
    RecordRefusal.UNREACHABLE: RefusalReason.UNREACHABLE,
    RecordRefusal.UNPARSEABLE: RefusalReason.UNPARSEABLE,
    RecordRefusal.UNEXPECTED_STATUS: RefusalReason.UNEXPECTED_STATUS,
}


@dataclass(frozen=True, slots=True)
class Resolution:
    outcome: ResolutionOutcome
    execution_id: uuid.UUID
    status: ExecutionStatus | None
    """The execution's status after the command; ``None`` when refused."""
    evidence: Evidence | None
    """Set only when ``RESOLVED``."""
    refusal: RefusalReason | None
    """Set only when ``REFUSED``."""


@dataclass(frozen=True, slots=True)
class _Finding:
    """What the evidence settles: ``SUCCEEDED`` with reference and instant, or ``FAILED``."""

    status: ExecutionStatus
    simulator_reference: str | None
    recorded_at: datetime | None
    evidence: Evidence


def _refused(execution_id: uuid.UUID, reason: RefusalReason) -> Resolution:
    return Resolution(ResolutionOutcome.REFUSED, execution_id, None, None, reason)


def _unchanged(execution_id: uuid.UUID, status: ExecutionStatus) -> Resolution:
    return Resolution(ResolutionOutcome.UNCHANGED, execution_id, status, None, None)


class ResolveExecution:
    """``__call__`` raises ``InvariantViolationError`` when the request or grant is not in the
    state an unresolved execution implies (nothing written), and ``DispatchDatabaseError`` for
    any database error, lock timeout included (rolled back)."""

    def __init__(
        self,
        *,
        store: ExecutionDispatchStore,
        simulator: SimulatorRecordReader,
        clock: Clock,
        ids: IdGenerator,
    ) -> None:
        self._store = store
        self._simulator = simulator
        self._clock = clock
        self._ids = ids

    def __call__(
        self, execution_id: uuid.UUID, *, send_if_unknown: bool, correlation_id: str
    ) -> Resolution:
        # Step 1: unlocked read, any tenant (platform operator). The row's tenant scopes the rest.
        with self._store.transaction() as uow:
            row = uow.execution_attempts.get_for_operator(execution_id)
        if row is None:
            return _refused(execution_id, RefusalReason.NO_SUCH_EXECUTION)
        if row.status in _SETTLED_EXECUTION_STATUSES:
            return _unchanged(execution_id, row.status)
        if row.status is not ExecutionStatus.RECONCILIATION_REQUIRED:
            return _refused(execution_id, RefusalReason.STILL_DISPATCHING)

        # Steps 2-3: no transaction or connection is held during the simulator calls.
        finding = self._evidence(row, send_if_unknown=send_if_unknown)
        if isinstance(finding, RefusalReason):
            logger.error(
                "execution.resolution_refused",
                extra={"execution_id": str(execution_id), "reason": finding.name.lower()},
            )
            return _refused(execution_id, finding)
        return self._settle(row, finding, correlation_id)

    def _evidence(self, row: ExecutionRow, *, send_if_unknown: bool) -> _Finding | RefusalReason:
        sent = SentExecution(
            execution_id=row.id,
            merchant_id=row.merchant_id,
            amount_minor=row.amount_minor,
            currency=row.currency,
        )
        reading = self._simulator.read_record(sent)
        if reading.kind is RecordKind.SUCCEEDED:
            return _Finding(
                ExecutionStatus.SUCCEEDED,
                reading.simulator_reference,
                reading.recorded_at,
                Evidence.SIMULATOR_RECORD,
            )
        if reading.kind is RecordKind.DECLINED:
            return _Finding(ExecutionStatus.FAILED, None, None, Evidence.SIMULATOR_RECORD)
        if reading.kind is RecordKind.REFUSED:
            if reading.refusal is None:
                raise InvariantViolationError()
            return _RECORD_REFUSALS[reading.refusal]
        if not send_if_unknown:
            return RefusalReason.NO_OUTCOME
        answer = self._simulator.execute(sent)
        if answer.kind is AnswerKind.SUCCEEDED:
            return _Finding(
                ExecutionStatus.SUCCEEDED,
                answer.simulator_reference,
                answer.recorded_at,
                Evidence.SIMULATOR_RESEND,
            )
        if answer.kind is AnswerKind.DECLINED:
            return _Finding(ExecutionStatus.FAILED, None, None, Evidence.SIMULATOR_RESEND)
        return RefusalReason.RESEND_NOT_DEFINITIVE

    def _settle(self, row: ExecutionRow, finding: _Finding, correlation_id: str) -> Resolution:
        """Steps 4-8, one transaction in TX-B order."""
        tenant_id, request_id, execution_id = row.tenant_id, row.purchase_request_id, row.id
        succeeded = finding.status is ExecutionStatus.SUCCEEDED
        failure_code = None if succeeded else FailureCode.MERCHANT_DECLINED
        # Generated before BEGIN (record_event's contract).
        event_id, audit_id = self._ids.new_id(), self._ids.new_id()
        now = self._clock.now()
        with self._store.transaction() as uow:
            request = uow.purchase_requests.lock(tenant_id, request_id, skip_locked=False)
            if request is not None and request.status in _SETTLED_REQUEST_STATUSES:
                # A request leaves EXECUTING only in the transaction that settles its
                # execution, so another resolver won while this one read the simulator.
                current = uow.execution_attempts.get_for_operator(execution_id)
                if current is None or current.status not in _SETTLED_EXECUTION_STATUSES:
                    raise InvariantViolationError()
                return self._lost(execution_id, current.status)
            if request is None or request.status is not PurchaseStatus.EXECUTING:
                raise InvariantViolationError()
            grant = uow.authorization_grants.lock_for_purchase(tenant_id, request_id)
            if grant is None or grant.status is not GrantStatus.CLAIMED:
                raise InvariantViolationError()

            settled = uow.execution_attempts.resolve_reconciliation(
                tenant_id,
                execution_id,
                now=now,
                to_status=finding.status,
                failure_code=failure_code,
                simulator_reference=finding.simulator_reference,
                result_recorded_at=finding.recorded_at,
            )
            if settled is None:
                current = uow.execution_attempts.get_for_operator(execution_id)
                if current is None:
                    raise InvariantViolationError()
                return self._lost(execution_id, current.status)
            if settled.grant_id != grant.id:
                raise InvariantViolationError()

            purchase_to = PurchaseStatus.SUCCEEDED if succeeded else PurchaseStatus.FAILED
            if not uow.purchase_requests.settle_execution(
                tenant_id, request_id, to_status=purchase_to, now=now
            ):
                raise InvariantViolationError()
            if not uow.authorization_grants.consume(tenant_id, grant.id, now):
                raise InvariantViolationError()
            settle_hold = commit_reservation if succeeded else release_reservation
            hold = settle_hold(uow, tenant_id, request_id, now)
            if hold.outcome is not SettleOutcome.TRANSITIONED or hold.reservation is None:
                raise InvariantViolationError()
            reservation = hold.reservation

            uow.audit_events.add(
                AuditRecord(
                    id=audit_id,
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=Actor.operator(),
                    action=AuditAction.EXECUTION_RECONCILIATION_RESOLVED,
                    resource_type=ResourceType.PURCHASE_REQUEST,
                    resource_id=request_id,
                    correlation_id=correlation_id,
                    metadata={
                        "execution_id": str(execution_id),
                        "grant_id": str(grant.id),
                        "outcome": finding.status.value,
                        "failure_code": None if failure_code is None else failure_code.value,
                        "simulator_reference": finding.simulator_reference,
                        "evidence": finding.evidence.value,
                        "reservation_id": str(reservation.id),
                        "reservation_status": reservation.status.value,
                    },
                )
            )
            if succeeded:
                if finding.simulator_reference is None:
                    raise InvariantViolationError()
                draft = execution_succeeded(
                    tenant_id=tenant_id,
                    purchase_request_id=request_id,
                    agent_id=row.agent_id,
                    execution_id=execution_id,
                    grant_id=grant.id,
                    attempt_count=settled.attempt_count,
                    simulator_reference=finding.simulator_reference,
                    reservation_id=reservation.id,
                    settled_by="operator",
                )
            else:
                draft = execution_failed(
                    tenant_id=tenant_id,
                    purchase_request_id=request_id,
                    agent_id=row.agent_id,
                    execution_id=execution_id,
                    grant_id=grant.id,
                    attempt_count=settled.attempt_count,
                    failure_code=FailureCode.MERCHANT_DECLINED,
                    reservation_id=reservation.id,
                    settled_by="operator",
                )
            record_event(uow, draft, event_id=event_id, now=now, correlation_id=correlation_id)
            uow.commit()
        logger.info(
            "execution.reconciliation_resolved",
            extra={
                "execution_id": str(execution_id),
                "status": finding.status.value,
                "evidence": finding.evidence.value,
            },
        )
        return Resolution(
            ResolutionOutcome.RESOLVED, execution_id, finding.status, finding.evidence, None
        )

    @staticmethod
    def _lost(execution_id: uuid.UUID, status: ExecutionStatus) -> Resolution:
        logger.info("execution.resolution_unchanged", extra={"execution_id": str(execution_id)})
        return _unchanged(execution_id, status)
