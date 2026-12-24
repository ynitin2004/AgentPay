"""The steps approve and deny share (DATA_MODEL §18.8, §18.12, §18.13; API_SPEC §16.3, §16.4,
§16.7, §16.9; ADR-106, ADR-108).

One transaction, locks in the global order (§18.12): [agent ``FOR SHARE``, approve only] ->
human-scope idempotency claim -> purchase request ``FOR UPDATE`` -> reservation ``FOR UPDATE``
-> bucket (approve's B' or a release). Everything the caller can influence (key, note, path ID)
is checked, and ``now``, the claim ID and the approval ID are fixed, before ``BEGIN``.

Decisions:

- Lock waits: ``SET LOCAL lock_timeout = '2s'``. A wait on the claim is ``409
  idempotency_in_progress`` (the idempotency repository maps it); every other wait (agent,
  request, reservation, bucket, the expiry's reservation and bucket statements) leaves as
  ``PurchaseRequestBusyError`` after the rollback (§18.13), through
  ``UnitOfWork.raise_on_lock_timeout`` and, for the bucket lock that the M3 repository maps to
  ``BudgetBusyError``, by translation here.
- A2, A1, A4 and every error roll back, so the claim goes with them and the key is not
  consumed. A3 commits the expiry and deletes its own still-empty claim before ``COMMIT``.
- Replay returns the stored ``200`` bytes and writes nothing, whatever the request's state now
  (also after expiry, F-65). A key reused with another hash is ``409`` and the conflict is
  audited in its own transaction after the rollback (ADR-084 pattern).
- The ``200`` body is the purchase representation read back inside the transaction after the
  writes, with the ``approval`` member, rendered once; the same bytes are stored and returned.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from agentpay.application.context import ApproverContext
from agentpay.application.create_purchase_request import check_idempotency_key
from agentpay.application.errors import (
    BudgetBusyError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvariantViolationError,
    PurchaseRequestBusyError,
    PurchaseRequestNotFoundError,
    PurchaseRequestNotPendingError,
)
from agentpay.application.expire_purchase_request import ExpirySource, expire_purchase_request
from agentpay.application.outbox import record_event
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.purchase_views import ApprovalView, PurchaseRequestView, RevalidationView
from agentpay.application.repositories import (
    AgentRow,
    ApprovalRow,
    HumanIdempotencyRecordRow,
    LockedPurchaseRequest,
    SpendingReservationRow,
)
from agentpay.application.settle_reservation import release_reservation
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.approvals import (
    ApprovalDecision,
    RequestCheck,
    ReservationAction,
    check_request,
)
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.domain.approval import ApprovalAction, ApprovalOutcome, validate_note
from agentpay.domain.canonical import approval_request_hash
from agentpay.domain.purchase import PurchaseStatus
from agentpay.domain.reservation import ReservationStatus, SettleOutcome
from agentpay.events.payloads import (
    EventDraft,
    purchase_request_approved,
    purchase_request_denied,
)

logger = logging.getLogger(__name__)

APPROVE_OPERATION: Final = "approval.approve"
DENY_OPERATION: Final = "approval.deny"
"""``idempotency_records.operation`` of the two routes: separate scopes (API_SPEC §16.7)."""
IDEMPOTENCY_RETENTION: Final = timedelta(hours=24)
"""ADR-024, as ``idempotency_records_retention`` checks."""
LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""The 2 s lock wait of §18.8 step 0 (a contract value, not a setting)."""
OK_STATUS: Final = 200

ApprovalResponseRenderer = Callable[[PurchaseRequestView], bytes]
"""Serialises the ``200`` body (the API's transport schema, for a human reader). Called once
per decided action; its bytes are stored for replay and returned."""


@dataclass(frozen=True, slots=True)
class ApprovalResult:
    request_id: uuid.UUID
    body: bytes
    """The exact ``200`` body: new, or stored by the first use of the key."""
    replayed: bool


@dataclass(frozen=True, slots=True)
class Decided:
    """What a route decided under the locks: the decision and, for an approve, the number of
    the version it was evaluated against (``None`` without a policy, and for a deny)."""

    decision: ApprovalDecision
    policy_version: int | None


Decide = Callable[
    [UnitOfWork, LockedPurchaseRequest, SpendingReservationRow, AgentRow | None, datetime],
    Decided,
]
"""§18.8 step 6: approve re-evaluates; deny returns ``decide_denial()`` and reads nothing."""


@dataclass(frozen=True, slots=True)
class _Call:
    """One validated call: everything fixed before ``BEGIN``."""

    context: ApproverContext
    operation: str
    request_id: uuid.UUID
    key: str
    note: str | None
    now: datetime
    claim: HumanIdempotencyRecordRow
    approval_id: uuid.UUID
    event_id: uuid.UUID
    """The outbox event of a decided action (DATA_MODEL §20.5); unused on any other path."""


class ApprovalTransaction:
    """Runs one approve or deny. ``lock_agent`` is approve's step 1/1b (deny takes no agent
    lock and reads no policy, §18.7)."""

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        render: ApprovalResponseRenderer,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._render = render

    def run(
        self,
        context: ApproverContext,
        request_id: uuid.UUID,
        idempotency_key: str,
        note: str | None,
        *,
        operation: str,
        lock_agent: bool,
        decide: Decide,
    ) -> ApprovalResult:
        if not isinstance(context, ApproverContext):
            raise TypeError("approve and deny take an ApproverContext")
        if not isinstance(request_id, uuid.UUID):
            raise TypeError("request_id must be a UUID (the API answers a non-UUID path 404)")
        key = check_idempotency_key(idempotency_key)
        stored_note = validate_note(note)
        now = self._clock.now()
        approval_id = self._ids.new_id()
        call = _Call(
            context=context,
            operation=operation,
            request_id=request_id,
            key=key,
            note=stored_note,
            now=now,
            claim=HumanIdempotencyRecordRow(
                id=self._ids.new_id(),
                tenant_id=context.tenant_id,
                human_principal_id=context.human_principal_id,
                operation=operation,
                idempotency_key=key,
                request_hash=approval_request_hash(request_id=request_id, note=stored_note),
                resource_id=approval_id,
                response_status=None,
                response_body=None,
                created_at=now,
                expires_at=now + IDEMPOTENCY_RETENTION,
            ),
            approval_id=approval_id,
            event_id=self._ids.new_id(),
        )
        try:
            return self._transact(call, lock_agent, decide)
        except IdempotencyKeyConflictError as conflict:
            self._record_conflict(call, conflict.resource_id)
            raise

    def _transact(self, call: _Call, lock_agent: bool, decide: Decide) -> ApprovalResult:
        tenant_id = call.context.tenant_id
        with self._uow_factory() as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            uow.raise_on_lock_timeout(PurchaseRequestBusyError)
            agent: AgentRow | None = None
            seen_agent_id: uuid.UUID | None = None
            if lock_agent:
                # Steps 1, 1b: the agent before the claim (§18.12 position 2), so a suspend or
                # revoke serialises with this approve (API_SPEC §16.10).
                seen_agent_id = uow.purchase_requests.agent_of(tenant_id, call.request_id)
                if seen_agent_id is not None:
                    agent = uow.agents.lock_shared(tenant_id, seen_agent_id)
                    if agent is None:
                        raise InvariantViolationError("a purchase request's agent has no row")
            replay = _claim(uow, call)
            if replay is not None:
                # Nothing written (a takeover delete is undone too): leave without commit.
                return replay
            # Step 3.
            request = uow.purchase_requests.lock(tenant_id, call.request_id, skip_locked=False)
            if request is None:
                raise PurchaseRequestNotFoundError()
            if lock_agent and request.agent_id != seen_agent_id:
                raise InvariantViolationError("a purchase request's agent changed")
            check = check_request(
                status=request.status, expires_at=request.expires_at, now=call.now
            )
            if check is RequestCheck.NOT_PENDING:
                raise PurchaseRequestNotPendingError(request.status)  # A2
            if check is RequestCheck.PAST_DEADLINE:
                # Step 4 (A3): commit the expiry, with the claim removed (key not consumed).
                expire_purchase_request(
                    uow,
                    tenant_id,
                    request.id,
                    PurchaseStatus.PENDING_APPROVAL,
                    call.now,
                    ExpirySource.APPROVAL_CALL,
                    ids=self._ids,
                    correlation_id=call.context.correlation_id,
                )
                if not uow.idempotency_records.delete_claim(tenant_id, call.claim.id):
                    raise InvariantViolationError("the uncommitted claim was not deleted")
                uow.commit()
                raise PurchaseRequestNotPendingError(PurchaseStatus.EXPIRED)
            try:
                body = self._decide_and_write(uow, call, request, agent, decide)
            except BudgetBusyError as busy:
                raise PurchaseRequestBusyError() from busy
            uow.commit()
        return ApprovalResult(request_id=call.request_id, body=body, replayed=False)

    def _decide_and_write(
        self,
        uow: UnitOfWork,
        call: _Call,
        request: LockedPurchaseRequest,
        agent: AgentRow | None,
        decide: Decide,
    ) -> bytes:
        """Steps 5-10 on an actionable request; returns the stored ``200`` body."""
        tenant_id = call.context.tenant_id
        # Step 5 (A4): a pending, unexpired request always has a HELD hold (AP-9).
        reservation = uow.spending_reservations.lock(tenant_id, request.id)
        if reservation is None or reservation.status is not ReservationStatus.HELD:
            logger.error(
                "approval.invariant_violated", extra={"purchase_request_id": str(request.id)}
            )
            raise InvariantViolationError("a pending request has no HELD reservation")
        # Step 6.
        decided = decide(uow, request, reservation, agent, call.now)
        decision = decided.decision
        # Step 7.
        if decision.reservation_action is ReservationAction.RELEASE:
            settled = release_reservation(uow, tenant_id, request.id, call.now)
            if settled.outcome is not SettleOutcome.TRANSITIONED or settled.reservation is None:
                raise InvariantViolationError("the locked HELD reservation was not released")
            reservation = settled.reservation
        if not uow.purchase_requests.decide(
            tenant_id, request.id, to_status=decision.request_status, now=call.now
        ):
            raise InvariantViolationError("the locked pending request did not move")
        # Step 8.
        revalidation = decision.revalidation
        uow.approvals.add(
            ApprovalRow(
                id=call.approval_id,
                tenant_id=tenant_id,
                agent_id=request.agent_id,
                purchase_request_id=request.id,
                approver_id=call.context.human_principal_id,
                action=decision.action,
                outcome=decision.outcome,
                note=call.note,
                revalidation_decision=None if revalidation is None else revalidation.decision,
                revalidation_reason_codes=(
                    None if revalidation is None else revalidation.reason_codes
                ),
                revalidation_policy_version_id=(
                    None if revalidation is None else revalidation.policy_version_id
                ),
                decided_at=call.now,
            )
        )
        # Step 9.
        uow.audit_events.add(self._audit(call, request.id, decision, reservation))
        record_event(
            uow,
            _event(call, request, decision, reservation),
            event_id=call.event_id,
            now=call.now,
            correlation_id=call.context.correlation_id,
        )
        # Step 10.
        view = uow.purchase_requests.get(tenant_id, request.id, agent_id=None)
        if view is None:
            raise InvariantViolationError("the locked request cannot be read back")
        body = self._render(
            dataclasses.replace(
                view,
                approval=ApprovalView(
                    approval_id=call.approval_id,
                    action=decision.action,
                    outcome=decision.outcome,
                    approver_id=call.context.human_principal_id,
                    note=call.note,
                    revalidation=(
                        None
                        if revalidation is None
                        else RevalidationView(
                            decision=revalidation.decision,
                            reason_codes=revalidation.reason_codes,
                            policy_version_id=revalidation.policy_version_id,
                            policy_version=(
                                None
                                if revalidation.policy_version_id is None
                                else decided.policy_version
                            ),
                        )
                    ),
                    decided_at=call.now,
                ),
            )
        )
        if not uow.idempotency_records.complete(
            tenant_id, call.claim.id, response_status=OK_STATUS, response_body=body
        ):
            raise InvariantViolationError("the claimed idempotency record was not completed")
        return body

    def _audit(
        self,
        call: _Call,
        request_id: uuid.UUID,
        decision: ApprovalDecision,
        reservation: SpendingReservationRow,
    ) -> AuditRecord:
        """DATA_MODEL §18.11. Never the note, a key or a hash."""
        metadata: dict[str, object] = {
            "approval_id": str(call.approval_id),
            "action": decision.action.value,
            "outcome": decision.outcome.value,
            "reservation_id": str(reservation.id),
            "reservation_status": reservation.status.value,
        }
        revalidation = decision.revalidation
        if decision.action is ApprovalAction.DENY:
            action = AuditAction.APPROVAL_DENIED
        else:
            if revalidation is None:
                raise InvariantViolationError("an approve without its revalidation")
            action = (
                AuditAction.APPROVAL_APPROVED
                if decision.outcome is ApprovalOutcome.APPROVED
                else AuditAction.APPROVAL_REVALIDATION_DENIED
            )
            metadata["revalidation_decision"] = revalidation.decision.value
            metadata["revalidation_reason_codes"] = [c.value for c in revalidation.reason_codes]
            metadata["revalidation_policy_version_id"] = (
                None
                if revalidation.policy_version_id is None
                else str(revalidation.policy_version_id)
            )
        return AuditRecord(
            id=self._ids.new_id(),
            tenant_id=call.context.tenant_id,
            created_at=call.now,
            actor=call.context.actor,
            action=action,
            resource_type=ResourceType.PURCHASE_REQUEST,
            resource_id=request_id,
            correlation_id=call.context.correlation_id,
            metadata=metadata,
        )

    def _record_conflict(self, call: _Call, purchase_request_id: uuid.UUID) -> None:
        """``approval.idempotency_conflict`` in its own transaction; a failed write is logged
        and the ``409`` stands (the refusal is already the safe outcome)."""
        try:
            record = AuditRecord(
                id=self._ids.new_id(),
                tenant_id=call.context.tenant_id,
                created_at=call.now,
                actor=call.context.actor,
                action=AuditAction.APPROVAL_IDEMPOTENCY_CONFLICT,
                resource_type=ResourceType.PURCHASE_REQUEST,
                resource_id=purchase_request_id,
                correlation_id=call.context.correlation_id,
                metadata={
                    "operation": call.operation,
                    "idempotency_key_sha256": hashlib.sha256(call.key.encode("ascii")).hexdigest(),
                },
            )
            with self._uow_factory() as uow:
                uow.audit_events.add(record)
                uow.commit()
        except Exception:
            logger.exception("approval.rejection_not_recorded")


def _event(
    call: _Call,
    request: LockedPurchaseRequest,
    decision: ApprovalDecision,
    reservation: SpendingReservationRow,
) -> EventDraft:
    """DATA_MODEL §20.4/§20.5: ``purchase_request.approved``, or ``purchase_request.denied``
    from a deny (``approval_deny``) or an approve whose revalidation denied
    (``approval_revalidation``). A pending request never has a grant."""
    revalidation = decision.revalidation
    if decision.outcome is ApprovalOutcome.APPROVED:
        if revalidation is None or revalidation.policy_version_id is None:
            raise InvariantViolationError("an approved request without its judged version")
        return purchase_request_approved(
            tenant_id=call.context.tenant_id,
            purchase_request_id=request.id,
            agent_id=request.agent_id,
            approval_id=call.approval_id,
            revalidation_decision=revalidation.decision,
            revalidation_policy_version_id=revalidation.policy_version_id,
        )
    return purchase_request_denied(
        tenant_id=call.context.tenant_id,
        purchase_request_id=request.id,
        agent_id=request.agent_id,
        from_status=PurchaseStatus.PENDING_APPROVAL,
        source="approval_deny" if revalidation is None else "approval_revalidation",
        approval_id=call.approval_id,
        reason_codes=() if revalidation is None else revalidation.reason_codes,
        policy_version_id=None if revalidation is None else revalidation.policy_version_id,
        reservation_id=reservation.id,
        grant_id=None,
    )


def _claim(uow: UnitOfWork, call: _Call) -> ApprovalResult | None:
    """§18.8 steps 2 and 2a: ``None`` when this call owns the key, a replay otherwise."""
    records = uow.idempotency_records
    claim = call.claim
    if records.claim_human(claim):
        return None
    scope = (claim.tenant_id, claim.human_principal_id, claim.operation, claim.idempotency_key)
    existing = records.get_human(*scope)
    if existing is not None and existing.expires_at <= call.now:
        # Expired is absent whether or not the janitor has run (API_SPEC §16.7, F-49 pattern).
        records.delete_expired(claim.tenant_id, existing.id, call.now)
        if records.claim_human(claim):
            return None
        existing = records.get_human(*scope)
        if existing is not None and existing.expires_at <= call.now:
            existing = None
    if existing is None:
        raise IdempotencyInProgressError()
    if existing.request_hash != claim.request_hash:
        purchase_request_id = uow.approvals.purchase_request_of(
            claim.tenant_id, existing.resource_id
        )
        if purchase_request_id is None:
            # The deferred approval FK makes a committed record without its approval impossible.
            raise InvariantViolationError("a committed approval record has no approval")
        raise IdempotencyKeyConflictError(purchase_request_id)
    if existing.response_status != OK_STATUS or existing.response_body is None:
        logger.critical(
            "idempotency.record_without_response", extra={"record_id": str(existing.id)}
        )
        raise InvariantViolationError("a committed idempotency record has no response")
    # The hash binds the path's request ID, so the replay is about this request.
    return ApprovalResult(request_id=call.request_id, body=existing.response_body, replayed=True)
