"""Boundary re-evaluation at grant issue, re-issue and execute claim (DATA_MODEL §19.7, §19.9;
API_SPEC §17.7; ADR-027, ADR-117) and the in-transaction identity re-check those use cases share
(§19.9.1 step 1; ADR-083 pattern).

Runs inside the caller's transaction, after the request and reservation locks (and, at re-issue
or execute, the grant lock), with the caller's one instant ``now`` (ADR-123). The pure table is
``agentpay.authorization.decide_boundary``; this module reads its inputs and writes its committed
effects:

- B1/B2 (hard code, or B' fails): request ``-> DENIED``, the grant (if any) ``ISSUED ->
  REVOKED``, the hold released, audit ``purchase_request.revalidation_denied``, event
  ``purchase_request.denied`` (``issue_revalidation``/``execute_revalidation``, §20.5).
- B4 (approval now required, none recorded): request ``-> CANCELLED``, grant revoked, hold
  released, audit ``purchase_request.cancelled``, event ``purchase_request.cancelled``
  (``issue_approval_required``/``execute_approval_required``).
- B3/B5: nothing written; the caller goes on.

It never commits: the caller commits the refusal (deleting its idempotency claim first at
execute, §19.9.2 step 9) and raises ``refusal``; the creation-time ``decision`` and
``reason_codes`` columns are never rewritten. Lock order continues the caller's (§19.17): the
bucket ``FOR UPDATE`` for B' (only without a hard code), then the release statements on rows
already held.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from agentpay.application.context import AgentContext
from agentpay.application.create_purchase_request import policy_of
from agentpay.application.errors import (
    ApplicationError,
    ApprovalRequiredError,
    CredentialNoLongerValidError,
    InvariantViolationError,
    PurchaseRequestRevalidationDeniedError,
)
from agentpay.application.outbox import record_event
from agentpay.application.ports import IdGenerator
from agentpay.application.repositories import (
    AgentRow,
    CredentialRow,
    GrantRow,
    LockedPurchaseRequest,
    SpendingReservationRow,
)
from agentpay.application.settle_reservation import release_reservation
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.authorization.boundary import (
    BoundaryDecision,
    BoundaryEvaluation,
    BoundaryOutcome,
    decide_boundary,
)
from agentpay.domain.money import Money
from agentpay.domain.purchase import Decision
from agentpay.domain.reservation import SettleOutcome
from agentpay.events import payloads
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import RevocationReason
from agentpay.identity.rejections import AuthFailureReason
from agentpay.policy.evaluation import PurchaseProposal, evaluate_policy
from agentpay.spending import still_fits


class Boundary(StrEnum):
    """Where the re-evaluation ran; recorded as ``boundary`` in the audit row (§19.16)."""

    ISSUE = "issue"
    EXECUTE = "execute"


# The event ``source`` of each refusal at each boundary (DATA_MODEL §20.4).
_DENIAL_SOURCE: Final[dict[Boundary, payloads.DenialSource]] = {
    Boundary.ISSUE: "issue_revalidation",
    Boundary.EXECUTE: "execute_revalidation",
}
_CANCELLATION_SOURCE: Final[dict[Boundary, payloads.CancellationSource]] = {
    Boundary.ISSUE: "issue_approval_required",
    Boundary.EXECUTE: "execute_approval_required",
}


def revalidation_metadata(evaluation: BoundaryEvaluation) -> dict[str, object]:
    """The ``revalidation_*`` audit keys of ``grant.issued``/``grant.reissued`` (and
    ``execution.requested``, M5-05b), §19.16."""
    return {
        "revalidation_decision": evaluation.decision.value,
        "revalidation_reason_codes": [code.value for code in evaluation.reason_codes],
        "revalidation_policy_version_id": (
            None if evaluation.policy_version_id is None else str(evaluation.policy_version_id)
        ),
    }


@dataclass(frozen=True, slots=True)
class BoundaryResult:
    """Exactly one of ``proceed`` (B3/B5, nothing written) and ``refusal`` (B1/B2/B4, effects
    written but not committed: the caller commits, then raises it)."""

    proceed: BoundaryEvaluation | None
    refusal: ApplicationError | None


# ---- identity re-check (§19.9.1 step 1, §19.9.2 step 2) ----------------------------------------


@dataclass(frozen=True, slots=True)
class LockedIdentity:
    """The agent row held ``FOR SHARE`` and the presenting credential, read before the request
    lock and judged with the transaction's one ``now`` once it is taken (ADR-123)."""

    agent: AgentRow | None
    credential: CredentialRow | None


def lock_identity(uow: UnitOfWork, context: AgentContext) -> LockedIdentity:
    """Agent ``FOR SHARE`` (position 2 of §19.17), so a suspend or revoke serialises with this
    transaction, then the presenting credential without a lock (§16.8 steps 1-2)."""
    agent = uow.agents.lock_shared(context.tenant_id, context.agent_id)
    credential = (
        None
        if agent is None
        else uow.credentials.get(context.tenant_id, context.agent_id, context.credential_id)
    )
    return LockedIdentity(agent=agent, credential=credential)


def require_identity(identity: LockedIdentity, now: datetime) -> AgentRow:
    """The agent row, or ``CredentialNoLongerValidError`` (``401``; the caller rolls back and
    records ``auth.rejected`` with ``record_auth_rejection``). R6-R8 as authentication decides
    them (revocation before expiry, DATA_MODEL §8.2). A ``SUSPENDED`` agent passes: suspension
    is a policy code (B1), not an identity failure."""
    agent, credential = identity.agent, identity.credential
    if agent is None or agent.status is AgentStatus.REVOKED:
        raise CredentialNoLongerValidError(AuthFailureReason.AGENT_REVOKED)
    if credential is None:
        raise InvariantViolationError("an authenticated credential has no row")
    if credential.revoked_at is not None:
        if credential.revocation_reason is RevocationReason.ROTATED:
            raise CredentialNoLongerValidError(AuthFailureReason.CREDENTIAL_ROTATED)
        raise CredentialNoLongerValidError(AuthFailureReason.AGENT_REVOKED)
    if now >= credential.expires_at:
        raise CredentialNoLongerValidError(AuthFailureReason.CREDENTIAL_EXPIRED)
    return agent


def record_auth_rejection(
    uow_factory: UnitOfWorkFactory,
    ids: IdGenerator,
    context: AgentContext,
    reason: AuthFailureReason,
    now: datetime,
    on_failure: Callable[[], None],
) -> None:
    """``auth.rejected`` in its own transaction after the rollback (§9.8); a failed write calls
    ``on_failure`` (the caller logs) and the ``401`` stands."""
    try:
        record = AuditRecord(
            id=ids.new_id(),
            tenant_id=context.tenant_id,
            created_at=now,
            actor=context.actor,
            action=AuditAction.AUTH_REJECTED,
            resource_type=ResourceType.AGENT_CREDENTIAL,
            resource_id=context.credential_id,
            correlation_id=context.correlation_id,
            metadata={"reason": reason.value},
        )
        with uow_factory() as uow:
            uow.audit_events.add(record)
            uow.commit()
    except Exception:
        on_failure()


# ---- boundary re-evaluation (§19.7) --------------------------------------------------------


def reevaluate_at_boundary(
    uow: UnitOfWork,
    *,
    boundary: Boundary,
    context: AgentContext,
    agent: AgentRow,
    request: LockedPurchaseRequest,
    reservation: SpendingReservationRow,
    grant: GrantRow | None,
    now: datetime,
    ids: IdGenerator,
    event_id: uuid.UUID,
) -> BoundaryResult:
    """§19.7 B1-B5 on the locked request. ``grant`` is the locked ``ISSUED`` grant at re-issue
    and execute (revoked on a refusal), ``None`` at a first issue. ``event_id`` (generated by
    the caller before ``BEGIN``) is used only by a refusal's outbox row. An input that cannot be
    read raises (B6: the caller rolls back)."""
    tenant_id = request.tenant_id
    current = uow.policy_versions.current(tenant_id, request.agent_id)
    policy = None if current is None else policy_of(current)[0]
    evaluation = evaluate_policy(
        proposal=PurchaseProposal(
            merchant_id=request.merchant_id,
            amount_minor=request.amount_minor,
            currency=request.currency,
        ),
        agent_suspended=agent.status is AgentStatus.SUSPENDED,
        # A revoked agent never gets here: its credential fails the identity re-check (§19.7).
        agent_revoked=False,
        policy=policy,
        now=now,
    )
    fits: bool | None = None
    has_approval = False
    if evaluation.decision is not Decision.DENY:
        # No hard code: a usable version with a limit for this currency (§13.3).
        limit = None if policy is None else policy.document.limit_for(request.currency)
        if limit is None:
            raise InvariantViolationError("an allowed currency has no limit")
        # B' on the hold's own bucket (its budget_period, never today's); the hold is counted.
        bucket = uow.budget_buckets.lock(
            tenant_id, request.agent_id, reservation.currency, reservation.budget_period
        )
        if bucket is None:
            raise InvariantViolationError("a HELD reservation's bucket is missing")
        fits = still_fits(
            reserved=Money(bucket.reserved_minor, reservation.currency),
            committed=Money(bucket.committed_minor, reservation.currency),
            limit=limit.daily_limit,
        )
        if evaluation.decision is Decision.REQUIRE_HUMAN_APPROVAL:
            has_approval = uow.approvals.has_approved(tenant_id, request.id)
    decided = decide_boundary(evaluation, fits, has_approval)
    if decided.outcome is BoundaryOutcome.CONTINUE:
        return BoundaryResult(proceed=decided.evaluation, refusal=None)
    refusal = _refuse(
        uow, decided, boundary, context, request, reservation, grant, now, ids, event_id
    )
    return BoundaryResult(proceed=None, refusal=refusal)


def _refuse(
    uow: UnitOfWork,
    decided: BoundaryDecision,
    boundary: Boundary,
    context: AgentContext,
    request: LockedPurchaseRequest,
    reservation: SpendingReservationRow,
    grant: GrantRow | None,
    now: datetime,
    ids: IdGenerator,
    event_id: uuid.UUID,
) -> ApplicationError:
    """Write B1/B2/B4's effects; return the error the caller raises after ``COMMIT``."""
    tenant_id = request.tenant_id
    target = decided.request_status
    if target is None:
        raise InvariantViolationError("a refusal without a request status")
    # Conditional on the status read under the lock (APPROVED at issue, AUTHORIZED otherwise).
    if not uow.purchase_requests.transition(
        tenant_id, request.id, from_status=request.status, to_status=target, now=now
    ):
        raise InvariantViolationError("the locked request did not move")
    if grant is not None and not uow.authorization_grants.revoke(tenant_id, grant.id, now=now):
        raise InvariantViolationError("the locked ISSUED grant was not revoked")
    settled = release_reservation(uow, tenant_id, request.id, now)
    if settled.outcome is not SettleOutcome.TRANSITIONED or settled.reservation is None:
        raise InvariantViolationError("the locked HELD reservation was not released")
    grant_id = None if grant is None else str(grant.id)
    metadata: dict[str, object]
    refusal: ApplicationError
    event: payloads.EventDraft
    if decided.outcome is BoundaryOutcome.DENY:
        action = AuditAction.PURCHASE_REQUEST_REVALIDATION_DENIED
        version_id = decided.evaluation.policy_version_id
        metadata = {
            "boundary": boundary.value,
            "grant_id": grant_id,
            "reservation_id": str(reservation.id),
            "policy_version_id": None if version_id is None else str(version_id),
            "decision": Decision.DENY.value,
            "reason_codes": [code.value for code in decided.reason_codes],
        }
        refusal = PurchaseRequestRevalidationDeniedError(decided.reason_codes)
        event = payloads.purchase_request_denied(
            tenant_id=tenant_id,
            purchase_request_id=request.id,
            agent_id=request.agent_id,
            from_status=request.status,
            source=_DENIAL_SOURCE[boundary],
            # No approval is decided in this transaction (§20.4: "or null").
            approval_id=None,
            reason_codes=decided.reason_codes,
            policy_version_id=version_id,
            reservation_id=reservation.id,
            grant_id=None if grant is None else grant.id,
        )
    else:
        action = AuditAction.PURCHASE_REQUEST_CANCELLED
        metadata = {
            "boundary": boundary.value,
            "reason": "approval_required",
            "grant_id": grant_id,
            "reservation_id": str(reservation.id),
        }
        refusal = ApprovalRequiredError()
        event = payloads.purchase_request_cancelled(
            tenant_id=tenant_id,
            purchase_request_id=request.id,
            agent_id=request.agent_id,
            from_status=request.status,
            source=_CANCELLATION_SOURCE[boundary],
            revoked_by=None,
            grant_id=None if grant is None else grant.id,
            reservation_id=reservation.id,
        )
    uow.audit_events.add(
        AuditRecord(
            id=ids.new_id(),
            tenant_id=tenant_id,
            created_at=now,
            actor=context.actor,
            action=action,
            resource_type=ResourceType.PURCHASE_REQUEST,
            resource_id=request.id,
            correlation_id=context.correlation_id,
            metadata=metadata,
        )
    )
    # §20.5: beside the audit row, so the event commits if and only if the refusal does.
    record_event(uow, event, event_id=event_id, now=now, correlation_id=context.correlation_id)
    return refusal
