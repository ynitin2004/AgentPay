"""Approve a pending purchase request (API_SPEC §16.3, §16.6; DATA_MODEL §18.7 A1-A15, §18.8).

The human's approval is an input, never an authorization by itself: the request is re-evaluated
against the agent's current status and the current policy version, and B' re-checks the budget
against that version's daily limit, inside the transaction and with the request's stored
merchant, amount and currency. A hard code or a failed B' ends the request ``DENIED`` and
releases its hold; no input of the human's can override it (ADR-028). The pure table is
``agentpay.approvals.decide_approval``; the shared transaction is ``approval_transaction``.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from agentpay.application.approval_transaction import (
    APPROVE_OPERATION,
    ApprovalResponseRenderer,
    ApprovalResult,
    ApprovalTransaction,
    Decided,
)
from agentpay.application.context import ApproverContext
from agentpay.application.create_purchase_request import policy_of
from agentpay.application.errors import InvariantViolationError
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.repositories import (
    AgentRow,
    LockedPurchaseRequest,
    SpendingReservationRow,
)
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.approvals import decide_approval
from agentpay.domain.money import Money
from agentpay.domain.purchase import Decision
from agentpay.identity.agents import AgentStatus
from agentpay.policy.evaluation import PurchaseProposal, evaluate_policy
from agentpay.spending import still_fits


class ApprovePurchaseRequest:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        render: ApprovalResponseRenderer,
    ) -> None:
        self._transaction = ApprovalTransaction(uow_factory, clock, ids, render)

    def __call__(
        self,
        context: ApproverContext,
        request_id: uuid.UUID,
        idempotency_key: str,
        note: str | None,
    ) -> ApprovalResult:
        """``note`` is ``None`` when the body is absent, ``{}`` or has no ``note``.

        Raises before any read: ``InvalidIdempotencyKeyError``, ``InvalidNoteError``. Then
        ``IdempotencyInProgressError``, ``IdempotencyKeyConflictError`` (audited),
        ``PurchaseRequestNotFoundError`` (A1), ``PurchaseRequestNotPendingError`` (A2, A3),
        ``PurchaseRequestBusyError`` (A15) or ``InvariantViolationError`` (A4). Anything else
        rolls everything back (``500``)."""
        return self._transaction.run(
            context,
            request_id,
            idempotency_key,
            note,
            operation=APPROVE_OPERATION,
            lock_agent=True,
            decide=_revalidate,
        )


def _revalidate(
    uow: UnitOfWork,
    request: LockedPurchaseRequest,
    reservation: SpendingReservationRow,
    agent: AgentRow | None,
    now: datetime,
) -> Decided:
    """§18.8 step 6: current version (unlocked; versions are immutable), evaluation, and only
    without a hard code the bucket ``FOR UPDATE`` and B'."""
    if agent is None:
        raise InvariantViolationError("approve holds the request's agent")
    current = uow.policy_versions.current(request.tenant_id, request.agent_id)
    policy = None if current is None else policy_of(current)[0]
    evaluation = evaluate_policy(
        proposal=PurchaseProposal(
            merchant_id=request.merchant_id,
            amount_minor=request.amount_minor,
            currency=request.currency,
        ),
        agent_suspended=agent.status is AgentStatus.SUSPENDED,
        agent_revoked=agent.status is AgentStatus.REVOKED,
        policy=policy,
        now=now,
    )
    fits: bool | None = None
    if evaluation.decision is not Decision.DENY:
        # No hard code: a usable version with a limit for this currency (§13.3).
        limit = None if policy is None else policy.document.limit_for(request.currency)
        if limit is None:
            raise InvariantViolationError("an allowed currency has no limit")
        # The hold's own bucket: its budget_period, never today's (§18.7).
        bucket = uow.budget_buckets.lock(
            request.tenant_id, request.agent_id, reservation.currency, reservation.budget_period
        )
        if bucket is None:
            raise InvariantViolationError("a HELD reservation's bucket is missing")
        currency = reservation.currency
        fits = still_fits(
            reserved=Money(bucket.reserved_minor, currency),
            committed=Money(bucket.committed_minor, currency),
            limit=limit.daily_limit,
        )
    return Decided(
        decision=decide_approval(evaluation, fits),
        policy_version=None if current is None else current.version,
    )
