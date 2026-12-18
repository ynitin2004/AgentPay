"""Deny a pending purchase request (API_SPEC §16.4; DATA_MODEL §18.7, §18.8).

Rows A1-A4 and A15 as approve; then always ``DENIED``, the hold released once, an approval
``DENY``/``DENIED`` with no revalidation, and ``approval.denied``. Denying only removes
authority, so it never re-evaluates, takes no agent lock and reads no policy.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from agentpay.application.approval_transaction import (
    DENY_OPERATION,
    ApprovalResponseRenderer,
    ApprovalResult,
    ApprovalTransaction,
    Decided,
)
from agentpay.application.context import ApproverContext
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.repositories import (
    AgentRow,
    LockedPurchaseRequest,
    SpendingReservationRow,
)
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.approvals import decide_denial


class DenyPurchaseRequest:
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
        """As ``ApprovePurchaseRequest.__call__``, with its own idempotency scope."""
        return self._transaction.run(
            context,
            request_id,
            idempotency_key,
            note,
            operation=DENY_OPERATION,
            lock_agent=False,
            decide=_deny,
        )


def _deny(
    uow: UnitOfWork,
    request: LockedPurchaseRequest,
    reservation: SpendingReservationRow,
    agent: AgentRow | None,
    now: datetime,
) -> Decided:
    return Decided(decision=decide_denial(), policy_version=None)
