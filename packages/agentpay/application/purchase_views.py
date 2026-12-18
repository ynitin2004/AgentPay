"""What the purchase-request use cases return: the PurchaseRequest representation
(API_SPEC §6.14). The policy snapshot is stored but never part of it (ADR-083 (2))."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date, datetime

from agentpay.domain.approval import ApprovalAction, ApprovalOutcome
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus


@dataclass(frozen=True, slots=True)
class ReservationView:
    """The ``reservation`` member (API_SPEC §6.14, M3-01b). Deliberately no amount, limit,
    counter or ID: the held amount is the request's own, and the rest would let an agent size
    purchases to its remaining budget."""

    status: ReservationStatus
    budget_period: date
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RevalidationView:
    """``approval.revalidation`` (API_SPEC §16.2): the approve-time evaluation and the number
    of the version it used (``None`` with ``POLICY_NOT_CONFIGURED``)."""

    decision: Decision
    reason_codes: tuple[ReasonCode, ...]
    policy_version_id: uuid.UUID | None
    policy_version: int | None


@dataclass(frozen=True, slots=True)
class ApprovalView:
    """The ``approval`` member (API_SPEC §16.2). ``approver_id`` and ``note`` are for human
    readers; the renderer shows ``null`` for both to an agent (OQ-M4-7)."""

    approval_id: uuid.UUID
    action: ApprovalAction
    outcome: ApprovalOutcome
    approver_id: uuid.UUID
    note: str | None
    revalidation: RevalidationView | None
    """``None`` exactly for ``DENY``."""
    decided_at: datetime

    def __repr__(self) -> str:
        # The note is shown to humans only and never logged (ADR-104).
        return f"ApprovalView(approval_id={self.approval_id!s}, outcome={self.outcome.value})"


@dataclass(frozen=True, slots=True)
class PurchaseRequestView:
    request_id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    merchant_id: str
    amount_minor: int
    currency: str
    purpose: str
    description: str | None
    status: PurchaseStatus
    decision: Decision
    reason_codes: tuple[ReasonCode, ...]
    """Catalogue order (API_SPEC §13.4)."""
    policy_version_id: uuid.UUID | None
    policy_version: int | None
    """The judged version's number; ``None`` only with ``POLICY_NOT_CONFIGURED``."""
    reservation: ReservationView | None
    """``None`` for every ``DENY`` and for requests created before M3 (DATA_MODEL BR-9)."""
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None
    """M4 (API_SPEC §6.14, §16.5): equal to ``reservation.expires_at`` for every non-``DENY``
    request, ``None`` for ``DENY``. Requests created before M4 carry the migration's backfill
    (DATA_MODEL §18.3)."""
    approval: ApprovalView | None = None
    """M4 (API_SPEC §16.2): the recorded approve or deny, ``None`` until one is recorded.
    Filled by the approve and deny use cases; the read paths fill it from M4-11."""

    def __repr__(self) -> str:
        return f"PurchaseRequestView(request_id={self.request_id!s})"


@dataclass(frozen=True, slots=True)
class PurchaseRequestPage:
    items: tuple[PurchaseRequestView, ...]
    has_more: bool
