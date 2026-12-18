"""What the purchase-request use cases return: the PurchaseRequest representation
(API_SPEC §6.14). The policy snapshot is stored but never part of it (ADR-083 (2))."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode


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
    created_at: datetime
    updated_at: datetime

    def __repr__(self) -> str:
        return f"PurchaseRequestView(request_id={self.request_id!s})"


@dataclass(frozen=True, slots=True)
class PurchaseRequestPage:
    items: tuple[PurchaseRequestView, ...]
    has_more: bool
