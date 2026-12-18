"""Expire one purchase request and its hold (DATA_MODEL §18.9 E1-E4, ADR-101, ADR-109).

The one expiry operation, shared by the expiry janitor and by approve/deny on a request past its
deadline (§18.8 step 4). It runs inside the caller's unit of work, which already holds the
request's row lock and has seen it open and due, and it never commits: the caller commits the
expiry with whatever else its transaction writes, or rolls everything back.

Lock order continues the caller's (§18.12): request (held) -> reservation (E2) -> bucket (E3).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from agentpay.application.errors import InvariantViolationError
from agentpay.application.ports import IdGenerator
from agentpay.application.repositories import SpendingReservationRow
from agentpay.application.settle_reservation import expire_reservation
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord, audit_timestamp
from agentpay.domain.purchase import PurchaseStatus, can_transition, is_past_deadline
from agentpay.domain.reservation import SettleOutcome

OPEN_STATUSES: Final = frozenset({PurchaseStatus.PENDING_APPROVAL, PurchaseStatus.APPROVED})
"""The statuses a request expires from in M4 (§18.4); the janitor's candidates."""


class ExpirySource(StrEnum):
    """Who ran the expiry; recorded as ``source`` in ``purchase_request.expired`` (§18.11)."""

    JANITOR = "janitor"
    APPROVAL_CALL = "approval_call"


@dataclass(frozen=True, slots=True)
class RequestExpiry:
    """What the operation changed. ``reservation`` is the row after E2 (``EXPIRED`` when
    ``reservation_expired``), the row as found (already settled or expired, a pre-M4 row), or
    ``None`` (no reservation: an M2-era request)."""

    request_id: uuid.UUID
    tenant_id: uuid.UUID
    from_status: PurchaseStatus
    expires_at: datetime
    reservation: SpendingReservationRow | None
    reservation_expired: bool


def expire_purchase_request(
    uow: UnitOfWork,
    tenant_id: uuid.UUID,
    request_id: uuid.UUID,
    from_status: PurchaseStatus,
    now: datetime,
    source: ExpirySource,
    *,
    ids: IdGenerator,
    correlation_id: str,
) -> RequestExpiry:
    """E1-E4 in the caller's transaction. Raises ``InvariantViolationError`` when the request
    did not move (not ``from_status`` or not due: the caller's lock or check was skipped), or
    when its hold is ``HELD`` but not due (AP-9, F-75); the caller must then roll back."""
    if from_status not in OPEN_STATUSES or not can_transition(from_status, PurchaseStatus.EXPIRED):
        raise ValueError(f"a {from_status} request does not expire")
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")

    # E1. One row, else the caller's view of the locked row was wrong.
    expires_at = uow.purchase_requests.expire(
        tenant_id, request_id, from_status=from_status, now=now
    )
    if expires_at is None or not is_past_deadline(expires_at, now):
        # The second test repeats the SQL guard with the domain rule (AP-8).
        raise InvariantViolationError()

    # E2, E3. NOT_FOUND (M2-era) and NOT_HELD (the M3 janitor or a settle already closed it)
    # change no counter; a HELD row that is not due raises inside.
    settled = expire_reservation(uow, tenant_id, request_id, now)
    moved = settled.outcome is SettleOutcome.TRANSITIONED
    reservation = settled.reservation

    # E4.
    uow.audit_events.add(
        AuditRecord(
            id=ids.new_id(),
            tenant_id=tenant_id,
            created_at=now,
            actor=Actor.system(),
            action=AuditAction.PURCHASE_REQUEST_EXPIRED,
            resource_type=ResourceType.PURCHASE_REQUEST,
            resource_id=request_id,
            correlation_id=correlation_id,
            metadata={
                "from_status": from_status.value,
                "expires_at": audit_timestamp(expires_at),
                "reservation_id": None if reservation is None else str(reservation.id),
                "reservation_status": None if reservation is None else reservation.status.value,
                "source": source.value,
            },
        )
    )
    if moved and reservation is not None:
        uow.audit_events.add(
            AuditRecord(
                id=ids.new_id(),
                tenant_id=tenant_id,
                created_at=now,
                actor=Actor.system(),
                action=AuditAction.RESERVATION_EXPIRED,
                resource_type=ResourceType.SPENDING_RESERVATION,
                resource_id=reservation.id,
                correlation_id=correlation_id,
                metadata={
                    "purchase_request_id": str(request_id),
                    "agent_id": str(reservation.agent_id),
                    "amount_minor": reservation.amount_minor,
                    "currency": reservation.currency,
                    "budget_period": reservation.budget_period.isoformat(),
                },
            )
        )
    return RequestExpiry(
        request_id=request_id,
        tenant_id=tenant_id,
        from_status=from_status,
        expires_at=expires_at,
        reservation=reservation,
        reservation_expired=moved,
    )
