"""Expire one purchase request, its unclaimed grant and its hold (DATA_MODEL §18.9 E1-E4,
§19.12 G1; ADR-101, ADR-109, ADR-128, ADR-134).

The one expiry operation, shared by the expiry janitor, by approve/deny on a request past its
deadline (§18.8 step 4), by issue on an ``APPROVED`` request past it (§19.9.1 step 5, M5-00b)
and by revoke on an ``AUTHORIZED`` request past it (§19.9.3 step 3a). It runs inside the
caller's unit of work, which already holds the request's row lock and has seen it open and due,
and it never commits: the caller commits the expiry with whatever else its transaction writes,
or rolls everything back.

Lock order continues the caller's (§19.17): request (held) -> grant (G1, ``AUTHORIZED`` only)
-> reservation (E2) -> bucket (E3). ``EXECUTING`` never expires (A19). E4 also records
``purchase_request.expired`` in the outbox (DATA_MODEL §20.5), so every source writes exactly
one event per expiry it commits.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from agentpay.application.errors import InvariantViolationError
from agentpay.application.outbox import record_event
from agentpay.application.ports import IdGenerator
from agentpay.application.repositories import SpendingReservationRow
from agentpay.application.settle_reservation import expire_reservation
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord, audit_timestamp
from agentpay.domain.purchase import PurchaseStatus, can_transition, is_past_deadline
from agentpay.domain.reservation import SettleOutcome
from agentpay.events.payloads import ExpirySourceName, purchase_request_expired

OPEN_STATUSES: Final = frozenset(
    {PurchaseStatus.PENDING_APPROVAL, PurchaseStatus.APPROVED, PurchaseStatus.AUTHORIZED}
)
"""The statuses a request expires from (§18.4, §19.12); the janitor's candidates. Never
``EXECUTING``: once claimed, only settlement ends a purchase."""


class ExpirySource(StrEnum):
    """Who ran the expiry; recorded as ``source`` in ``purchase_request.expired`` (§18.11,
    §19.12 E4)."""

    JANITOR = "janitor"
    APPROVAL_CALL = "approval_call"
    ISSUE_CALL = "issue_call"
    REVOKE_CALL = "revoke_call"


_EVENT_SOURCE: Final[Mapping[ExpirySource, ExpirySourceName]] = {
    ExpirySource.JANITOR: "janitor",
    ExpirySource.APPROVAL_CALL: "approval_call",
    ExpirySource.ISSUE_CALL: "issue_call",
    ExpirySource.REVOKE_CALL: "revoke_call",
}
"""``source`` of ``purchase_request.expired`` (DATA_MODEL §20.4): the same names."""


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
    grant_id: uuid.UUID | None = None
    """The grant step G1 expired (``AUTHORIZED`` only), else ``None``."""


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
    """E1, G1, E2-E4 in the caller's transaction. Raises ``InvariantViolationError`` when the
    request did not move (not ``from_status`` or not due: the caller's lock or check was
    skipped), when an ``AUTHORIZED`` request has no ``ISSUED`` grant (G1), or when its hold is
    ``HELD`` but not due (AP-9, F-75); the caller must then roll back."""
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

    # G1 (§19.12). An AUTHORIZED request always has its ISSUED grant: it became AUTHORIZED only
    # by the grant insert, and every other grant exit moves the request too. The grant cannot be
    # expired early: now >= request.expires_at >= grant.expires_at (GR-6).
    grant = None
    if from_status is PurchaseStatus.AUTHORIZED:
        grant = uow.authorization_grants.expire_for_request(tenant_id, request_id, now=now)
        if grant is None:
            raise InvariantViolationError("an AUTHORIZED request has no ISSUED grant")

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
                "grant_id": None if grant is None else str(grant.id),
            },
        )
    )
    if grant is not None:
        uow.audit_events.add(
            AuditRecord(
                id=ids.new_id(),
                tenant_id=tenant_id,
                created_at=now,
                actor=Actor.system(),
                action=AuditAction.GRANT_EXPIRED,
                resource_type=ResourceType.PURCHASE_REQUEST,
                resource_id=request_id,
                correlation_id=correlation_id,
                metadata={
                    "grant_id": str(grant.id),
                    "expires_at": audit_timestamp(grant.expires_at),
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
    # The request's agent is immutable and the row is locked by the caller; the reservation
    # cannot supply it for an M2-era request, which has none.
    agent_id = uow.purchase_requests.agent_of(tenant_id, request_id)
    if agent_id is None:
        raise InvariantViolationError("an expired request cannot be read back")
    record_event(
        uow,
        purchase_request_expired(
            tenant_id=tenant_id,
            purchase_request_id=request_id,
            agent_id=agent_id,
            from_status=from_status,
            source=_EVENT_SOURCE[source],
            reservation_id=None if reservation is None else reservation.id,
            reservation_status=None if reservation is None else reservation.status,
            grant_id=None if grant is None else grant.id,
        ),
        event_id=ids.new_id(),
        now=now,
        correlation_id=correlation_id,
    )
    return RequestExpiry(
        request_id=request_id,
        tenant_id=tenant_id,
        from_status=from_status,
        expires_at=expires_at,
        reservation=reservation,
        reservation_expired=moved,
        grant_id=None if grant is None else grant.id,
    )
