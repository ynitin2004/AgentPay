"""Commit, release or expire a purchase's spending reservation (DATA_MODEL §17.6, §17.7,
§17.13, §18.9; ADR-095 (2), ADR-097, ADR-109; F-54).

These operations run inside a unit of work the caller owns and never commit it: M4 (approval
denied, request expired) and M5 (execution settled) call them in their own transactions after
locking the purchase request (ADR-050). They write no audit row; the caller's action records the
outcome in its metadata.

Lock order is reservation then bucket (§17.7): the conditional transition locks the reservation
row and, only if it left ``HELD`` in this call, the bucket update locks the bucket. A second
settle of the same reservation blocks on the row, then finds it no longer ``HELD`` and changes
no counter, so exactly one transition ever wins. A reservation is settled in the bucket of its
own ``budget_period`` (ADR-095 (6)), whatever day ``now`` falls on. Commit and release after
``expires_at`` are allowed while the row is still ``HELD``.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from agentpay.application.errors import InvariantViolationError
from agentpay.application.repositories import SpendingReservationRow
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.domain.reservation import ReservationStatus, SettleOutcome, can_transition


@dataclass(frozen=True, slots=True)
class SettleResult:
    """``reservation`` is the row after the transition (``TRANSITIONED``), the row as read
    (``NOT_HELD``: its current terminal status), or ``None`` (``NOT_FOUND``)."""

    outcome: SettleOutcome
    reservation: SpendingReservationRow | None


def commit_reservation(
    uow: UnitOfWork, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID, now: datetime
) -> SettleResult:
    """``HELD -> COMMITTED``: ``reserved -= amount``, ``committed += amount``."""
    return _settle(uow, tenant_id, purchase_request_id, now, ReservationStatus.COMMITTED)


def release_reservation(
    uow: UnitOfWork, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID, now: datetime
) -> SettleResult:
    """``HELD -> RELEASED``: ``reserved -= amount``."""
    return _settle(uow, tenant_id, purchase_request_id, now, ReservationStatus.RELEASED)


def expire_reservation(
    uow: UnitOfWork, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID, now: datetime
) -> SettleResult:
    """``HELD -> EXPIRED`` only when ``expires_at <= now`` (BR-8): ``reserved -= amount``.

    Called by ``expire_purchase_request`` (DATA_MODEL §18.9 E2, E3) under the request lock. A
    row still ``HELD`` after the guarded update is a hold that is not due while its request is
    (AP-9 broken) and raises ``InvariantViolationError``, as any unseen ``HELD`` row does here.
    """
    return _settle(uow, tenant_id, purchase_request_id, now, ReservationStatus.EXPIRED)


def _settle(
    uow: UnitOfWork,
    tenant_id: uuid.UUID,
    purchase_request_id: uuid.UUID,
    now: datetime,
    target: ReservationStatus,
) -> SettleResult:
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    if not can_transition(ReservationStatus.HELD, target):
        raise ValueError(f"{target} is not reachable from HELD")

    closed = uow.spending_reservations.close_held(
        tenant_id, purchase_request_id, status=target, now=now
    )
    if closed is None:
        current = uow.spending_reservations.get(tenant_id, purchase_request_id)
        if current is None:
            return SettleResult(SettleOutcome.NOT_FOUND, None)
        if current.status is ReservationStatus.HELD:
            # The conditional UPDATE matched nothing yet the row reads HELD: it was not visible
            # to the UPDATE, or (EXPIRED only) it is not due. A caller that locked the purchase
            # first (ADR-050) sees neither: the reservation commits with its purchase and
            # shares its deadline (AP-9).
            raise InvariantViolationError()
        return SettleResult(SettleOutcome.NOT_HELD, current)

    changed = uow.budget_buckets.settle(
        tenant_id,
        closed.agent_id,
        closed.currency,
        closed.budget_period,
        amount_minor=closed.amount_minor,
        commit=target is ReservationStatus.COMMITTED,
        now=now,
    )
    if not changed:
        # §17.13: the reservation's FK guarantees its bucket exists; a miss is a bug.
        raise InvariantViolationError()
    return SettleResult(SettleOutcome.TRANSITIONED, closed)
