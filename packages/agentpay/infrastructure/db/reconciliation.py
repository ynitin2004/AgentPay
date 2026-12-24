"""Reconciliation queries for budgets, reservations, requests and approvals (DATA_MODEL §17.9,
task M3-12; §18.10, task M4-12).

Read-only, no locks, runnable as ``agentpay_app``. Each query returns the rows that violate an
invariant; an empty list is the pass. A non-empty result is a bug to investigate, never
something to auto-correct, so nothing here writes.

All run on the caller's snapshot: they are exact only when no reserve, settle, approve, deny or
expiry is in flight (tests run them after joining their threads).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date, datetime

import sqlalchemy as sa

from agentpay.infrastructure.db.tables import (
    approvals,
    budget_buckets,
    purchase_requests,
    spending_reservations,
)

# Request states that hold budget in M4 (AP-9). M5 widens this list with its states.
_OPEN_REQUEST_STATUSES = ("PENDING_APPROVAL", "APPROVED")


def _require_aware(value: datetime, name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


@dataclass(frozen=True, slots=True)
class BucketDiscrepancy:
    """A bucket whose counters differ from its reservations' sums, or that is over its limit
    (BR-1, BR-7, INV-1)."""

    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    currency: str
    budget_period: date
    limit_minor: int
    reserved_minor: int
    committed_minor: int
    held_sum: int
    committed_sum: int


@dataclass(frozen=True, slots=True)
class DecisionDiscrepancy:
    """A ``DENY`` purchase with a reservation, or a non-``DENY`` purchase without one (BR-9)."""

    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    decision: str
    reservation_id: uuid.UUID | None


@dataclass(frozen=True, slots=True)
class RequestReservationDiscrepancy:
    """A ``HELD`` reservation under a request that is not open, an unexpired open request without
    a ``HELD`` reservation, or a request and reservation with different deadlines (AP-7, AP-9)."""

    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    status: str
    expires_at: datetime | None
    reservation_id: uuid.UUID | None
    reservation_status: str | None
    reservation_expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class ApprovalDiscrepancy:
    """An approval whose outcome disagrees with its request's status, or a human-approval request
    that left ``PENDING_APPROVAL`` as approved or denied with no approval row (AP-11)."""

    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    status: str
    decision: str
    approval_id: uuid.UUID | None
    outcome: str | None


def bucket_discrepancies(
    connection: sa.Connection,
    *,
    tenant_id: uuid.UUID | None = None,
    agent_id: uuid.UUID | None = None,
    currency: str | None = None,
    budget_period: date | None = None,
) -> list[BucketDiscrepancy]:
    """Query (a). Each filter given narrows the check to matching buckets."""
    r = spending_reservations
    b = budget_buckets
    sums = sa.select(
        r.c.tenant_id,
        r.c.agent_id,
        r.c.currency,
        r.c.budget_period,
        sa.func.sum(r.c.amount_minor).filter(r.c.status == "HELD").label("held_minor"),
        sa.func.sum(r.c.amount_minor).filter(r.c.status == "COMMITTED").label("committed_minor"),
    ).group_by(r.c.tenant_id, r.c.agent_id, r.c.currency, r.c.budget_period)
    bucket_filters: list[sa.ColumnElement[bool]] = []
    for value, bucket_column, reservation_column in (
        (tenant_id, b.c.tenant_id, r.c.tenant_id),
        (agent_id, b.c.agent_id, r.c.agent_id),
        (currency, b.c.currency, r.c.currency),
        (budget_period, b.c.budget_period, r.c.budget_period),
    ):
        if value is not None:
            bucket_filters.append(bucket_column == value)
            # Same filter inside the aggregate, so a scoped check reads only that bucket's rows.
            sums = sums.where(reservation_column == value)
    s = sums.subquery("s")
    # sum(bigint) is numeric in PostgreSQL: exact, and converted to int below, never to float.
    held_sum = sa.func.coalesce(s.c.held_minor, 0)
    committed_sum = sa.func.coalesce(s.c.committed_minor, 0)
    statement = (
        sa.select(
            b.c.tenant_id,
            b.c.agent_id,
            b.c.currency,
            b.c.budget_period,
            b.c.limit_minor,
            b.c.reserved_minor,
            b.c.committed_minor,
            held_sum.label("held_sum"),
            committed_sum.label("committed_sum"),
        )
        .select_from(
            b.outerjoin(
                s,
                sa.and_(
                    b.c.tenant_id == s.c.tenant_id,
                    b.c.agent_id == s.c.agent_id,
                    b.c.currency == s.c.currency,
                    b.c.budget_period == s.c.budget_period,
                ),
            )
        )
        .where(
            *bucket_filters,
            sa.or_(
                b.c.reserved_minor != held_sum,
                b.c.committed_minor != committed_sum,
                b.c.reserved_minor + b.c.committed_minor > b.c.limit_minor,
            ),
        )
        .order_by(b.c.tenant_id, b.c.agent_id, b.c.currency, b.c.budget_period)
    )
    return [
        BucketDiscrepancy(
            tenant_id=row.tenant_id,
            agent_id=row.agent_id,
            currency=row.currency,
            budget_period=row.budget_period,
            limit_minor=int(row.limit_minor),
            reserved_minor=int(row.reserved_minor),
            committed_minor=int(row.committed_minor),
            held_sum=int(row.held_sum),
            committed_sum=int(row.committed_sum),
        )
        for row in connection.execute(statement)
    ]


def decision_discrepancies(
    connection: sa.Connection,
    *,
    since: datetime,
    tenant_id: uuid.UUID | None = None,
) -> list[DecisionDiscrepancy]:
    """Query (b). ``since`` is the M3 deployment instant: purchases created before it have no
    reservation by design, so only a ``DENY`` with a reservation is reported for them."""
    _require_aware(since, "since")
    pr = purchase_requests
    r = spending_reservations
    statement = (
        sa.select(pr.c.tenant_id, pr.c.id, pr.c.decision, r.c.id.label("reservation_id"))
        .select_from(pr.outerjoin(r, r.c.purchase_request_id == pr.c.id))
        .where(
            sa.or_(
                sa.and_(pr.c.decision == "DENY", r.c.id.is_not(None)),
                sa.and_(pr.c.decision != "DENY", r.c.id.is_(None), pr.c.created_at >= since),
            )
        )
        .order_by(pr.c.tenant_id, pr.c.id)
    )
    if tenant_id is not None:
        statement = statement.where(pr.c.tenant_id == tenant_id)
    return [
        DecisionDiscrepancy(
            tenant_id=row.tenant_id,
            purchase_request_id=row.id,
            decision=row.decision,
            reservation_id=row.reservation_id,
        )
        for row in connection.execute(statement)
    ]


def request_reservation_discrepancies(
    connection: sa.Connection,
    *,
    now: datetime,
    tenant_id: uuid.UUID | None = None,
) -> list[RequestReservationDiscrepancy]:
    """Query (c). ``now`` is the caller's clock: an open request whose deadline is after it must
    still hold its reservation; one at or past it may be waiting for the janitor."""
    _require_aware(now, "now")
    pr = purchase_requests
    r = spending_reservations
    is_open = pr.c.status.in_(_OPEN_REQUEST_STATUSES)
    statement = (
        sa.select(
            pr.c.tenant_id,
            pr.c.id,
            pr.c.status,
            pr.c.expires_at,
            r.c.id.label("reservation_id"),
            r.c.status.label("reservation_status"),
            r.c.expires_at.label("reservation_expires_at"),
        )
        .select_from(pr.outerjoin(r, r.c.purchase_request_id == pr.c.id))
        .where(
            sa.or_(
                sa.and_(r.c.status == "HELD", sa.not_(is_open)),
                sa.and_(
                    is_open,
                    pr.c.expires_at > now,
                    sa.or_(r.c.id.is_(None), r.c.status != "HELD"),
                ),
                sa.and_(r.c.id.is_not(None), pr.c.expires_at.is_distinct_from(r.c.expires_at)),
            )
        )
        .order_by(pr.c.tenant_id, pr.c.id)
    )
    if tenant_id is not None:
        statement = statement.where(pr.c.tenant_id == tenant_id)
    return [
        RequestReservationDiscrepancy(
            tenant_id=row.tenant_id,
            purchase_request_id=row.id,
            status=row.status,
            expires_at=row.expires_at,
            reservation_id=row.reservation_id,
            reservation_status=row.reservation_status,
            reservation_expires_at=row.reservation_expires_at,
        )
        for row in connection.execute(statement)
    ]


def approval_discrepancies(
    connection: sa.Connection,
    *,
    tenant_id: uuid.UUID | None = None,
) -> list[ApprovalDiscrepancy]:
    """Query (d). An approved request may since have expired; a denied one never changes."""
    pr = purchase_requests
    a = approvals
    statement = (
        sa.select(
            pr.c.tenant_id,
            pr.c.id,
            pr.c.status,
            pr.c.decision,
            a.c.id.label("approval_id"),
            a.c.outcome,
        )
        .select_from(pr.outerjoin(a, a.c.purchase_request_id == pr.c.id))
        .where(
            sa.or_(
                sa.and_(a.c.outcome == "APPROVED", pr.c.status.not_in(("APPROVED", "EXPIRED"))),
                sa.and_(a.c.outcome == "DENIED", pr.c.status != "DENIED"),
                sa.and_(
                    a.c.id.is_(None),
                    pr.c.decision == "REQUIRE_HUMAN_APPROVAL",
                    pr.c.status.in_(("APPROVED", "DENIED")),
                ),
            )
        )
        .order_by(pr.c.tenant_id, pr.c.id)
    )
    if tenant_id is not None:
        statement = statement.where(pr.c.tenant_id == tenant_id)
    return [
        ApprovalDiscrepancy(
            tenant_id=row.tenant_id,
            purchase_request_id=row.id,
            status=row.status,
            decision=row.decision,
            approval_id=row.approval_id,
            outcome=row.outcome,
        )
        for row in connection.execute(statement)
    ]
