"""Reconciliation queries for budgets, reservations, requests, approvals, grants, executions and
outbox delivery (DATA_MODEL §17.9, task M3-12; §18.10, task M4-12; §19.13, task M5-12; §20.11,
task M6-14).

Read-only, no locks, runnable as ``agentpay_app``. Each query returns the rows that violate an
invariant; an empty list is the pass. A non-empty result is a bug to investigate, never
something to auto-correct, so nothing here writes. Query (f) is the exception to "empty is the
pass": it is an operational report of executions needing attention, as is (g), outbox events
not delivered in time.

All run on the caller's snapshot: they are exact only when no reserve, settle, approve, deny,
expiry, issue, execute, revoke or worker transaction is in flight (tests run them after joining
their threads).

Queries (c) and (d) are the M4 forms, kept because their checks are exact for a database with no
M5 state; (c') and (d') replace them wherever M5 states can exist.

``SqlReconciliationQueries`` adapts (a), (b), (c'), (d'), (e), (f) and (g) to the
``CheckReconciliation`` use case, and ``read_only_reconciliation`` opens the one session they
share: ``REPEATABLE READ READ ONLY``, so the seven checks read one snapshot and the database
itself refuses any write.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timedelta

import sqlalchemy as sa

from agentpay.application.check_reconciliation import Finding
from agentpay.infrastructure.db.tables import (
    approvals,
    budget_buckets,
    purchase_requests,
    spending_reservations,
)

# Request states that hold budget in M4 (AP-9).
_OPEN_REQUEST_STATUSES = ("PENDING_APPROVAL", "APPROVED")
# From M5 (§19.13 (c')): states whose reservation stays HELD until their deadline, and the
# EXECUTING state, which holds it whatever the clock (the janitor never takes it, §19.12).
_DEADLINE_BOUND_STATUSES = ("PENDING_APPROVAL", "APPROVED", "AUTHORIZED")
_HOLDING_REQUEST_STATUSES = (*_DEADLINE_BOUND_STATUSES, "EXECUTING")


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


@dataclass(frozen=True, slots=True)
class ExecutionDiscrepancy:
    """A request whose grant, execution and reservation states disagree with its own, or whose
    grant outlives it (EX-6, GR-6)."""

    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    status: str
    expires_at: datetime | None
    grant_id: uuid.UUID | None
    grant_status: str | None
    grant_expires_at: datetime | None
    execution_id: uuid.UUID | None
    execution_status: str | None
    reservation_id: uuid.UUID | None
    reservation_status: str | None


@dataclass(frozen=True, slots=True)
class ExecutionNeedingAttention:
    """An execution in ``RECONCILIATION_REQUIRED``, or ``PENDING`` and overdue (no worker is
    taking it). A report, not an invariant."""

    tenant_id: uuid.UUID
    execution_id: uuid.UUID
    status: str
    attempt_count: int
    last_error_code: str | None
    next_attempt_at: datetime


@dataclass(frozen=True, slots=True)
class UndeliveredEvent:
    """An outbox event still unpublished longer after its creation than the caller allows.
    A report, not an invariant: normally empty, non-empty while the broker is down."""

    tenant_id: uuid.UUID
    event_id: uuid.UUID
    event_type: str
    created_at: datetime
    attempt_count: int
    last_error_code: str | None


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


def request_reservation_discrepancies_m5(
    connection: sa.Connection,
    *,
    now: datetime,
    tenant_id: uuid.UUID | None = None,
) -> list[RequestReservationDiscrepancy]:
    """Query (c'), which replaces (c) once M5 states can exist. ``now`` is the caller's clock:
    as in (c), a deadline-bound request at or past its deadline may be waiting for the janitor;
    an ``EXECUTING`` request holds its reservation whatever the clock, and a reservation is
    ``COMMITTED`` exactly when its request ``SUCCEEDED``."""
    _require_aware(now, "now")
    pr = purchase_requests
    r = spending_reservations
    has_reservation = r.c.id.is_not(None)
    not_held = sa.or_(r.c.id.is_(None), r.c.status != "HELD")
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
                sa.and_(r.c.status == "HELD", pr.c.status.not_in(_HOLDING_REQUEST_STATUSES)),
                sa.and_(pr.c.status.in_(_DEADLINE_BOUND_STATUSES), pr.c.expires_at > now, not_held),
                sa.and_(pr.c.status == "EXECUTING", not_held),
                # (r.status = 'COMMITTED') <> (pr.status = 'SUCCEEDED'), spelled out: both
                # status columns are NOT NULL once the reservation exists.
                sa.and_(
                    has_reservation,
                    sa.or_(
                        sa.and_(r.c.status == "COMMITTED", pr.c.status != "SUCCEEDED"),
                        sa.and_(r.c.status != "COMMITTED", pr.c.status == "SUCCEEDED"),
                    ),
                ),
                sa.and_(has_reservation, pr.c.expires_at.is_distinct_from(r.c.expires_at)),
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


def approval_discrepancies_m5(
    connection: sa.Connection,
    *,
    tenant_id: uuid.UUID | None = None,
) -> list[ApprovalDiscrepancy]:
    """Query (d'), which replaces (d) once M5 states can exist: an approved request may since
    have been authorized, executed, expired, or ended ``DENIED``/``CANCELLED`` by boundary
    re-evaluation (ADR-127), so only one still pending contradicts its approval."""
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
                sa.and_(a.c.outcome == "APPROVED", pr.c.status == "PENDING_APPROVAL"),
                sa.and_(a.c.outcome == "DENIED", pr.c.status != "DENIED"),
                sa.and_(
                    a.c.id.is_(None),
                    pr.c.decision == "REQUIRE_HUMAN_APPROVAL",
                    pr.c.status.not_in(("PENDING_APPROVAL", "EXPIRED")),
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


# Plain SQL, the text of DATA_MODEL §19.13 (e): the grant and execution tables are read here
# only, and the joins are 1:1 (GR-1, EX-1, one reservation per request). The tenant filter is a
# fixed fragment chosen in code; every value is a bound parameter.
_EXECUTION_DISCREPANCIES_SQL = """
SELECT pr.tenant_id, pr.id, pr.status, pr.expires_at,
       g.id AS grant_id, g.status AS grant_status, g.expires_at AS grant_expires_at,
       e.id AS execution_id, e.status AS execution_status,
       r.id AS reservation_id, r.status AS reservation_status
  FROM agentpay.purchase_requests pr
  LEFT JOIN agentpay.authorization_grants g ON g.purchase_request_id = pr.id
  LEFT JOIN agentpay.execution_attempts e ON e.purchase_request_id = pr.id
  LEFT JOIN agentpay.spending_reservations r ON r.purchase_request_id = pr.id
 WHERE ((pr.status = 'AUTHORIZED' AND (g.status IS DISTINCT FROM 'ISSUED' OR e.id IS NOT NULL))
    OR (pr.status = 'EXECUTING' AND (g.status IS DISTINCT FROM 'CLAIMED'
        OR e.status NOT IN ('PENDING', 'RECONCILIATION_REQUIRED') OR e.id IS NULL))
    OR (pr.status = 'SUCCEEDED' AND (g.status IS DISTINCT FROM 'CONSUMED'
        OR e.status IS DISTINCT FROM 'SUCCEEDED' OR r.status IS DISTINCT FROM 'COMMITTED'))
    OR (pr.status = 'FAILED' AND (g.status IS DISTINCT FROM 'CONSUMED'
        OR e.status IS DISTINCT FROM 'FAILED' OR r.status IS DISTINCT FROM 'RELEASED'))
    OR (g.status = 'REVOKED' AND pr.status NOT IN ('DENIED', 'CANCELLED'))
    OR (g.status = 'EXPIRED' AND pr.status <> 'EXPIRED')
    OR (g.id IS NOT NULL AND pr.status IN ('PENDING_APPROVAL', 'APPROVED'))
    OR (g.id IS NULL AND pr.status IN ('EXECUTING', 'SUCCEEDED', 'FAILED'))
    OR (e.id IS NOT NULL AND g.status NOT IN ('CLAIMED', 'CONSUMED'))
    OR (g.expires_at > pr.expires_at))
"""

_EXECUTIONS_NEEDING_ATTENTION_SQL = """
SELECT tenant_id, id, status, attempt_count, last_error_code, next_attempt_at
  FROM agentpay.execution_attempts
 WHERE (status = 'RECONCILIATION_REQUIRED'
    OR (status = 'PENDING'
        AND next_attempt_at < CAST(:now AS timestamptz) - CAST(:stale AS interval)))
"""


def execution_discrepancies(
    connection: sa.Connection,
    *,
    tenant_id: uuid.UUID | None = None,
) -> list[ExecutionDiscrepancy]:
    """Query (e). Independent of the clock: a grant stored ``ISSUED`` past its deadline is the
    janitor's to expire with its request (§19.12), not a discrepancy."""
    sql = _EXECUTION_DISCREPANCIES_SQL
    params: dict[str, object] = {}
    if tenant_id is not None:
        sql += "   AND pr.tenant_id = :tenant_id\n"
        params["tenant_id"] = tenant_id
    sql += " ORDER BY pr.tenant_id, pr.id"
    return [
        ExecutionDiscrepancy(
            tenant_id=row.tenant_id,
            purchase_request_id=row.id,
            status=row.status,
            expires_at=row.expires_at,
            grant_id=row.grant_id,
            grant_status=row.grant_status,
            grant_expires_at=row.grant_expires_at,
            execution_id=row.execution_id,
            execution_status=row.execution_status,
            reservation_id=row.reservation_id,
            reservation_status=row.reservation_status,
        )
        for row in connection.execute(sa.text(sql), params)
    ]


def executions_needing_attention(
    connection: sa.Connection,
    *,
    now: datetime,
    stale: timedelta,
    tenant_id: uuid.UUID | None = None,
) -> list[ExecutionNeedingAttention]:
    """Query (f): every ``RECONCILIATION_REQUIRED`` execution, and every ``PENDING`` one whose
    due instant is more than ``stale`` before ``now``. Its expected content is stated by each
    caller; it is not part of the empty-is-the-pass set."""
    _require_aware(now, "now")
    if stale < timedelta(0):
        raise ValueError("stale must not be negative")
    sql = _EXECUTIONS_NEEDING_ATTENTION_SQL
    params: dict[str, object] = {"now": now, "stale": stale}
    if tenant_id is not None:
        sql += "   AND tenant_id = :tenant_id\n"
        params["tenant_id"] = tenant_id
    sql += " ORDER BY tenant_id, id"
    return [
        ExecutionNeedingAttention(
            tenant_id=row.tenant_id,
            execution_id=row.id,
            status=row.status,
            attempt_count=int(row.attempt_count),
            last_error_code=row.last_error_code,
            next_attempt_at=row.next_attempt_at,
        )
        for row in connection.execute(sa.text(sql), params)
    ]


# DATA_MODEL §20.11 (g). The partial index outbox_events_unpublished_idx covers exactly the
# unpublished rows and carries created_at, so the read stays small while the broker is down.
_UNDELIVERED_EVENTS_SQL = """
SELECT tenant_id, event_id, event_type, created_at, attempt_count, last_error_code
  FROM agentpay.outbox_events
 WHERE published_at IS NULL
   AND created_at < CAST(:now AS timestamptz) - CAST(:stale AS interval)
"""


def undelivered_events(
    connection: sa.Connection,
    *,
    now: datetime,
    stale: timedelta,
    tenant_id: uuid.UUID | None = None,
) -> list[UndeliveredEvent]:
    """Query (g): every outbox event unpublished and created more than ``stale`` before
    ``now``. A report, like (f): not part of the empty-is-the-pass set."""
    _require_aware(now, "now")
    if stale < timedelta(0):
        raise ValueError("stale must not be negative")
    sql = _UNDELIVERED_EVENTS_SQL
    params: dict[str, object] = {"now": now, "stale": stale}
    if tenant_id is not None:
        sql += "   AND tenant_id = :tenant_id\n"
        params["tenant_id"] = tenant_id
    sql += " ORDER BY tenant_id, event_id"
    return [
        UndeliveredEvent(
            tenant_id=row.tenant_id,
            event_id=row.event_id,
            event_type=row.event_type,
            created_at=row.created_at,
            attempt_count=int(row.attempt_count),
            last_error_code=row.last_error_code,
        )
        for row in connection.execute(sa.text(sql), params)
    ]


class SqlReconciliationQueries:
    """The seven checks over one connection, reduced to ``(tenant_id, id)`` findings.
    Satisfies ``agentpay.application.check_reconciliation.ReconciliationQueries``."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def bucket_discrepancies(self) -> list[Finding]:
        return [Finding(r.tenant_id, r.agent_id) for r in bucket_discrepancies(self._connection)]

    def decision_discrepancies(self, *, since: datetime) -> list[Finding]:
        rows = decision_discrepancies(self._connection, since=since)
        return [Finding(r.tenant_id, r.purchase_request_id) for r in rows]

    def request_reservation_discrepancies(self, *, now: datetime) -> list[Finding]:
        rows = request_reservation_discrepancies_m5(self._connection, now=now)
        return [Finding(r.tenant_id, r.purchase_request_id) for r in rows]

    def approval_discrepancies(self) -> list[Finding]:
        rows = approval_discrepancies_m5(self._connection)
        return [Finding(r.tenant_id, r.purchase_request_id) for r in rows]

    def execution_discrepancies(self) -> list[Finding]:
        rows = execution_discrepancies(self._connection)
        return [Finding(r.tenant_id, r.purchase_request_id) for r in rows]

    def executions_needing_attention(self, *, now: datetime, stale: timedelta) -> list[Finding]:
        rows = executions_needing_attention(self._connection, now=now, stale=stale)
        return [Finding(r.tenant_id, r.execution_id) for r in rows]

    def undelivered_events(self, *, now: datetime, stale: timedelta) -> list[Finding]:
        rows = undelivered_events(self._connection, now=now, stale=stale)
        return [Finding(r.tenant_id, r.event_id) for r in rows]


@contextmanager
def read_only_reconciliation(engine: sa.Engine) -> Iterator[SqlReconciliationQueries]:
    """One ``REPEATABLE READ READ ONLY`` transaction for all seven checks, rolled back at the
    end. Only plain reads, so it takes no row lock and blocks no writer."""
    with engine.connect() as connection:
        snapshot = connection.execution_options(
            isolation_level="REPEATABLE READ", postgresql_readonly=True
        )
        transaction = snapshot.begin()
        try:
            yield SqlReconciliationQueries(snapshot)
        finally:
            transaction.rollback()
