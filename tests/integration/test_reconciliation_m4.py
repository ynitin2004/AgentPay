"""Reconciliation queries (c) and (d) (DATA_MODEL §18.10, task M4-12) against real PostgreSQL.

Each test commits a fresh tenant whose requests, reservations and approvals are in every state
an M4 path can leave them in, as ``agentpay_app``; a corruption is then added as the migration
role and every row of the tenant is removed as the migration role afterwards, as in
``test_reconciliation.py``. Every corruption here is reachable through legal transitions and
plain inserts (the request trigger and the CHECKs bind single rows, and (c) and (d) are
cross-table), so no constraint has to be dropped.

Each test asserts the result of all four queries, so a corruption reports exactly the rows it
should, in the query it should, and nowhere else.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reconciliation import (
    ApprovalDiscrepancy,
    DecisionDiscrepancy,
    RequestReservationDiscrepancy,
    approval_discrepancies,
    bucket_discrepancies,
    decision_discrepancies,
    request_reservation_discrepancies,
)

from .conftest import SCHEMA, PostgresInstance
from .test_reconciliation import _insert, assert_reconciled

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TODAY = NOW.date()
TTL = timedelta(hours=1)
DEADLINE = NOW + TTL
CLOCK = NOW + timedelta(minutes=30)  # after every creation, before every open deadline
EARLIEST = NOW - timedelta(days=1)
BUCKET_CREATED = NOW - 3 * TTL  # the day's first request: before every row below, on TODAY
LIMIT = 100_000
SMALL = 1_000  # under the approval threshold: AUTHORIZE
LARGE = 25_000  # above it: REQUIRE_HUMAN_APPROVAL
EXTRA = 700  # amount of each corruption's request
PRE_M4_REVISION = "f86fd9327d90"

Row = dict[str, Any]
REASONS = {
    "AUTHORIZE": (["WITHIN_POLICY"], "APPROVED"),
    "REQUIRE_HUMAN_APPROVAL": (["AMOUNT_ABOVE_APPROVAL_THRESHOLD"], "PENDING_APPROVAL"),
    "DENY": (["DAILY_LIMIT_EXCEEDED"], "DENIED"),
}
# The reservation's state each request state leaves behind on a legal M4 path (§18.8, §18.9).
RESERVATION_AFTER = {
    "PENDING_APPROVAL": "HELD",
    "APPROVED": "HELD",
    "DENIED": "RELEASED",
    "EXPIRED": "EXPIRED",
}


@dataclass(frozen=True)
class Tenant:
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    version_id: uuid.UUID
    approver_id: uuid.UUID


@dataclass(frozen=True)
class Added:
    purchase_id: uuid.UUID
    reservation_id: uuid.UUID | None
    approval_id: uuid.UUID | None


def _purchase(
    tenant: Tenant, decision: str, amount: int, created_at: datetime, *, pre_m4: bool = False
) -> Row:
    reasons, status = REASONS[decision]
    row: Row = {"id": uuid.uuid4(), "tenant_id": tenant.tenant_id, "agent_id": tenant.agent_id,
                "merchant_id": "acme", "amount_minor": amount, "currency": "INR",
                "purpose": "Buy a cloud credit pack", "description": None, "status": status,
                "decision": decision, "reason_codes": reasons,
                "policy_version_id": tenant.version_id, "policy_snapshot": Jsonb({"limits": []}),
                "request_hash": b"\x03" * 32, "created_at": created_at,
                "updated_at": created_at}  # fmt: skip
    if not pre_m4:
        row["expires_at"] = None if decision == "DENY" else created_at + TTL
    return row


def _reservation(tenant: Tenant, purchase: Row, expires_at: datetime) -> Row:
    return {"id": uuid.uuid4(), "tenant_id": tenant.tenant_id, "agent_id": tenant.agent_id,
            "purchase_request_id": purchase["id"], "currency": "INR",
            "budget_period": purchase["created_at"].date(),
            "amount_minor": purchase["amount_minor"], "status": "HELD",
            "expires_at": expires_at, "created_at": purchase["created_at"],
            "closed_at": None}  # fmt: skip


def _approval(
    tenant: Tenant, purchase_id: uuid.UUID, action: str, outcome: str, *, decided_at: datetime
) -> Row:
    revalidation: tuple[str | None, list[str] | None, uuid.UUID | None] = (None, None, None)
    if action == "APPROVE":
        revalidation = (
            ("REQUIRE_HUMAN_APPROVAL", ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"], tenant.version_id)
            if outcome == "APPROVED"
            else ("DENY", ["DAILY_LIMIT_EXCEEDED"], tenant.version_id)
        )
    return {"id": uuid.uuid4(), "tenant_id": tenant.tenant_id, "agent_id": tenant.agent_id,
            "purchase_request_id": purchase_id, "approver_id": tenant.approver_id,
            "action": action, "outcome": outcome, "note": None,
            "revalidation_decision": revalidation[0],
            "revalidation_reason_codes": revalidation[1],
            "revalidation_policy_version_id": revalidation[2],
            "decided_at": decided_at}  # fmt: skip


def _add(
    conn: psycopg.Connection,
    tenant: Tenant,
    decision: str,
    *,
    amount: int = EXTRA,
    created_at: datetime = NOW,
    status: str | None = None,
    reservation: str | None = "follow",
    reservation_expires_at: datetime | None = None,
    approval: tuple[str, str] | None = None,
) -> Added:
    """Insert one request born in its creation state, then move it to ``status`` through the
    legal M4 transitions. ``reservation`` is the reservation's final state (``"follow"``: the one
    a legal path leaves, ``None``: no reservation). A ``HELD`` reservation is counted in the
    bucket, so query (a) stays clean."""
    purchase = _purchase(tenant, decision, amount, created_at)
    born = purchase["status"]
    final = status or born
    decided = created_at + timedelta(minutes=5)  # approve, deny or settle: before the deadline
    _insert(conn, "purchase_requests", purchase)
    deadline = purchase["expires_at"]
    reservation_id = None
    if decision != "DENY" and reservation is not None:
        reservation_row = _reservation(tenant, purchase, reservation_expires_at or deadline)
        _insert(conn, "spending_reservations", reservation_row)
        reservation_id = reservation_row["id"]
        closed = RESERVATION_AFTER[final] if reservation == "follow" else reservation
        if closed == "HELD":
            conn.execute(
                "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor + %s"
                " WHERE tenant_id = %s",
                (amount, tenant.tenant_id),
            )
        else:
            closed_at = reservation_row["expires_at"] if closed == "EXPIRED" else decided
            conn.execute(
                "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
                " WHERE id = %s",
                (closed, closed_at, reservation_id),
            )
    if final == "EXPIRED" and approval is not None and approval[1] == "APPROVED":
        # Approved first, expired at its deadline: two transitions.
        _move(conn, purchase["id"], "APPROVED", decided)
        born = "APPROVED"
    if final != born:
        _move(conn, purchase["id"], final, deadline if final == "EXPIRED" else decided)
    approval_id = None
    if approval is not None:
        approval_row = _approval(tenant, purchase["id"], *approval, decided_at=decided)
        _insert(conn, "approvals", approval_row)
        approval_id = approval_row["id"]
    return Added(purchase["id"], reservation_id, approval_id)


def _move(conn: psycopg.Connection, purchase_id: uuid.UUID, status: str, at: datetime) -> None:
    updated = conn.execute(
        "UPDATE agentpay.purchase_requests SET status = %s, updated_at = %s WHERE id = %s",
        (status, at, purchase_id),
    ).rowcount
    assert updated == 1


def _build_tenant(conn: psycopg.Connection, *, pre_m4: bool = False) -> Tenant:
    tenant = Tenant(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4())
    policy_id = uuid.uuid4()
    tag = tenant.tenant_id.hex[:12]
    _insert(conn, "tenants", {"id": tenant.tenant_id, "name": f"recon4-tenant-{tag}",
                              "status": "ACTIVE", "created_at": EARLIEST})  # fmt: skip
    _insert(conn, "agents", {"id": tenant.agent_id, "tenant_id": tenant.tenant_id,
                             "name": f"recon4-agent-{tag}", "status": "ACTIVE",
                             "created_at": EARLIEST, "updated_at": EARLIEST,
                             "revoked_at": None})  # fmt: skip
    _insert(conn, "human_principals", {"id": tenant.approver_id,
                                       "issuer": "https://issuer.example.test",
                                       "subject": f"recon4-approver-{tag}",
                                       "created_at": EARLIEST,
                                       "updated_at": EARLIEST})  # fmt: skip
    _insert(conn, "tenant_memberships", {"id": uuid.uuid4(), "tenant_id": tenant.tenant_id,
                                         "human_principal_id": tenant.approver_id,
                                         "tenant_admin": True, "approver": True,
                                         "created_at": EARLIEST,
                                         "updated_at": EARLIEST})  # fmt: skip
    _insert(conn, "spending_policies", {"id": policy_id, "tenant_id": tenant.tenant_id,
                                        "agent_id": tenant.agent_id, "current_version": 1,
                                        "created_at": EARLIEST,
                                        "updated_at": EARLIEST})  # fmt: skip
    _insert(conn, "policy_versions", {"id": tenant.version_id, "tenant_id": tenant.tenant_id,
                                      "agent_id": tenant.agent_id, "policy_id": policy_id,
                                      "version": 1, "allowed_merchants": ["acme"],
                                      "blocked_merchants": [], "valid_until": None,
                                      "content_hash": b"\x02" * 32,
                                      "created_by": tenant.approver_id,
                                      "effective_at": EARLIEST,
                                      "created_at": EARLIEST})  # fmt: skip
    _insert(conn, "policy_limits", {"tenant_id": tenant.tenant_id,
                                    "policy_version_id": tenant.version_id, "currency": "INR",
                                    "per_transaction_max_minor": 50_000,
                                    "approval_threshold_minor": 20_000,
                                    "daily_limit_minor": LIMIT})  # fmt: skip
    _insert(conn, "budget_buckets", {"id": uuid.uuid4(), "tenant_id": tenant.tenant_id,
                                     "agent_id": tenant.agent_id, "currency": "INR",
                                     "budget_period": TODAY, "limit_minor": LIMIT,
                                     "reserved_minor": 0, "committed_minor": 0,
                                     # Its period is the UTC day of its creation.
                                     "created_at": BUCKET_CREATED,
                                     "updated_at": BUCKET_CREATED})  # fmt: skip
    if pre_m4:
        return tenant
    earlier = NOW - 2 * TTL  # its deadline, NOW - TTL, has passed by NOW
    # Every state an M4 path leaves a request in, each with the reservation and approval it
    # leaves behind.
    _add(conn, tenant, "AUTHORIZE", amount=SMALL)
    _add(conn, tenant, "REQUIRE_HUMAN_APPROVAL", amount=LARGE)
    _add(conn, tenant, "REQUIRE_HUMAN_APPROVAL", amount=LARGE, status="APPROVED",
         approval=("APPROVE", "APPROVED"))  # fmt: skip
    _add(conn, tenant, "REQUIRE_HUMAN_APPROVAL", amount=LARGE, status="DENIED",
         approval=("DENY", "DENIED"))  # fmt: skip
    _add(conn, tenant, "REQUIRE_HUMAN_APPROVAL", amount=LARGE, status="DENIED",
         approval=("APPROVE", "DENIED"))  # fmt: skip
    _add(conn, tenant, "AUTHORIZE", amount=SMALL, created_at=earlier, status="EXPIRED")
    _add(conn, tenant, "REQUIRE_HUMAN_APPROVAL", amount=LARGE, created_at=earlier,
         status="EXPIRED")  # fmt: skip
    _add(conn, tenant, "REQUIRE_HUMAN_APPROVAL", amount=LARGE, created_at=earlier,
         status="EXPIRED", approval=("APPROVE", "APPROVED"))  # fmt: skip
    _add(conn, tenant, "DENY", amount=90_000)
    return tenant


def _remove(conn: psycopg.Connection, tenant: Tenant) -> None:
    with conn.transaction():
        for table in ("approvals", "spending_reservations", "budget_buckets",
                      "purchase_requests", "policy_limits", "policy_versions",
                      "spending_policies", "agents", "tenant_memberships"):  # fmt: skip
            conn.execute(
                sql.SQL("DELETE FROM {} WHERE tenant_id = %s").format(
                    sql.Identifier(SCHEMA, table)
                ),
                (tenant.tenant_id,),
            )
        conn.execute("DELETE FROM agentpay.tenants WHERE id = %s", (tenant.tenant_id,))
        conn.execute("DELETE FROM agentpay.human_principals WHERE id = %s", (tenant.approver_id,))


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def tenant(app: psycopg.Connection, migrator: psycopg.Connection) -> Iterator[Tenant]:
    with app.transaction():
        built = _build_tenant(app)
    try:
        yield built
    finally:
        _remove(migrator, built)


@pytest.fixture
def other_tenant(app: psycopg.Connection, migrator: psycopg.Connection) -> Iterator[Tenant]:
    with app.transaction():
        built = _build_tenant(app)
    try:
        yield built
    finally:
        _remove(migrator, built)


def _report(
    engine: sa.Engine, tenant_id: uuid.UUID | None, now: datetime = CLOCK
) -> dict[str, list[Any]]:
    with engine.connect() as connection:
        return {
            "a": list(bucket_discrepancies(connection, tenant_id=tenant_id)),
            "b": list(decision_discrepancies(connection, since=EARLIEST, tenant_id=tenant_id)),
            "c": list(request_reservation_discrepancies(connection, now=now, tenant_id=tenant_id)),
            "d": list(approval_discrepancies(connection, tenant_id=tenant_id)),
        }


def _only(**reported: list[Any]) -> dict[str, list[Any]]:
    return {"a": [], "b": [], "c": [], "d": []} | reported


def _c_row(
    tenant: Tenant,
    added: Added,
    status: str,
    reservation_status: str | None,
    *,
    expires_at: datetime = DEADLINE,
    reservation_expires_at: datetime | None = DEADLINE,
) -> RequestReservationDiscrepancy:
    return RequestReservationDiscrepancy(
        tenant_id=tenant.tenant_id,
        purchase_request_id=added.purchase_id,
        status=status,
        expires_at=expires_at,
        reservation_id=added.reservation_id,
        reservation_status=reservation_status,
        reservation_expires_at=reservation_expires_at if added.reservation_id else None,
    )


# ---- clean data reports nothing --------------------------------------------------------------


@pytest.mark.parametrize(
    "now",
    [NOW, CLOCK, DEADLINE - timedelta(microseconds=1), DEADLINE, NOW + timedelta(days=1)],
)
def test_a_consistent_m4_ledger_reports_nothing(
    engine: sa.Engine, tenant: Tenant, now: datetime
) -> None:
    assert_reconciled(engine, since=EARLIEST, tenant_id=tenant.tenant_id, now=now)


def test_a_backfilled_pre_m4_database_reports_nothing(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    result = postgres.alembic("upgrade", PRE_M4_REVISION, database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr
    m3_deployed = NOW - TTL * 2.5
    with postgres.connect_migrator(database=fresh_database) as conn, conn.transaction():
        tenant = _build_tenant(conn, pre_m4=True)
        # M2 rows (before M3: no reservation), every decision.
        m2_at = NOW - 3 * TTL
        for decision in ("AUTHORIZE", "REQUIRE_HUMAN_APPROVAL", "DENY"):
            _insert(conn, "purchase_requests", _purchase(tenant, decision, SMALL, m2_at,
                                                         pre_m4=True))  # fmt: skip
        # M3 rows: open requests with a HELD reservation, and one the M3 janitor expired while
        # its request stayed APPROVED.
        held = 0
        for decision, amount, created_at, expired in (
            ("AUTHORIZE", SMALL, NOW - timedelta(minutes=10), False),
            ("REQUIRE_HUMAN_APPROVAL", LARGE, NOW - timedelta(minutes=5), False),
            ("AUTHORIZE", SMALL, NOW - 2 * TTL, True),
        ):
            purchase = _purchase(tenant, decision, amount, created_at, pre_m4=True)
            _insert(conn, "purchase_requests", purchase)
            reservation = _reservation(tenant, purchase, created_at + TTL)
            _insert(conn, "spending_reservations", reservation)
            if expired:
                conn.execute(
                    "UPDATE agentpay.spending_reservations SET status = 'EXPIRED',"
                    " closed_at = %s WHERE id = %s",
                    (reservation["expires_at"] + timedelta(seconds=1), reservation["id"]),
                )
            else:
                held += amount
        conn.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = %s WHERE tenant_id = %s",
            (held, tenant.tenant_id),
        )
    result = postgres.alembic("upgrade", "head", database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr

    engine = create_app_engine(postgres.settings({"postgres_db": fresh_database}))
    try:
        for now in (NOW, NOW + timedelta(days=1)):
            assert_reconciled(engine, since=m3_deployed, now=now)
    finally:
        engine.dispose()


# ---- query (c): request vs reservation -------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "approval"),
    [("EXPIRED", None), ("DENIED", ("DENY", "DENIED")), ("DENIED", ("APPROVE", "DENIED"))],
)
def test_a_held_reservation_under_a_closed_request_is_reported(
    engine: sa.Engine,
    tenant: Tenant,
    migrator: psycopg.Connection,
    status: str,
    approval: tuple[str, str] | None,
) -> None:
    with migrator.transaction():
        added = _add(migrator, tenant, "REQUIRE_HUMAN_APPROVAL", status=status,
                     reservation="HELD", approval=approval)  # fmt: skip

    expected = _only(c=[_c_row(tenant, added, status, "HELD")])
    # Whatever the clock: a HELD reservation under a closed request is never legal.
    for now in (CLOCK, DEADLINE, NOW + timedelta(days=1)):
        assert _report(engine, tenant.tenant_id, now) == expected, now


@pytest.mark.parametrize(
    ("decision", "status", "reservation"),
    [
        ("REQUIRE_HUMAN_APPROVAL", None, None),  # never reserved
        ("AUTHORIZE", None, None),
        ("REQUIRE_HUMAN_APPROVAL", None, "RELEASED"),  # released, request left open
        ("REQUIRE_HUMAN_APPROVAL", "APPROVED", "RELEASED"),
        ("AUTHORIZE", None, "EXPIRED"),  # reservation expired, request not
        ("AUTHORIZE", None, "COMMITTED"),  # committed with no M4 state for it
    ],
)
def test_an_unexpired_open_request_without_a_held_reservation_is_reported_until_its_deadline(
    engine: sa.Engine,
    tenant: Tenant,
    migrator: psycopg.Connection,
    decision: str,
    status: str | None,
    reservation: str | None,
) -> None:
    approval = ("APPROVE", "APPROVED") if status == "APPROVED" else None
    with migrator.transaction():
        added = _add(migrator, tenant, decision, status=status, reservation=reservation,
                     approval=approval)  # fmt: skip
        if reservation == "COMMITTED":
            migrator.execute(
                "UPDATE agentpay.budget_buckets SET committed_minor = committed_minor + %s"
                " WHERE tenant_id = %s",
                (EXTRA, tenant.tenant_id),
            )
    final = status or REASONS[decision][1]
    # No reservation at all is also a non-DENY purchase without one: query (b).
    b = [] if reservation else [DecisionDiscrepancy(tenant.tenant_id, added.purchase_id,
                                                    decision, None)]  # fmt: skip
    expected = _only(b=b, c=[_c_row(tenant, added, final, reservation)])

    assert _report(engine, tenant.tenant_id, CLOCK) == expected
    assert _report(engine, tenant.tenant_id, DEADLINE - timedelta(microseconds=1)) == expected
    # From the deadline on, the request is the janitor's to expire, not a discrepancy.
    assert _report(engine, tenant.tenant_id, DEADLINE) == _only(b=b)


@pytest.mark.parametrize("offset", [timedelta(microseconds=1), -timedelta(microseconds=1)])
@pytest.mark.parametrize(("decision", "status"), [("AUTHORIZE", None), ("AUTHORIZE", "EXPIRED")])
def test_a_reservation_whose_deadline_differs_from_its_request_is_reported(
    engine: sa.Engine,
    tenant: Tenant,
    migrator: psycopg.Connection,
    offset: timedelta,
    decision: str,
    status: str | None,
) -> None:
    created_at = NOW if status is None else NOW - 2 * TTL
    request_deadline = created_at + TTL
    reservation_deadline = request_deadline + offset
    with migrator.transaction():
        added = _add(migrator, tenant, decision, created_at=created_at, status=status,
                     reservation_expires_at=reservation_deadline)  # fmt: skip
    final = status or "APPROVED"
    row = _c_row(
        tenant,
        added,
        final,
        RESERVATION_AFTER[final],
        expires_at=request_deadline,
        reservation_expires_at=reservation_deadline,
    )

    for now in (CLOCK, NOW + timedelta(days=1)):
        assert _report(engine, tenant.tenant_id, now) == _only(c=[row]), now


# ---- query (d): approval vs request ----------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "approval"),
    [
        ("PENDING_APPROVAL", ("APPROVE", "APPROVED")),
        ("DENIED", ("APPROVE", "APPROVED")),
        ("PENDING_APPROVAL", ("DENY", "DENIED")),
        ("PENDING_APPROVAL", ("APPROVE", "DENIED")),
        ("APPROVED", ("DENY", "DENIED")),
        ("APPROVED", ("APPROVE", "DENIED")),
        ("EXPIRED", ("DENY", "DENIED")),
        ("APPROVED", None),  # left PENDING_APPROVAL by a human with no approval row
        ("DENIED", None),
    ],
)
def test_an_approval_that_disagrees_with_its_request_is_reported(
    engine: sa.Engine,
    tenant: Tenant,
    migrator: psycopg.Connection,
    status: str,
    approval: tuple[str, str] | None,
) -> None:
    created_at = NOW - 2 * TTL if status == "EXPIRED" else NOW
    with migrator.transaction():
        added = _add(migrator, tenant, "REQUIRE_HUMAN_APPROVAL", created_at=created_at,
                     status=status, approval=approval)  # fmt: skip

    row = ApprovalDiscrepancy(
        tenant_id=tenant.tenant_id,
        purchase_request_id=added.purchase_id,
        status=status,
        decision="REQUIRE_HUMAN_APPROVAL",
        approval_id=added.approval_id,
        outcome=approval[1] if approval else None,
    )
    assert _report(engine, tenant.tenant_id) == _only(d=[row])


# ---- tenant scoping --------------------------------------------------------------------------


def test_every_query_reports_only_the_scoped_tenant(
    engine: sa.Engine, tenant: Tenant, other_tenant: Tenant, migrator: psycopg.Connection
) -> None:
    with migrator.transaction():
        held = _add(migrator, tenant, "REQUIRE_HUMAN_APPROVAL", status="EXPIRED",
                    reservation="HELD")  # fmt: skip
        unapproved = _add(migrator, tenant, "REQUIRE_HUMAN_APPROVAL", status="APPROVED")
    c_row = _c_row(tenant, held, "EXPIRED", "HELD")
    d_row = ApprovalDiscrepancy(
        tenant.tenant_id, unapproved.purchase_id, "APPROVED", "REQUIRE_HUMAN_APPROVAL", None, None
    )

    assert _report(engine, tenant.tenant_id) == _only(c=[c_row], d=[d_row])
    assert _report(engine, other_tenant.tenant_id) == _only()
    # Unscoped: other modules' tenants may share the database, so only membership is exact.
    everyone = _report(engine, None)
    assert c_row in everyone["c"]
    assert d_row in everyone["d"]
    assert all(row.tenant_id != other_tenant.tenant_id for row in everyone["c"] + everyone["d"])


def test_the_clock_must_be_timezone_aware(engine: sa.Engine) -> None:
    with engine.connect() as connection, pytest.raises(ValueError, match="timezone-aware"):
        request_reservation_discrepancies(connection, now=datetime(2026, 12, 18, 9, 0))
