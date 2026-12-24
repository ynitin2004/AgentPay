"""Reconciliation queries (c'), (d'), (e) and (f) (DATA_MODEL §19.13, task M5-12) against real
PostgreSQL.

Each test commits a fresh tenant holding every state an M4 path leaves (``_build_tenant`` of
``test_reconciliation_m4.py``) and every state an M5 path leaves, as ``agentpay_app``. A
corruption is then added as the migration role, and every row of the tenant is removed as the
migration role afterwards, as in the M3 and M4 modules. Every corruption here is reachable with
legal single-row transitions and plain inserts: the triggers and ``CHECK``s bind one row each,
and (c'), (d') and (e) are cross-table, so no constraint or trigger has to be dropped.

Each test asserts the result of queries (a), (b), (c'), (d') and (e) together, so a corruption
is reported by exactly the rows and queries it should be, and nowhere else. Query (e) returns
one row per request (the joins are 1:1), however many of its clauses that request breaks.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reconciliation import (
    ApprovalDiscrepancy,
    ExecutionDiscrepancy,
    ExecutionNeedingAttention,
    RequestReservationDiscrepancy,
    approval_discrepancies_m5,
    bucket_discrepancies,
    decision_discrepancies,
    execution_discrepancies,
    executions_needing_attention,
    request_reservation_discrepancies_m5,
)

from .conftest import PostgresInstance
from .test_reconciliation import _insert, assert_reconciled
from .test_reconciliation_m4 import (
    CLOCK,
    EARLIEST,
    LARGE,
    NOW,
    SMALL,
    TTL,
    Tenant,
    _approval,
    _build_tenant,
    _purchase,
    _remove,
    _reservation,
)

pytestmark = pytest.mark.integration

M4_REVISION = "69a91957fb9a"
EXTRA = 700  # amount of each corruption's request
GRANT_TTL = timedelta(minutes=5)
# Offsets from a request's creation (§19.9, §19.10): approve, issue, claim, settle, then a
# revoke or boundary refusal. Every one is before the request's deadline (creation + TTL).
APPROVED_AFTER = timedelta(seconds=30)
ISSUED_AFTER = timedelta(minutes=1)
CLAIMED_AFTER = timedelta(minutes=2)
SETTLED_AFTER = timedelta(minutes=3)
ENDED_AFTER = timedelta(minutes=4)
STALE = timedelta(minutes=5)

FOLLOW = "follow"
# What a legal M5 path leaves behind for each final request state (§19.9, §19.10, §19.12).
RESERVATION_AFTER = {
    "PENDING_APPROVAL": "HELD",
    "APPROVED": "HELD",
    "AUTHORIZED": "HELD",
    "EXECUTING": "HELD",
    "SUCCEEDED": "COMMITTED",
    "FAILED": "RELEASED",
    "DENIED": "RELEASED",
    "CANCELLED": "RELEASED",
    "EXPIRED": "EXPIRED",
}
# The grant a request issued with leaves behind (revoke and boundary refusal close it REVOKED).
GRANT_AFTER = {
    "AUTHORIZED": "ISSUED",
    "EXECUTING": "CLAIMED",
    "SUCCEEDED": "CONSUMED",
    "FAILED": "CONSUMED",
    "DENIED": "REVOKED",
    "CANCELLED": "REVOKED",
    "EXPIRED": "EXPIRED",
}
EXECUTION_AFTER = {"EXECUTING": "PENDING", "SUCCEEDED": "SUCCEEDED", "FAILED": "FAILED"}
MOVED_AFTER = {
    "APPROVED": APPROVED_AFTER,
    "AUTHORIZED": ISSUED_AFTER,
    "EXECUTING": CLAIMED_AFTER,
    "SUCCEEDED": SETTLED_AFTER,
    "FAILED": SETTLED_AFTER,
    "DENIED": ENDED_AFTER,
    "CANCELLED": ENDED_AFTER,
}

Row = dict[str, Any]


@dataclass(frozen=True)
class Added:
    """One request as written, with the final state of everything hanging off it."""

    purchase_id: uuid.UUID
    decision: str
    status: str
    expires_at: datetime
    reservation_id: uuid.UUID | None
    reservation_status: str | None
    reservation_expires_at: datetime | None
    approval_id: uuid.UUID | None
    outcome: str | None
    grant_id: uuid.UUID | None
    grant_status: str | None
    grant_expires_at: datetime | None
    execution_id: uuid.UUID | None
    execution_status: str | None


def _update(conn: psycopg.Connection, table: str, row_id: uuid.UUID, **values: Any) -> None:
    columns = list(values)
    assignments = ", ".join(f"{column} = %({column})s" for column in columns)
    updated = conn.execute(
        f"UPDATE agentpay.{table} SET {assignments} WHERE id = %(row_id)s",  # noqa: S608 - test-fixed names
        {**values, "row_id": row_id},
    ).rowcount
    assert updated == 1


def _bucket_add(conn: psycopg.Connection, tenant: Tenant, column: str, amount: int) -> None:
    conn.execute(
        f"UPDATE agentpay.budget_buckets SET {column} = {column} + %s"  # noqa: S608 - fixed names
        " WHERE tenant_id = %s",
        (amount, tenant.tenant_id),
    )


def _grant_row(tenant: Tenant, purchase: Row, created_at: datetime, expires_at: datetime) -> Row:
    return {"id": uuid.uuid4(), "tenant_id": tenant.tenant_id, "agent_id": tenant.agent_id,
            "purchase_request_id": purchase["id"], "merchant_id": purchase["merchant_id"],
            "amount_minor": purchase["amount_minor"], "currency": purchase["currency"],
            "grant_hash": os.urandom(32), "hash_key_id": "k1", "status": "ISSUED",
            "expires_at": expires_at, "created_at": created_at, "updated_at": created_at,
            "claimed_at": None, "closed_at": None}  # fmt: skip


def _execution_row(tenant: Tenant, purchase: Row, grant_id: uuid.UUID, created_at: datetime) -> Row:
    return {"id": uuid.uuid4(), "tenant_id": tenant.tenant_id, "agent_id": tenant.agent_id,
            "purchase_request_id": purchase["id"], "grant_id": grant_id,
            "merchant_id": purchase["merchant_id"], "amount_minor": purchase["amount_minor"],
            "currency": purchase["currency"], "status": "PENDING", "attempt_count": 0,
            "next_attempt_at": created_at, "lease_expires_at": None,
            "outcome_uncertain": False, "last_error_code": None, "failure_code": None,
            "simulator_reference": None, "result_recorded_at": None,
            "created_at": created_at, "updated_at": created_at,
            "completed_at": None}  # fmt: skip


def _close_grant(
    conn: psycopg.Connection, grant: Row, status: str, *, deadline: datetime, expired: bool
) -> None:
    """Move an ISSUED grant to ``status`` through the trigger's legal moves."""
    created_at = grant["created_at"]
    if status in ("CLAIMED", "CONSUMED"):
        claimed_at = created_at + (CLAIMED_AFTER - ISSUED_AFTER)
        _update(conn, "authorization_grants", grant["id"], status="CLAIMED",
                claimed_at=claimed_at, updated_at=claimed_at)  # fmt: skip
        if status == "CONSUMED":
            closed_at = created_at + (SETTLED_AFTER - ISSUED_AFTER)
            _update(conn, "authorization_grants", grant["id"], status="CONSUMED",
                    closed_at=closed_at, updated_at=closed_at)  # fmt: skip
    elif status == "REVOKED":
        closed_at = created_at + (ENDED_AFTER - ISSUED_AFTER)
        _update(conn, "authorization_grants", grant["id"], status="REVOKED",
                closed_at=closed_at, updated_at=closed_at)  # fmt: skip
    elif status == "EXPIRED":
        # With its request at the request's deadline (§19.12), else at its own expiry.
        closed_at = deadline if expired else grant["expires_at"]
        _update(conn, "authorization_grants", grant["id"], status="EXPIRED",
                closed_at=closed_at, updated_at=closed_at)  # fmt: skip
    else:
        assert status == "ISSUED", status


def _close_execution(conn: psycopg.Connection, execution: Row, status: str) -> None:
    at = execution["created_at"] + (SETTLED_AFTER - CLAIMED_AFTER)
    if status == "SUCCEEDED":
        _update(conn, "execution_attempts", execution["id"], status="SUCCEEDED", attempt_count=1,
                simulator_reference=f"sim_{uuid.uuid4()}", result_recorded_at=at,
                updated_at=at, completed_at=at, next_attempt_at=at)  # fmt: skip
    elif status == "FAILED":
        _update(conn, "execution_attempts", execution["id"], status="FAILED", attempt_count=1,
                failure_code="MERCHANT_DECLINED", updated_at=at, completed_at=at,
                next_attempt_at=at)  # fmt: skip
    elif status == "RECONCILIATION_REQUIRED":
        _update(conn, "execution_attempts", execution["id"], status="RECONCILIATION_REQUIRED",
                attempt_count=1, outcome_uncertain=True, last_error_code="TIMEOUT",
                updated_at=at, next_attempt_at=at)  # fmt: skip
    else:
        assert status == "PENDING", status


def _add(
    conn: psycopg.Connection,
    tenant: Tenant,
    path: tuple[str, ...],
    *,
    decision: str = "AUTHORIZE",
    amount: int = EXTRA,
    created_at: datetime = NOW,
    approval: tuple[str, str] | None = None,
    reservation: str | None = FOLLOW,
    reservation_expires_at: datetime | None = None,
    grant: str | None = FOLLOW,
    grant_expires_at: datetime | None = None,
    execution: str | None = FOLLOW,
) -> Added:
    """Insert one request born in its creation state and move it along ``path`` with legal
    transitions. ``reservation``, ``grant`` and ``execution`` are the final states of those rows
    (``FOLLOW``: what a legal path leaves, ``None``: no row). A grant is issued at
    ``ISSUED_AFTER`` for ``min(GRANT_TTL, deadline)`` unless ``grant_expires_at`` is given; an
    execution needs a grant. ``HELD`` and ``COMMITTED`` amounts are counted in the bucket, so
    query (a) stays clean."""
    purchase = _purchase(tenant, decision, amount, created_at)
    born = purchase["status"]
    final = path[-1] if path else born
    deadline: datetime = purchase["expires_at"]
    _insert(conn, "purchase_requests", purchase)

    reservation_status = RESERVATION_AFTER[final] if reservation == FOLLOW else reservation
    reservation_id = None
    reservation_deadline = None
    if reservation_status is not None:
        reservation_deadline = reservation_expires_at or deadline
        reservation_row = _reservation(tenant, purchase, reservation_deadline)
        _insert(conn, "spending_reservations", reservation_row)
        reservation_id = reservation_row["id"]
        if reservation_status == "HELD":
            _bucket_add(conn, tenant, "reserved_minor", amount)
        else:
            closed_at = (
                reservation_deadline
                if reservation_status == "EXPIRED"
                else created_at + ENDED_AFTER
            )
            _update(conn, "spending_reservations", reservation_id, status=reservation_status,
                    closed_at=closed_at)  # fmt: skip
            if reservation_status == "COMMITTED":
                _bucket_add(conn, tenant, "committed_minor", amount)

    issued = "AUTHORIZED" in path
    grant_status = (GRANT_AFTER[final] if issued else None) if grant == FOLLOW else grant
    grant_row = None
    if grant_status is not None:
        issued_at = created_at + ISSUED_AFTER
        expiry = grant_expires_at or min(issued_at + GRANT_TTL, deadline)
        grant_row = _grant_row(tenant, purchase, issued_at, expiry)
        _insert(conn, "authorization_grants", grant_row)
        _close_grant(conn, grant_row, grant_status, deadline=deadline, expired=final == "EXPIRED")

    execution_status = EXECUTION_AFTER.get(final) if execution == FOLLOW else execution
    execution_id = None
    if execution_status is not None:
        assert grant_row is not None, "an execution needs a grant (FK)"
        execution_row = _execution_row(
            tenant, purchase, grant_row["id"], created_at + CLAIMED_AFTER
        )
        _insert(conn, "execution_attempts", execution_row)
        _close_execution(conn, execution_row, execution_status)
        execution_id = execution_row["id"]

    for status in path:
        at = deadline if status == "EXPIRED" else created_at + MOVED_AFTER[status]
        _update(conn, "purchase_requests", purchase["id"], status=status, updated_at=at)

    approval_id = None
    if approval is not None:
        approval_row = _approval(tenant, purchase["id"], *approval,
                                 decided_at=created_at + APPROVED_AFTER)  # fmt: skip
        _insert(conn, "approvals", approval_row)
        approval_id = approval_row["id"]
    return Added(
        purchase_id=purchase["id"],
        decision=decision,
        status=final,
        expires_at=deadline,
        reservation_id=reservation_id,
        reservation_status=reservation_status,
        reservation_expires_at=reservation_deadline,
        approval_id=approval_id,
        outcome=approval[1] if approval else None,
        grant_id=grant_row["id"] if grant_row else None,
        grant_status=grant_status,
        grant_expires_at=grant_row["expires_at"] if grant_row else None,
        execution_id=execution_id,
        execution_status=execution_status,
    )


HUMAN = ("APPROVE", "APPROVED")
EARLIER = NOW - 2 * TTL  # a request created then is past its deadline (NOW - TTL) by NOW


def _add_m5_states(conn: psycopg.Connection, tenant: Tenant) -> None:
    """Every state an M5 path leaves a request in (API_SPEC §17.10), with its rows."""
    rha = "REQUIRE_HUMAN_APPROVAL"
    _add(conn, tenant, ("AUTHORIZED",), amount=SMALL)
    _add(conn, tenant, ("AUTHORIZED", "EXECUTING"), amount=SMALL)
    _add(conn, tenant, ("AUTHORIZED", "EXECUTING", "SUCCEEDED"), amount=SMALL)
    _add(conn, tenant, ("AUTHORIZED", "EXECUTING", "FAILED"), amount=SMALL)
    _add(conn, tenant, ("AUTHORIZED", "CANCELLED"), amount=SMALL)  # revoked (ADR-134)
    _add(conn, tenant, ("AUTHORIZED", "DENIED"), amount=SMALL)  # boundary refusal at execute
    _add(conn, tenant, ("DENIED",), amount=SMALL, grant=None)  # boundary refusal at issue
    _add(conn, tenant, ("CANCELLED",), amount=SMALL, grant=None)
    _add(conn, tenant, ("AUTHORIZED", "EXPIRED"), amount=SMALL, created_at=EARLIER)
    _add(conn, tenant, ("APPROVED", "AUTHORIZED", "EXECUTING", "SUCCEEDED"), decision=rha,
         amount=LARGE, approval=HUMAN)  # fmt: skip
    _add(conn, tenant, ("APPROVED", "AUTHORIZED", "DENIED"), decision=rha, amount=LARGE,
         approval=HUMAN)  # fmt: skip
    _add(conn, tenant, ("APPROVED", "AUTHORIZED", "EXPIRED"), decision=rha, amount=LARGE,
         created_at=EARLIER, approval=HUMAN)  # fmt: skip


def _remove_m5(conn: psycopg.Connection, tenant: Tenant) -> None:
    with conn.transaction():
        for table in ("execution_attempts", "authorization_grants"):
            conn.execute(
                f"DELETE FROM agentpay.{table} WHERE tenant_id = %s",  # noqa: S608 - fixed names
                (tenant.tenant_id,),
            )
    _remove(conn, tenant)


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


def _built(app: psycopg.Connection) -> Tenant:
    with app.transaction():
        tenant = _build_tenant(app)
        _add_m5_states(app, tenant)
    return tenant


@pytest.fixture
def tenant(app: psycopg.Connection, migrator: psycopg.Connection) -> Iterator[Tenant]:
    built = _built(app)
    try:
        yield built
    finally:
        _remove_m5(migrator, built)


@pytest.fixture
def other_tenant(app: psycopg.Connection, migrator: psycopg.Connection) -> Iterator[Tenant]:
    built = _built(app)
    try:
        yield built
    finally:
        _remove_m5(migrator, built)


def _report(
    engine: sa.Engine, tenant_id: uuid.UUID | None, now: datetime = CLOCK
) -> dict[str, list[Any]]:
    with engine.connect() as connection:
        return {
            "a": list(bucket_discrepancies(connection, tenant_id=tenant_id)),
            "b": list(decision_discrepancies(connection, since=EARLIEST, tenant_id=tenant_id)),
            "c": list(
                request_reservation_discrepancies_m5(connection, now=now, tenant_id=tenant_id)
            ),
            "d": list(approval_discrepancies_m5(connection, tenant_id=tenant_id)),
            "e": list(execution_discrepancies(connection, tenant_id=tenant_id)),
        }


def _attention(
    engine: sa.Engine, tenant_id: uuid.UUID | None, now: datetime
) -> list[ExecutionNeedingAttention]:
    with engine.connect() as connection:
        return executions_needing_attention(connection, now=now, stale=STALE, tenant_id=tenant_id)


def _only(**reported: list[Any]) -> dict[str, list[Any]]:
    return {"a": [], "b": [], "c": [], "d": [], "e": []} | reported


def _c_row(tenant: Tenant, added: Added) -> RequestReservationDiscrepancy:
    return RequestReservationDiscrepancy(
        tenant_id=tenant.tenant_id,
        purchase_request_id=added.purchase_id,
        status=added.status,
        expires_at=added.expires_at,
        reservation_id=added.reservation_id,
        reservation_status=added.reservation_status,
        reservation_expires_at=added.reservation_expires_at,
    )


def _d_row(tenant: Tenant, added: Added) -> ApprovalDiscrepancy:
    return ApprovalDiscrepancy(
        tenant_id=tenant.tenant_id,
        purchase_request_id=added.purchase_id,
        status=added.status,
        decision=added.decision,
        approval_id=added.approval_id,
        outcome=added.outcome,
    )


def _e_row(tenant: Tenant, added: Added) -> ExecutionDiscrepancy:
    return ExecutionDiscrepancy(
        tenant_id=tenant.tenant_id,
        purchase_request_id=added.purchase_id,
        status=added.status,
        expires_at=added.expires_at,
        grant_id=added.grant_id,
        grant_status=added.grant_status,
        grant_expires_at=added.grant_expires_at,
        execution_id=added.execution_id,
        execution_status=added.execution_status,
        reservation_id=added.reservation_id,
        reservation_status=added.reservation_status,
    )


# ---- clean data reports nothing --------------------------------------------------------------

DEADLINE = NOW + TTL
CLOCKS = [NOW, CLOCK, DEADLINE - timedelta(microseconds=1), DEADLINE, NOW + timedelta(days=1)]


@pytest.mark.parametrize("now", CLOCKS)
def test_a_consistent_m5_ledger_reports_nothing(
    engine: sa.Engine, tenant: Tenant, now: datetime
) -> None:
    assert _report(engine, tenant.tenant_id, now) == _only()
    assert_reconciled(engine, since=EARLIEST, tenant_id=tenant.tenant_id, now=now)


def test_a_consistent_m5_ledger_needs_no_attention_while_its_execution_is_fresh(
    engine: sa.Engine, tenant: Tenant
) -> None:
    claimed = NOW + CLAIMED_AFTER  # the PENDING execution's due instant
    assert _attention(engine, tenant.tenant_id, claimed + STALE) == []


def test_an_m4_era_database_reports_nothing_after_the_m5_upgrade(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    result = postgres.alembic("upgrade", M4_REVISION, database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr
    with postgres.connect_migrator(database=fresh_database) as conn, conn.transaction():
        _build_tenant(conn)  # every state an M4 path leaves
    result = postgres.alembic("upgrade", "head", database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr

    engine = create_app_engine(postgres.settings({"postgres_db": fresh_database}))
    try:
        for now in CLOCKS:
            assert _report(engine, None, now) == _only(), now
            assert_reconciled(engine, since=EARLIEST, now=now)
            assert _attention(engine, None, now) == [], now
    finally:
        engine.dispose()


# ---- query (c'): request vs reservation, M5 clauses ------------------------------------------


@pytest.mark.parametrize(
    "path", [("AUTHORIZED", "CANCELLED"), ("AUTHORIZED", "DENIED"), ("CANCELLED",)]
)
def test_a_held_reservation_under_an_m5_closed_request_is_reported_whatever_the_clock(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection, path: tuple[str, ...]
) -> None:
    with migrator.transaction():
        added = _add(migrator, tenant, path, reservation="HELD",
                     grant=None if path == ("CANCELLED",) else FOLLOW)  # fmt: skip

    for now in (CLOCK, DEADLINE, NOW + timedelta(days=1)):
        assert _report(engine, tenant.tenant_id, now) == _only(c=[_c_row(tenant, added)]), now


@pytest.mark.parametrize("reservation", ["RELEASED", "EXPIRED", "COMMITTED"])
def test_an_unexpired_authorized_request_without_a_held_reservation_is_reported_until_its_deadline(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection, reservation: str
) -> None:
    with migrator.transaction():
        added = _add(migrator, tenant, ("AUTHORIZED",), reservation=reservation)
    expected = _only(c=[_c_row(tenant, added)])

    assert _report(engine, tenant.tenant_id, CLOCK) == expected
    assert _report(engine, tenant.tenant_id, DEADLINE - timedelta(microseconds=1)) == expected
    after = _only() if reservation != "COMMITTED" else expected  # a COMMITTED hold never fits
    assert _report(engine, tenant.tenant_id, DEADLINE) == after


@pytest.mark.parametrize("reservation", ["RELEASED", "EXPIRED"])
def test_an_executing_request_without_a_held_reservation_is_reported_whatever_the_clock(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection, reservation: str
) -> None:
    with migrator.transaction():
        added = _add(migrator, tenant, ("AUTHORIZED", "EXECUTING"), reservation=reservation)

    for now in (CLOCK, DEADLINE, NOW + timedelta(days=1)):
        assert _report(engine, tenant.tenant_id, now) == _only(c=[_c_row(tenant, added)]), now


@pytest.mark.parametrize(
    "path",
    [
        ("AUTHORIZED", "CANCELLED"),  # committed though nothing succeeded
        ("AUTHORIZED", "DENIED"),
        ("AUTHORIZED", "EXPIRED"),
    ],
)
def test_a_committed_reservation_under_a_request_that_did_not_succeed_is_reported(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection, path: tuple[str, ...]
) -> None:
    created_at = EARLIER if path[-1] == "EXPIRED" else NOW
    with migrator.transaction():
        added = _add(migrator, tenant, path, created_at=created_at, reservation="COMMITTED")

    for now in (CLOCK, NOW + timedelta(days=1)):
        assert _report(engine, tenant.tenant_id, now) == _only(c=[_c_row(tenant, added)]), now


def test_a_succeeded_request_whose_reservation_is_not_committed_is_reported_by_c_and_e(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection
) -> None:
    with migrator.transaction():
        added = _add(migrator, tenant, ("AUTHORIZED", "EXECUTING", "SUCCEEDED"),
                     reservation="RELEASED")  # fmt: skip

    expected = _only(c=[_c_row(tenant, added)], e=[_e_row(tenant, added)])
    assert _report(engine, tenant.tenant_id) == expected


@pytest.mark.parametrize("offset", [timedelta(microseconds=1), -timedelta(microseconds=1)])
@pytest.mark.parametrize(
    "path", [("AUTHORIZED",), ("AUTHORIZED", "EXECUTING"), ("AUTHORIZED", "EXECUTING", "SUCCEEDED")]
)
def test_an_m5_reservation_whose_deadline_differs_from_its_request_is_reported(
    engine: sa.Engine,
    tenant: Tenant,
    migrator: psycopg.Connection,
    offset: timedelta,
    path: tuple[str, ...],
) -> None:
    with migrator.transaction():
        added = _add(migrator, tenant, path, reservation_expires_at=DEADLINE + offset)

    for now in (CLOCK, NOW + timedelta(days=1)):
        assert _report(engine, tenant.tenant_id, now) == _only(c=[_c_row(tenant, added)]), now


# ---- query (d'): approval vs request ---------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "approval"),
    [
        ((), ("APPROVE", "APPROVED")),  # approved, still pending
        (("APPROVED", "AUTHORIZED"), ("DENY", "DENIED")),
        (("APPROVED", "AUTHORIZED", "EXECUTING", "SUCCEEDED"), ("APPROVE", "DENIED")),
        (("APPROVED", "AUTHORIZED"), None),  # left PENDING_APPROVAL with no approval row
        (("APPROVED", "AUTHORIZED", "EXECUTING", "FAILED"), None),
        (("APPROVED", "AUTHORIZED", "CANCELLED"), None),
        (("APPROVED", "CANCELLED"), None),
    ],
)
def test_an_approval_that_disagrees_with_an_m5_request_is_reported(
    engine: sa.Engine,
    tenant: Tenant,
    migrator: psycopg.Connection,
    path: tuple[str, ...],
    approval: tuple[str, str] | None,
) -> None:
    with migrator.transaction():
        added = _add(migrator, tenant, path, decision="REQUIRE_HUMAN_APPROVAL",
                     approval=approval, grant=FOLLOW if "AUTHORIZED" in path else None)  # fmt: skip

    assert _report(engine, tenant.tenant_id) == _only(d=[_d_row(tenant, added)])


@pytest.mark.parametrize(
    "path",
    [("APPROVED", "DENIED"), ("APPROVED", "AUTHORIZED", "DENIED"), ("APPROVED", "CANCELLED")],
)
def test_an_approved_request_ended_by_the_boundary_is_not_an_approval_discrepancy(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection, path: tuple[str, ...]
) -> None:
    """ADR-127: boundary re-evaluation may end an approved request DENIED or CANCELLED; (d)
    would report the first case, (d') must not."""
    with migrator.transaction():
        _add(migrator, tenant, path, decision="REQUIRE_HUMAN_APPROVAL", approval=HUMAN,
             grant=FOLLOW if "AUTHORIZED" in path else None)  # fmt: skip

    assert _report(engine, tenant.tenant_id) == _only()


# ---- query (e): request vs grant vs execution vs reservation ---------------------------------


@pytest.mark.parametrize(
    ("path", "grant", "execution"),
    [
        # (1) AUTHORIZED: grant must be ISSUED, no execution.
        (("AUTHORIZED",), None, None),
        (("AUTHORIZED",), "CLAIMED", None),
        (("AUTHORIZED",), "REVOKED", None),
        (("AUTHORIZED",), "CLAIMED", "PENDING"),
        # (2) EXECUTING: grant CLAIMED, execution PENDING or RECONCILIATION_REQUIRED.
        (("AUTHORIZED", "EXECUTING"), "ISSUED", None),
        (("AUTHORIZED", "EXECUTING"), "CONSUMED", "PENDING"),
        (("AUTHORIZED", "EXECUTING"), FOLLOW, None),
        (("AUTHORIZED", "EXECUTING"), FOLLOW, "SUCCEEDED"),
        (("AUTHORIZED", "EXECUTING"), FOLLOW, "FAILED"),
        # (3) SUCCEEDED: grant CONSUMED, execution SUCCEEDED (reservation COMMITTED).
        (("AUTHORIZED", "EXECUTING", "SUCCEEDED"), "CLAIMED", FOLLOW),
        (("AUTHORIZED", "EXECUTING", "SUCCEEDED"), FOLLOW, "FAILED"),
        (("AUTHORIZED", "EXECUTING", "SUCCEEDED"), FOLLOW, "PENDING"),
        (("AUTHORIZED", "EXECUTING", "SUCCEEDED"), FOLLOW, None),
        # (4) FAILED: grant CONSUMED, execution FAILED (reservation RELEASED).
        (("AUTHORIZED", "EXECUTING", "FAILED"), "CLAIMED", FOLLOW),
        (("AUTHORIZED", "EXECUTING", "FAILED"), FOLLOW, "SUCCEEDED"),
        (("AUTHORIZED", "EXECUTING", "FAILED"), FOLLOW, "RECONCILIATION_REQUIRED"),
        # (5) A REVOKED grant only under DENIED or CANCELLED.
        (("AUTHORIZED", "EXPIRED"), "REVOKED", None),
        # (6) An EXPIRED grant only under EXPIRED.
        (("AUTHORIZED", "CANCELLED"), "EXPIRED", None),
        (("AUTHORIZED", "DENIED"), "EXPIRED", None),
        # (7) No grant before AUTHORIZED: test_a_grant_before_authorization_is_reported.
        # (8) No grant under EXECUTING, SUCCEEDED or FAILED.
        (("AUTHORIZED", "EXECUTING"), None, None),
        (("AUTHORIZED", "EXECUTING", "SUCCEEDED"), None, None),
        (("AUTHORIZED", "EXECUTING", "FAILED"), None, None),
        # (9) An execution only under a CLAIMED or CONSUMED grant.
        (("AUTHORIZED", "CANCELLED"), FOLLOW, "PENDING"),
        (("AUTHORIZED", "DENIED"), FOLLOW, "FAILED"),
    ],
)
def test_a_request_whose_grant_or_execution_disagrees_is_reported(
    engine: sa.Engine,
    tenant: Tenant,
    migrator: psycopg.Connection,
    path: tuple[str, ...],
    grant: str | None,
    execution: str | None,
) -> None:
    created_at = EARLIER if path and path[-1] == "EXPIRED" else NOW
    with migrator.transaction():
        added = _add(migrator, tenant, path, created_at=created_at, grant=grant,
                     execution=execution)  # fmt: skip

    for now in (CLOCK, NOW + timedelta(days=1)):
        assert _report(engine, tenant.tenant_id, now) == _only(e=[_e_row(tenant, added)]), now


@pytest.mark.parametrize(
    ("decision", "path", "approval"),
    [
        ("AUTHORIZE", (), None),  # born APPROVED
        ("REQUIRE_HUMAN_APPROVAL", (), None),  # still PENDING_APPROVAL
        ("REQUIRE_HUMAN_APPROVAL", ("APPROVED",), HUMAN),
    ],
)
def test_a_grant_before_authorization_is_reported(
    engine: sa.Engine,
    tenant: Tenant,
    migrator: psycopg.Connection,
    decision: str,
    path: tuple[str, ...],
    approval: tuple[str, str] | None,
) -> None:
    """Clause (7)."""
    with migrator.transaction():
        added = _add(migrator, tenant, path, decision=decision, approval=approval,
                     grant="ISSUED")  # fmt: skip

    assert _report(engine, tenant.tenant_id) == _only(e=[_e_row(tenant, added)])


def test_a_failed_request_whose_reservation_is_not_released_is_reported(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection
) -> None:
    """Clause (4)'s reservation half; EXPIRED is the one non-RELEASED hold (c') accepts there."""
    with migrator.transaction():
        added = _add(migrator, tenant, ("AUTHORIZED", "EXECUTING", "FAILED"),
                     reservation="EXPIRED")  # fmt: skip

    assert _report(engine, tenant.tenant_id) == _only(e=[_e_row(tenant, added)])


@pytest.mark.parametrize("path", [("AUTHORIZED",), ("AUTHORIZED", "EXECUTING", "SUCCEEDED")])
def test_a_grant_that_outlives_its_request_is_reported(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection, path: tuple[str, ...]
) -> None:
    """Clause (10), GR-6."""
    with migrator.transaction():
        added = _add(migrator, tenant, path,
                     grant_expires_at=DEADLINE + timedelta(microseconds=1))  # fmt: skip
        at_deadline = _add(migrator, tenant, path, grant_expires_at=DEADLINE)

    assert at_deadline.grant_expires_at == at_deadline.expires_at
    assert _report(engine, tenant.tenant_id) == _only(e=[_e_row(tenant, added)])


def test_reconciliation_required_is_consistent_for_e_and_listed_by_f(
    engine: sa.Engine, tenant: Tenant, migrator: psycopg.Connection
) -> None:
    with migrator.transaction():
        added = _add(migrator, tenant, ("AUTHORIZED", "EXECUTING"),
                     execution="RECONCILIATION_REQUIRED")  # fmt: skip
    assert added.execution_id is not None
    recorded = NOW + SETTLED_AFTER
    row = ExecutionNeedingAttention(
        tenant_id=tenant.tenant_id,
        execution_id=added.execution_id,
        status="RECONCILIATION_REQUIRED",
        attempt_count=1,
        last_error_code="TIMEOUT",
        next_attempt_at=recorded,
    )

    # The fixture's own PENDING execution (_add_m5_states) is listed once overdue past STALE.
    due = NOW + CLAIMED_AFTER
    baseline = ExecutionNeedingAttention(
        tenant_id=tenant.tenant_id,
        execution_id=_pending_execution(engine, tenant),
        status="PENDING",
        attempt_count=0,
        last_error_code=None,
        next_attempt_at=due,
    )

    assert _report(engine, tenant.tenant_id) == _only()
    # Whatever the clock: it waits for a human, not for a worker.
    for now in (recorded, recorded + STALE, NOW + timedelta(days=1)):
        expected = [row, baseline] if now - due > STALE else [row]
        expected.sort(key=lambda listed: listed.execution_id)
        assert _attention(engine, tenant.tenant_id, now) == expected, now


def test_a_pending_execution_is_listed_by_f_only_once_overdue_by_more_than_stale(
    engine: sa.Engine, tenant: Tenant
) -> None:
    due = NOW + CLAIMED_AFTER
    row = ExecutionNeedingAttention(
        tenant_id=tenant.tenant_id,
        execution_id=_pending_execution(engine, tenant),
        status="PENDING",
        attempt_count=0,
        last_error_code=None,
        next_attempt_at=due,
    )

    assert _attention(engine, tenant.tenant_id, due) == []
    assert _attention(engine, tenant.tenant_id, due + STALE) == []
    assert _attention(engine, tenant.tenant_id, due + STALE + timedelta(microseconds=1)) == [row]


# ---- tenant scoping and arguments ------------------------------------------------------------


def test_every_m5_query_reports_only_the_scoped_tenant(
    engine: sa.Engine, tenant: Tenant, other_tenant: Tenant, migrator: psycopg.Connection
) -> None:
    with migrator.transaction():
        held = _add(migrator, tenant, ("AUTHORIZED", "CANCELLED"), reservation="HELD")
        unapproved = _add(migrator, tenant, ("APPROVED", "AUTHORIZED"),
                          decision="REQUIRE_HUMAN_APPROVAL")  # fmt: skip
        claimed = _add(migrator, tenant, ("AUTHORIZED",), grant="CLAIMED")
        stuck = _add(migrator, tenant, ("AUTHORIZED", "EXECUTING"),
                     execution="RECONCILIATION_REQUIRED")  # fmt: skip
    c_row, d_row, e_row = _c_row(tenant, held), _d_row(tenant, unapproved), _e_row(tenant, claimed)

    assert _report(engine, tenant.tenant_id) == _only(c=[c_row], d=[d_row], e=[e_row])
    assert _report(engine, other_tenant.tenant_id) == _only()
    assert [r.execution_id for r in _attention(engine, tenant.tenant_id, CLOCK)] == sorted(
        [stuck.execution_id, _pending_execution(engine, tenant)], key=str
    )
    assert _attention(engine, other_tenant.tenant_id, NOW) == []
    # Unscoped: other modules' tenants may share the database, so only membership is exact.
    everyone = _report(engine, None)
    assert c_row in everyone["c"]
    assert d_row in everyone["d"]
    assert e_row in everyone["e"]
    reported = everyone["c"] + everyone["d"] + everyone["e"]
    assert all(row.tenant_id != other_tenant.tenant_id for row in reported)
    assert stuck.execution_id in [r.execution_id for r in _attention(engine, None, NOW)]


def _pending_execution(engine: sa.Engine, tenant: Tenant) -> uuid.UUID:
    with engine.connect() as connection:
        found: uuid.UUID = connection.execute(
            sa.text(
                "SELECT id FROM agentpay.execution_attempts"
                " WHERE tenant_id = :tenant_id AND status = 'PENDING'"
            ),
            {"tenant_id": tenant.tenant_id},
        ).scalar_one()
    return found


def test_the_m5_clocks_must_be_timezone_aware_and_stale_not_negative(engine: sa.Engine) -> None:
    naive = datetime(2026, 12, 18, 9, 0)
    with engine.connect() as connection:
        with pytest.raises(ValueError, match="timezone-aware"):
            request_reservation_discrepancies_m5(connection, now=naive)
        with pytest.raises(ValueError, match="timezone-aware"):
            executions_needing_attention(connection, now=naive, stale=STALE)
        with pytest.raises(ValueError, match="stale"):
            executions_needing_attention(connection, now=NOW, stale=-STALE)
