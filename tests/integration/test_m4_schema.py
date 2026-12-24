"""The M4 schema (DATA_MODEL §18.3-§18.5; revision 69a91957fb9a) enforced by PostgreSQL.

Task M4-03: every new or replaced CHECK, UNIQUE and foreign key rejects a violating row by its
constraint name and accepts a valid one: ``approvals`` (ADR-105), the ``purchase_requests``
deadline and the permanent decision/status rule (ADR-107), the human principal on
``idempotency_records`` (ADR-106) and the membership key. The ``purchase_requests_forbid_reopen``
trigger refuses a request born in any status but ``DENIED``, ``PENDING_APPROVAL`` or
``APPROVED``, every update of a terminal request and every update that is not one of the four
M4 transitions, for ``agentpay_app`` and for the table owner. The application role has exactly
the §18.5 privileges. The revision's upgrade, backfill and downgrade are in
``test_m4_migration.py``.

Every test that writes runs inside a transaction that is rolled back. Each expected violation
runs in its own savepoint and is identified by the constraint name PostgreSQL reports (the
trigger reports its own names through ``RAISE ... CONSTRAINT``). PostgreSQL runs the BEFORE
trigger first, then a row's CHECKs in alphabetical order of name, then foreign keys in creation
order, so each violating row breaks only the rule under test, or breaks it first.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TTL = timedelta(hours=1)
TICK = timedelta(microseconds=1)
# Not NFC: a decomposed e-acute.
NFD_TEXT = "Cafe" + chr(0x0301)
TERMINAL_M4 = ("DENIED", "EXPIRED")
# Rows only M5 can produce; the M4 trigger already treats them as terminal (ADR-107 (5)).
TERMINAL_M5 = ("SUCCEEDED", "FAILED", "CANCELLED")

Row = dict[str, Any]


# ---- helpers ---------------------------------------------------------------------------------


def _id() -> uuid.UUID:
    return uuid.uuid4()


def _unique(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _literal(text: str) -> sql.SQL:
    """An SQL fragment used verbatim as a column value (array bounds psycopg cannot express)."""
    return sql.SQL(text)


def _insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    columns = list(row)
    values = [row[c] if isinstance(row[c], sql.Composable) else sql.Placeholder(c) for c in columns]
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(values),
        ),
        {c: v for c, v in row.items() if not isinstance(v, sql.Composable)},
    )


def _rejected(
    conn: psycopg.Connection,
    statement: str | sql.Composed,
    params: Any,
    constraint: str,
    error: type[psycopg.Error] = errors.CheckViolation,
) -> None:
    with pytest.raises(error) as caught, conn.transaction():
        conn.execute(statement, params)
    assert caught.value.diag.constraint_name == constraint


def _insert_rejected(
    conn: psycopg.Connection,
    table: str,
    row: Mapping[str, Any],
    constraint: str,
    error: type[psycopg.Error] = errors.CheckViolation,
) -> None:
    with pytest.raises(error) as caught, conn.transaction():
        _insert(conn, table, row)
    assert caught.value.diag.constraint_name == constraint


def _deferred_rejected(
    conn: psycopg.Connection, table: str, row: Mapping[str, Any], constraint: str
) -> None:
    # The insert itself passes; the deferred check fires when the constraint turns immediate,
    # exactly as it would at COMMIT.
    with pytest.raises(errors.ForeignKeyViolation) as caught, conn.transaction():
        _insert(conn, table, row)
        conn.execute(
            sql.SQL("SET CONSTRAINTS {} IMMEDIATE").format(sql.Identifier(SCHEMA, constraint))
        )
    assert caught.value.diag.constraint_name == constraint


def _denied(conn: psycopg.Connection, statement: str | sql.Composed, params: Any = None) -> None:
    with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
        conn.execute(statement, params)


def _table(name: str) -> sql.Identifier:
    return sql.Identifier(SCHEMA, name)


# ---- valid rows ------------------------------------------------------------------------------


@dataclass
class World:
    """Tenant ``tenant_id`` with agents ``agent_id`` (INR policy version ``version_id``) and
    ``other_agent_id`` (its own version ``other_version_id``); approvers ``approver_id`` and
    ``second_approver_id``; a request ``pending_id`` with no approval yet; a request
    ``decided_id`` with approval ``approval_id`` by ``approver_id`` and its committed human
    idempotency record ``record_id``. A second tenant ``foreign_tenant_id`` with agent
    ``foreign_agent_id`` and member ``foreign_approver_id``, and a human ``outsider_id`` with
    no membership."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    other_agent_id: uuid.UUID
    version_id: uuid.UUID
    other_version_id: uuid.UUID
    approver_id: uuid.UUID
    second_approver_id: uuid.UUID
    foreign_tenant_id: uuid.UUID
    foreign_agent_id: uuid.UUID
    foreign_approver_id: uuid.UUID
    outsider_id: uuid.UUID
    pending_id: uuid.UUID
    decided_id: uuid.UUID
    approval_id: uuid.UUID
    record_id: uuid.UUID

    def purchase(self, **overrides: Any) -> Row:
        """A pending request of ``agent_id`` with its deadline (or none, for a DENY)."""
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "merchant_id": "acme", "amount_minor": 30_000, "currency": "INR",
                    "purpose": "Buy a cloud credit pack", "description": None,
                    "status": "PENDING_APPROVAL", "decision": "REQUIRE_HUMAN_APPROVAL",
                    "reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
                    "policy_version_id": self.version_id,
                    "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x03" * 32,
                    "created_at": NOW, "updated_at": NOW}  # fmt: skip
        row |= overrides
        if "expires_at" not in overrides:
            row["expires_at"] = None if row["decision"] == "DENY" else row["created_at"] + TTL
        return row

    def authorized(self, **overrides: Any) -> Row:
        return self.purchase(status="APPROVED", decision="AUTHORIZE",
                             reason_codes=["WITHIN_POLICY"], **overrides)  # fmt: skip

    def denied(self, **overrides: Any) -> Row:
        return self.purchase(status="DENIED", decision="DENY", reason_codes=["MERCHANT_BLOCKED"],
                             **overrides)  # fmt: skip

    def add(self, row: Row) -> uuid.UUID:
        _insert(self.conn, "purchase_requests", row)
        identifier: uuid.UUID = row["id"]
        return identifier

    def approval(self, **overrides: Any) -> Row:
        """An approve that ended APPROVED under an unchanged policy, on ``pending_id``."""
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "purchase_request_id": self.pending_id, "approver_id": self.approver_id,
                    "action": "APPROVE", "outcome": "APPROVED", "note": None,
                    "revalidation_decision": "REQUIRE_HUMAN_APPROVAL",
                    "revalidation_reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
                    "revalidation_policy_version_id": self.version_id,
                    "decided_at": NOW + timedelta(minutes=5)}  # fmt: skip
        return row | overrides

    def denial(self, **overrides: Any) -> Row:
        """A human DENY: no revalidation."""
        return self.approval(action="DENY", outcome="DENIED", revalidation_decision=None,
                             revalidation_reason_codes=None,
                             revalidation_policy_version_id=None, **overrides)  # fmt: skip

    def revalidation_denied(self, *codes: str, **overrides: Any) -> Row:
        """An approve whose re-evaluation decided DENY with ``codes``."""
        return self.approval(outcome="DENIED", revalidation_decision="DENY",
                             revalidation_reason_codes=list(codes), **overrides)  # fmt: skip

    def record(self, **overrides: Any) -> Row:
        """A committed human ``approval.approve`` record for ``approval_id``."""
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": None,
                    "human_principal_id": self.approver_id, "operation": "approval.approve",
                    "idempotency_key": _unique("key"), "request_hash": b"\x04" * 32,
                    "resource_id": self.approval_id, "response_status": 200,
                    "response_body": b'{"request_id":"x"}', "created_at": NOW,
                    "expires_at": NOW + timedelta(hours=24)}  # fmt: skip
        return row | overrides

    def agent_record(self, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "human_principal_id": None, "operation": "purchase_request.create",
                    "idempotency_key": _unique("key"), "request_hash": b"\x04" * 32,
                    "resource_id": self.pending_id, "response_status": 201,
                    "response_body": b'{"request_id":"x"}', "created_at": NOW,
                    "expires_at": NOW + timedelta(hours=24)}  # fmt: skip
        return row | overrides

    def row(self, table: str, **overrides: Any) -> Row:
        if table == "approvals":
            return self.approval(**overrides)
        if table == "idempotency_records":
            return self.record(**overrides)
        return self.purchase(**overrides)


def _human(conn: psycopg.Connection, tenant_id: uuid.UUID | None) -> uuid.UUID:
    principal_id = _id()
    _insert(conn, "human_principals", {"id": principal_id,
                                       "issuer": "https://issuer.example.test",
                                       "subject": _unique("human"), "created_at": NOW,
                                       "updated_at": NOW})  # fmt: skip
    if tenant_id is not None:
        _insert(conn, "tenant_memberships", {"id": _id(), "tenant_id": tenant_id,
                                             "human_principal_id": principal_id,
                                             "tenant_admin": False, "approver": True,
                                             "created_at": NOW,
                                             "updated_at": NOW})  # fmt: skip
    return principal_id


def _tenant(conn: psycopg.Connection) -> uuid.UUID:
    tenant_id = _id()
    _insert(conn, "tenants", {"id": tenant_id, "name": _unique("tenant"), "status": "ACTIVE",
                              "created_at": NOW})  # fmt: skip
    return tenant_id


def _agent(conn: psycopg.Connection, tenant_id: uuid.UUID) -> uuid.UUID:
    agent_id = _id()
    _insert(conn, "agents", {"id": agent_id, "tenant_id": tenant_id, "name": _unique("agent"),
                             "status": "ACTIVE", "created_at": NOW, "updated_at": NOW,
                             "revoked_at": None})  # fmt: skip
    return agent_id


def _policy(
    conn: psycopg.Connection, tenant_id: uuid.UUID, agent_id: uuid.UUID, admin_id: uuid.UUID
) -> uuid.UUID:
    policy_id, version_id = _id(), _id()
    _insert(conn, "spending_policies", {"id": policy_id, "tenant_id": tenant_id,
                                        "agent_id": agent_id, "current_version": 1,
                                        "created_at": NOW, "updated_at": NOW})  # fmt: skip
    _insert(conn, "policy_versions", {"id": version_id, "tenant_id": tenant_id,
                                      "agent_id": agent_id, "policy_id": policy_id,
                                      "version": 1, "allowed_merchants": ["acme"],
                                      "blocked_merchants": [], "valid_until": None,
                                      "content_hash": b"\x02" * 32, "created_by": admin_id,
                                      "effective_at": NOW, "created_at": NOW})  # fmt: skip
    _insert(conn, "policy_limits", {"tenant_id": tenant_id, "policy_version_id": version_id,
                                    "currency": "INR", "per_transaction_max_minor": 50_000,
                                    "approval_threshold_minor": 20_000,
                                    "daily_limit_minor": 100_000})  # fmt: skip
    return version_id


def _build_world(conn: psycopg.Connection) -> World:
    tenant_id = _tenant(conn)
    agent_id, other_agent_id = _agent(conn, tenant_id), _agent(conn, tenant_id)
    approver_id = _human(conn, tenant_id)
    foreign_tenant_id = _tenant(conn)
    w = World(conn=conn, tenant_id=tenant_id, agent_id=agent_id, other_agent_id=other_agent_id,
              version_id=_policy(conn, tenant_id, agent_id, approver_id),
              other_version_id=_policy(conn, tenant_id, other_agent_id, approver_id),
              approver_id=approver_id, second_approver_id=_human(conn, tenant_id),
              foreign_tenant_id=foreign_tenant_id,
              foreign_agent_id=_agent(conn, foreign_tenant_id),
              foreign_approver_id=_human(conn, foreign_tenant_id),
              outsider_id=_human(conn, None), pending_id=_id(), decided_id=_id(),
              approval_id=_id(), record_id=_id())  # fmt: skip
    w.add(w.purchase(id=w.pending_id))
    w.add(w.purchase(id=w.decided_id))
    # Claim first, approval later: the deferred FK allows it (DATA_MODEL §18.8).
    _insert(conn, "idempotency_records", w.record(id=w.record_id))
    _insert(conn, "approvals", w.approval(id=w.approval_id, purchase_request_id=w.decided_id))
    conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
    conn.execute("SET CONSTRAINTS ALL DEFERRED")
    return w


@pytest.fixture
def world(app: psycopg.Connection) -> Iterator[World]:
    """The valid rows, inserted as ``agentpay_app``; rolled back afterwards."""
    with app.transaction(force_rollback=True):
        yield _build_world(app)


@pytest.fixture
def owner_world(migrator: psycopg.Connection) -> Iterator[World]:
    """The same rows, inserted by the table owner; rolled back afterwards."""
    with migrator.transaction(force_rollback=True):
        yield _build_world(migrator)


# ---- valid rows are accepted -----------------------------------------------------------------


def _accepted_approvals(w: World) -> list[Row]:
    return [
        w.approval(),
        w.approval(revalidation_decision="AUTHORIZE", revalidation_reason_codes=["WITHIN_POLICY"]),
        w.denial(),
        w.denial(note="Not budgeted this quarter"),
        w.approval(note="x" * 500),
        w.approval(note="Café réservation"),
        w.revalidation_denied("AGENT_REVOKED"),
        w.revalidation_denied("AGENT_SUSPENDED", "MERCHANT_BLOCKED"),
        w.revalidation_denied("DAILY_LIMIT_EXCEEDED"),
        w.revalidation_denied("POLICY_NOT_CONFIGURED", revalidation_policy_version_id=None),
        # The bound: one more than purchase_requests_reason_codes_valid's 8.
        w.revalidation_denied(*["MERCHANT_BLOCKED"] * 9),
    ]


def test_every_valid_approval_shape_is_accepted(world: World) -> None:
    rows = _accepted_approvals(world)
    for row in rows:
        purchase_id = world.add(world.purchase())
        _insert(world.conn, "approvals", row | {"purchase_request_id": purchase_id})
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
    stored = world.conn.execute(
        "SELECT count(*) FROM agentpay.approvals WHERE tenant_id = %s", (world.tenant_id,)
    ).fetchone()
    assert stored == (len(rows) + 1,)  # and the world's own approval


def test_valid_purchase_rows_with_and_without_a_deadline_are_accepted(world: World) -> None:
    world.add(world.authorized())
    world.add(world.denied())
    # AP-7 boundary: a backfilled M2 request is due at its creation instant.
    world.add(world.purchase(expires_at=NOW))
    world.add(world.authorized(expires_at=NOW))
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_human_and_agent_records_live_side_by_side(world: World) -> None:
    key = _unique("same-key")
    # The same key in every scope: agent create, human approve, human deny, another human.
    _insert(world.conn, "idempotency_records", world.agent_record(idempotency_key=key))
    _insert(world.conn, "idempotency_records", world.record(idempotency_key=key))
    deny_id = _id()
    _insert(world.conn, "approvals", world.denial(id=deny_id))
    deny_record = world.record(idempotency_key=key, operation="approval.deny", resource_id=deny_id)
    _insert(world.conn, "idempotency_records", deny_record)
    second_id = _id()
    second_purchase = world.add(world.purchase())
    second = world.approval(
        id=second_id, purchase_request_id=second_purchase, approver_id=world.second_approver_id
    )
    _insert(world.conn, "approvals", second)
    _insert(world.conn, "idempotency_records",
            world.record(idempotency_key=key, human_principal_id=world.second_approver_id,
                         resource_id=second_id))  # fmt: skip
    # In flight: no response yet (only inside the claiming transaction).
    _insert(world.conn, "idempotency_records",
            world.record(response_status=None, response_body=None))  # fmt: skip
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


# ---- CHECK constraints -----------------------------------------------------------------------

CHECK_CASES: list[tuple[str, str, dict[str, Any]]] = [
    # approvals (ADR-105)
    ("approvals", "approvals_action_valid", {"action": "approve"}),
    ("approvals", "approvals_action_valid", {"action": "EXPIRE"}),
    ("approvals", "approvals_outcome_valid", {"outcome": "EXPIRED"}),
    ("approvals", "approvals_outcome_valid", {"outcome": "approved"}),
    # AP-4: a DENY always ends DENIED.
    (
        "approvals",
        "approvals_deny_outcome",
        {
            "action": "DENY",
            "outcome": "APPROVED",
            "revalidation_decision": None,
            "revalidation_reason_codes": None,
            "revalidation_policy_version_id": None,
        },
    ),
    ("approvals", "approvals_decided_at_finite", {"decided_at": "infinity"}),
    ("approvals", "approvals_decided_at_finite", {"decided_at": "-infinity"}),
    ("approvals", "approvals_note_valid", {"note": ""}),
    ("approvals", "approvals_note_valid", {"note": "x" * 501}),
    ("approvals", "approvals_note_valid", {"note": " leading"}),
    ("approvals", "approvals_note_valid", {"note": "trailing\n"}),
    ("approvals", "approvals_note_valid", {"note": "bell\x07inside"}),
    ("approvals", "approvals_note_valid", {"note": NFD_TEXT}),
    ("approvals", "approvals_note_valid", {"note": "see agp_1234"}),
    ("approvals", "approvals_note_valid", {"note": "AGP_"}),
    # AP-4, AP-5: the outcome is DENIED exactly when the re-evaluation decided DENY.
    (
        "approvals",
        "approvals_outcome_matches_revalidation",
        {"outcome": "DENIED"},
    ),
    (
        "approvals",
        "approvals_outcome_matches_revalidation",
        {"revalidation_decision": "DENY", "revalidation_reason_codes": ["MERCHANT_BLOCKED"]},
    ),
    (
        "approvals",
        "approvals_outcome_matches_revalidation",
        {"revalidation_decision": "DENY", "revalidation_reason_codes": ["DAILY_LIMIT_EXCEEDED"]},
    ),
    # AP-4: revalidation present exactly for APPROVE.
    ("approvals", "approvals_revalidation_presence", {"revalidation_decision": None}),
    ("approvals", "approvals_revalidation_presence", {"revalidation_reason_codes": None}),
    (
        "approvals",
        "approvals_revalidation_presence",
        {
            "revalidation_decision": None,
            "revalidation_reason_codes": None,
            "revalidation_policy_version_id": None,
        },
    ),
    (
        "approvals",
        "approvals_revalidation_presence",
        {
            "action": "DENY",
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": ["MERCHANT_BLOCKED"],
        },
    ),
    (
        "approvals",
        "approvals_revalidation_presence",
        {
            "action": "DENY",
            "outcome": "DENIED",
            "revalidation_decision": None,
            "revalidation_reason_codes": None,
        },
    ),
    # NULL version exactly with POLICY_NOT_CONFIGURED.
    ("approvals", "approvals_revalidation_presence", {"revalidation_policy_version_id": None}),
    (
        "approvals",
        "approvals_revalidation_presence",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": ["POLICY_NOT_CONFIGURED"],
        },
    ),
    ("approvals", "approvals_revalidation_decision_valid", {"revalidation_decision": "ALLOW"}),
    (
        "approvals",
        "approvals_revalidation_decision_valid",
        {"revalidation_decision": "authorize"},
    ),
    # AP-5: decision and reasons agree, as on purchase_requests.
    (
        "approvals",
        "approvals_revalidation_decision_reasons",
        {"revalidation_decision": "AUTHORIZE"},
    ),
    (
        "approvals",
        "approvals_revalidation_decision_reasons",
        {"revalidation_reason_codes": ["WITHIN_POLICY"]},
    ),
    (
        "approvals",
        "approvals_revalidation_decision_reasons",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": ["MERCHANT_BLOCKED", "WITHIN_POLICY"],
        },
    ),
    (
        "approvals",
        "approvals_revalidation_decision_reasons",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        },
    ),
    # ADR-093: DAILY_LIMIT_EXCEEDED alone.
    (
        "approvals",
        "approvals_revalidation_daily_limit_alone",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": ["MERCHANT_BLOCKED", "DAILY_LIMIT_EXCEEDED"],
        },
    ),
    (
        "approvals",
        "approvals_revalidation_daily_limit_alone",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": ["DAILY_LIMIT_EXCEEDED", "AGENT_REVOKED"],
        },
    ),
    (
        "approvals",
        "approvals_revalidation_reason_codes_valid",
        {"outcome": "DENIED", "revalidation_decision": "DENY", "revalidation_reason_codes": []},
    ),
    (
        "approvals",
        "approvals_revalidation_reason_codes_valid",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": ["MERCHANT_BLOCKED"] * 10,
        },
    ),
    (
        "approvals",
        "approvals_revalidation_reason_codes_valid",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": ["AGENT_DELETED"],
        },
    ),
    (
        "approvals",
        "approvals_revalidation_reason_codes_valid",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": [None, "MERCHANT_BLOCKED"],
        },
    ),
    (
        "approvals",
        "approvals_revalidation_reason_codes_valid",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": [["MERCHANT_BLOCKED"]],
        },
    ),
    (
        "approvals",
        "approvals_revalidation_reason_codes_valid",
        {
            "outcome": "DENIED",
            "revalidation_decision": "DENY",
            "revalidation_reason_codes": _literal("'[0:0]={MERCHANT_BLOCKED}'::text[]"),
        },
    ),
    # purchase_requests_decision_status (ADR-107) is shadowed on insert by the trigger's
    # creation-pair rule (ADR-111): see test_the_decision_status_check_rejects_on_its_own.
    # AP-7.
    ("purchase_requests", "purchase_requests_expiry_presence", {"expires_at": None}),
    (
        "purchase_requests",
        "purchase_requests_expiry_presence",
        {
            "decision": "AUTHORIZE",
            "status": "APPROVED",
            "reason_codes": ["WITHIN_POLICY"],
            "expires_at": None,
        },
    ),
    (
        "purchase_requests",
        "purchase_requests_expiry_presence",
        {
            "decision": "DENY",
            "status": "DENIED",
            "reason_codes": ["MERCHANT_BLOCKED"],
            "expires_at": NOW + TTL,
        },
    ),
    ("purchase_requests", "purchase_requests_expiry_valid", {"expires_at": NOW - TICK}),
    ("purchase_requests", "purchase_requests_expiry_valid", {"expires_at": "infinity"}),
    ("purchase_requests", "purchase_requests_expiry_valid", {"expires_at": "-infinity"}),
    # AGENT_REVOKED is an approve-time code only (OQ-M4-9).
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        {
            "decision": "DENY",
            "status": "DENIED",
            "reason_codes": ["AGENT_REVOKED"],
            "expires_at": None,
        },
    ),
    # idempotency_records (ADR-106)
    ("idempotency_records", "idempotency_records_operation_valid", {"operation": "approval.undo"}),
    ("idempotency_records", "idempotency_records_operation_valid", {"operation": "approve"}),
    # AP-10: exactly one principal, and the operation says which.
    (
        "idempotency_records",
        "idempotency_records_principal_shape",
        {"agent_id": None, "human_principal_id": None},
    ),
    (
        "idempotency_records",
        "idempotency_records_principal_shape",
        {"agent_id": "AGENT"},
    ),
    (
        "idempotency_records",
        "idempotency_records_principal_shape",
        {"operation": "approval.deny", "agent_id": "AGENT", "human_principal_id": None},
    ),
    (
        "idempotency_records",
        "idempotency_records_principal_shape",
        {"operation": "purchase_request.create", "response_status": 201},
    ),
    (
        "idempotency_records",
        "idempotency_records_principal_shape",
        {"operation": "purchase_request.create", "agent_id": "AGENT", "response_status": 201},
    ),
    ("idempotency_records", "idempotency_records_response_status_valid", {"response_status": 201}),
    ("idempotency_records", "idempotency_records_response_status_valid", {"response_status": 204}),
    (
        "idempotency_records",
        "idempotency_records_response_status_valid",
        {"operation": "approval.deny", "response_status": 409},
    ),
]
# Exactly the M4 CHECKs on tables created earlier, new or replaced (purchase_requests_status_valid
# is shadowed by the trigger on insert; see test_the_status_list_rejects_on_its_own).
M4_CHECKS_ON_EARLIER_TABLES = {
    "purchase_requests_decision_status",
    "purchase_requests_expiry_presence",
    "purchase_requests_expiry_valid",
    "purchase_requests_expiry_not_early",
    "purchase_requests_status_valid",
    "idempotency_records_principal_shape",
    "idempotency_records_operation_valid",
    "idempotency_records_response_status_valid",
}


def _with_agent(world: World, overrides: dict[str, Any]) -> dict[str, Any]:
    # "AGENT" stands for the world's agent, which a module-level case cannot name.
    return {k: (world.agent_id if v == "AGENT" else v) for k, v in overrides.items()}


@pytest.mark.parametrize(
    ("table", "constraint", "overrides"),
    CHECK_CASES,
    ids=[f"{c}-{i}" for i, (_, c, _o) in enumerate(CHECK_CASES)],
)
def test_check_constraint_rejects_a_violating_row(
    world: World, table: str, constraint: str, overrides: dict[str, Any]
) -> None:
    _insert_rejected(world.conn, table, world.row(table, **_with_agent(world, overrides)),
                     constraint)  # fmt: skip


def test_a_request_is_never_expired_before_its_deadline(world: World) -> None:
    # AP-8. The transition itself is legal (PENDING_APPROVAL -> EXPIRED), so only the CHECK
    # refuses it.
    _rejected(
        world.conn,
        "UPDATE agentpay.purchase_requests SET status = 'EXPIRED', updated_at = %s WHERE id = %s",
        (NOW + TTL - TICK, world.pending_id),
        "purchase_requests_expiry_not_early",
    )
    expired = world.conn.execute(
        "UPDATE agentpay.purchase_requests SET status = 'EXPIRED', updated_at = %s WHERE id = %s",
        (NOW + TTL, world.pending_id),
    ).rowcount
    assert expired == 1


def test_every_updated_at_rule_holds_on_a_transition(world: World) -> None:
    _rejected(
        world.conn,
        "UPDATE agentpay.purchase_requests SET status = 'APPROVED', updated_at = %s WHERE id = %s",
        (NOW - TICK, world.pending_id),
        "purchase_requests_timestamps",
    )


def test_the_status_list_rejects_on_its_own(migrator: psycopg.Connection) -> None:
    # A status outside the list is refused first by the trigger (on insert) and by
    # purchase_requests_decision_status; prove the list itself, including that EXPIRED is in
    # it. (AUTHORIZED and the other M5 states joined it in 3ce4f2d51d45: test_m5_schema.py.)
    # The DDL is rolled back.
    with migrator.transaction(force_rollback=True):
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests"
            " DROP CONSTRAINT purchase_requests_decision_status,"
            " DISABLE TRIGGER purchase_requests_forbid_reopen"
        )
        w = _build_world(migrator)
        for status in ("REVOKED", "PENDING", "expired"):
            _insert_rejected(migrator, "purchase_requests", w.purchase(status=status),
                             "purchase_requests_status_valid")  # fmt: skip
        w.add(w.purchase(status="EXPIRED", updated_at=NOW + TTL))


# The reason codes each decision is stored with (purchase_requests_decision_reasons).
DECISION_REASONS = {
    "DENY": ["MERCHANT_BLOCKED"],
    "REQUIRE_HUMAN_APPROVAL": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    "AUTHORIZE": ["WITHIN_POLICY"],
}
CREATION_PAIRS = {
    ("DENY", "DENIED"),
    ("REQUIRE_HUMAN_APPROVAL", "PENDING_APPROVAL"),
    ("AUTHORIZE", "APPROVED"),
}


def _decided(w: World, decision: str, status: str) -> Row:
    return w.purchase(decision=decision, status=status, reason_codes=DECISION_REASONS[decision])


def test_the_decision_status_check_rejects_on_its_own(migrator: psycopg.Connection) -> None:
    # On insert the trigger refuses every pair but the three creation pairs first (ADR-111), and
    # on update it refuses any decision change; prove the CHECK itself with the trigger out of the
    # way: AUTHORIZE is never pending, DENY is only DENIED, and REQUIRE_HUMAN_APPROVAL may hold
    # a human outcome. (AUTHORIZE ended DENIED is legal from 3ce4f2d51d45, ADR-127: boundary
    # re-evaluation; test_m5_schema.py.) The DDL is rolled back.
    with migrator.transaction(force_rollback=True):
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests DISABLE TRIGGER purchase_requests_forbid_reopen"
        )
        w = _build_world(migrator)
        for decision, status in [
            ("AUTHORIZE", "PENDING_APPROVAL"),
            ("DENY", "PENDING_APPROVAL"),
            ("DENY", "APPROVED"),
        ]:
            _insert_rejected(migrator, "purchase_requests", _decided(w, decision, status),
                             "purchase_requests_decision_status")  # fmt: skip
        for status in ("APPROVED", "DENIED"):
            w.add(_decided(w, "REQUIRE_HUMAN_APPROVAL", status))
        migrator.execute("SET CONSTRAINTS ALL IMMEDIATE")


def _declared_checks(conn: psycopg.Connection, tables: list[str]) -> set[str]:
    return {
        str(r[0])
        for r in conn.execute(
            "SELECT k.conname FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_class c ON c.oid = k.conrelid"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = %s AND k.contype = 'c' AND c.relname = ANY(%s)",
            (SCHEMA, tables),
        )
    }


def test_every_m4_check_constraint_has_a_rejection_case(migrator: psycopg.Connection) -> None:
    cases = {constraint for _, constraint, _ in CHECK_CASES}
    assert _declared_checks(migrator, ["approvals"]) == {
        c for c in cases if c.startswith("approvals_")
    }
    # These have their own tests (an UPDATE, and the trigger out of the way).
    own_tests = {
        "purchase_requests_expiry_not_early",
        "purchase_requests_status_valid",
        "purchase_requests_decision_status",
    }
    assert M4_CHECKS_ON_EARLIER_TABLES - own_tests <= cases
    assert (
        _declared_checks(migrator, ["purchase_requests", "idempotency_records"])
        >= M4_CHECKS_ON_EARLIER_TABLES
    )
    # purchase_requests_decision_status_m2 is gone; the permanent rule replaced it (ADR-107).
    assert "purchase_requests_decision_status_m2" not in _declared_checks(
        migrator, ["purchase_requests"]
    )


def test_exactly_the_data_model_columns_of_approvals_are_nullable(
    migrator: psycopg.Connection,
) -> None:
    rows = migrator.execute(
        "SELECT a.attname, a.attnotnull, format_type(a.atttypid, a.atttypmod)"
        " FROM pg_catalog.pg_attribute a WHERE a.attrelid = 'agentpay.approvals'::regclass"
        " AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum"
    ).fetchall()
    assert rows == [
        ("id", True, "uuid"),
        ("tenant_id", True, "uuid"),
        ("agent_id", True, "uuid"),
        ("purchase_request_id", True, "uuid"),
        ("approver_id", True, "uuid"),
        ("action", True, "text"),
        ("outcome", True, "text"),
        ("note", False, "text"),
        ("revalidation_decision", False, "text"),
        ("revalidation_reason_codes", False, "text[]"),
        ("revalidation_policy_version_id", False, "uuid"),
        ("decided_at", True, "timestamp with time zone"),
    ]


def test_every_required_approvals_column_rejects_an_explicit_null(world: World) -> None:
    for column in ("id", "tenant_id", "agent_id", "purchase_request_id", "approver_id", "action",
                   "outcome", "decided_at"):  # fmt: skip
        with pytest.raises(errors.NotNullViolation) as caught, world.conn.transaction():
            _insert(world.conn, "approvals", world.approval(**{column: None}))
        assert caught.value.diag.column_name == column


# ---- unique constraints ----------------------------------------------------------------------


def test_one_approval_per_purchase_request(world: World) -> None:
    # AP-1, by either action and by any approver.
    for row in (
        world.approval(purchase_request_id=world.decided_id),
        world.denial(purchase_request_id=world.decided_id, approver_id=world.second_approver_id),
    ):
        _insert_rejected(world.conn, "approvals", row, "approvals_purchase_key",
                         errors.UniqueViolation)  # fmt: skip


def test_approvals_primary_key_rejects_a_duplicate_id(world: World) -> None:
    _insert_rejected(world.conn, "approvals", world.approval(id=world.approval_id),
                     "approvals_pkey", errors.UniqueViolation)  # fmt: skip


def test_the_approval_fk_target_key_is_unique_on_its_own(migrator: psycopg.Connection) -> None:
    # Any duplicate of (tenant_id, approver_id, id) also duplicates the primary key, which is
    # checked first; without it, the FK target key still refuses. The DDL is rolled back.
    with migrator.transaction(force_rollback=True):
        migrator.execute("ALTER TABLE agentpay.approvals DROP CONSTRAINT approvals_pkey")
        w = _build_world(migrator)
        _insert_rejected(migrator, "approvals", w.approval(id=w.approval_id),
                         "approvals_tenant_approver_id_key", errors.UniqueViolation)  # fmt: skip


def test_the_membership_fk_target_key_is_unique_on_its_own(migrator: psycopg.Connection) -> None:
    # tenant_memberships_one_tenant_per_human shadows it the same way. Rolled back.
    with migrator.transaction(force_rollback=True):
        migrator.execute(
            "ALTER TABLE agentpay.tenant_memberships"
            " DROP CONSTRAINT tenant_memberships_one_tenant_per_human"
        )
        w = _build_world(migrator)
        row = {"id": _id(), "tenant_id": w.tenant_id, "human_principal_id": w.approver_id,
               "tenant_admin": True, "approver": False, "created_at": NOW,
               "updated_at": NOW}  # fmt: skip
        _insert_rejected(migrator, "tenant_memberships", row,
                         "tenant_memberships_tenant_principal_key",
                         errors.UniqueViolation)  # fmt: skip
        # The same human in another tenant is what the key allows (and the M1 key refuses).
        _insert(
            migrator, "tenant_memberships", row | {"id": _id(), "tenant_id": w.foreign_tenant_id}
        )


def test_one_human_record_per_tenant_human_operation_and_key(world: World) -> None:
    # AP-10, API_SPEC §16.7.
    existing = world.conn.execute(
        "SELECT idempotency_key FROM agentpay.idempotency_records WHERE id = %s",
        (world.record_id,),
    ).fetchone()
    assert existing is not None
    _insert_rejected(world.conn, "idempotency_records",
                     world.record(idempotency_key=existing[0]),
                     "idempotency_records_human_scope_key", errors.UniqueViolation)  # fmt: skip


# ---- foreign keys ----------------------------------------------------------------------------

_POLICY_NOT_CONFIGURED_DENY = {
    "outcome": "DENIED",
    "revalidation_decision": "DENY",
    "revalidation_reason_codes": ["POLICY_NOT_CONFIGURED"],
    "revalidation_policy_version_id": None,
}
_VERSION_FKEY = "approvals_revalidation_policy_version_fkey"
FK_CASES: list[tuple[str, str, dict[str, Any]]] = [
    # AP-2: the approval's request is of its tenant and agent.
    ("approvals", "approvals_purchase_fkey", {"purchase_request_id": "NEW"}),
    (
        "approvals",
        "approvals_purchase_fkey",
        {"agent_id": "OTHER_AGENT", "revalidation_policy_version_id": "OTHER_VERSION"},
    ),
    (
        "approvals",
        "approvals_purchase_fkey",
        {
            "tenant_id": "FOREIGN_TENANT",
            "agent_id": "FOREIGN_AGENT",
            "approver_id": "FOREIGN_APPROVER",
            **_POLICY_NOT_CONFIGURED_DENY,
        },
    ),
    # AP-2: the approver is a member of that tenant.
    ("approvals", "approvals_approver_fkey", {"approver_id": "FOREIGN_APPROVER"}),
    ("approvals", "approvals_approver_fkey", {"approver_id": "OUTSIDER"}),
    ("approvals", "approvals_approver_fkey", {"approver_id": "NEW"}),
    # The re-evaluation's version belongs to the request's agent.
    ("approvals", _VERSION_FKEY, {"revalidation_policy_version_id": "NEW"}),
    ("approvals", _VERSION_FKEY, {"revalidation_policy_version_id": "OTHER_VERSION"}),
    # The record's human is a member of its tenant.
    (
        "idempotency_records",
        "idempotency_records_human_fkey",
        {"human_principal_id": "FOREIGN_APPROVER"},
    ),
    ("idempotency_records", "idempotency_records_human_fkey", {"human_principal_id": "OUTSIDER"}),
]


def _resolve(world: World, overrides: dict[str, Any]) -> dict[str, Any]:
    names = {
        "NEW": None,
        "OTHER_AGENT": world.other_agent_id,
        "OTHER_VERSION": world.other_version_id,
        "FOREIGN_TENANT": world.foreign_tenant_id,
        "FOREIGN_AGENT": world.foreign_agent_id,
        "FOREIGN_APPROVER": world.foreign_approver_id,
        "OUTSIDER": world.outsider_id,
    }
    return {
        k: (_id() if v == "NEW" else names[v]) if isinstance(v, str) and v in names else v
        for k, v in overrides.items()
    }


@pytest.mark.parametrize(
    ("table", "constraint", "overrides"),
    FK_CASES,
    ids=[f"{c}-{i}" for i, (_, c, _o) in enumerate(FK_CASES)],
)
def test_foreign_key_rejects_a_dangling_or_crossing_reference(
    world: World, table: str, constraint: str, overrides: dict[str, Any]
) -> None:
    # A fresh request, so approvals_purchase_key never interferes.
    base = {"purchase_request_id": world.add(world.purchase())} if table == "approvals" else {}
    row = world.row(table, **(base | _resolve(world, overrides)))
    _insert_rejected(world.conn, table, row, constraint, errors.ForeignKeyViolation)


def test_a_human_record_points_at_the_approval_its_human_recorded(world: World) -> None:
    # AP-10, deferred to COMMIT (claim first). A missing approval, another approver's approval
    # in the same tenant, and the right approval under another operation's scope key.
    _deferred_rejected(world.conn, "idempotency_records", world.record(resource_id=_id()),
                       "idempotency_records_approval_fkey")  # fmt: skip
    _deferred_rejected(world.conn, "idempotency_records",
                       world.record(human_principal_id=world.second_approver_id),
                       "idempotency_records_approval_fkey")  # fmt: skip
    # The claim may precede its approval inside one transaction.
    approval_id, purchase_id = _id(), world.add(world.purchase())
    _insert(world.conn, "idempotency_records", world.record(resource_id=approval_id))
    _insert(
        world.conn, "approvals", world.approval(id=approval_id, purchase_request_id=purchase_id)
    )
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_an_agent_record_still_needs_its_purchase(world: World) -> None:
    # The M2 path is unchanged: with agent_id set, the resource FK applies, the approval FK
    # (human_principal_id NULL, MATCH SIMPLE) does not.
    _deferred_rejected(world.conn, "idempotency_records", world.agent_record(resource_id=_id()),
                       "idempotency_records_resource_fkey")  # fmt: skip
    _insert(world.conn, "idempotency_records", world.agent_record())
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_foreign_keys_added_by_m4_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT k.conname, pg_get_constraintdef(k.oid) FROM pg_catalog.pg_constraint k"
        " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace"
        " WHERE n.nspname = %s AND k.contype = 'f' AND (k.conrelid = 'agentpay.approvals'::regclass"
        " OR k.conname IN ('idempotency_records_human_fkey', 'idempotency_records_approval_fkey'))"
        " ORDER BY 1",
        (SCHEMA,),
    ).fetchall()
    assert rows == [
        (
            "approvals_approver_fkey",
            "FOREIGN KEY (tenant_id, approver_id) REFERENCES"
            " agentpay.tenant_memberships(tenant_id, human_principal_id) ON DELETE RESTRICT",
        ),
        (
            "approvals_purchase_fkey",
            "FOREIGN KEY (tenant_id, agent_id, purchase_request_id) REFERENCES"
            " agentpay.purchase_requests(tenant_id, agent_id, id) ON DELETE RESTRICT",
        ),
        (
            "approvals_revalidation_policy_version_fkey",
            "FOREIGN KEY (tenant_id, agent_id, revalidation_policy_version_id) REFERENCES"
            " agentpay.policy_versions(tenant_id, agent_id, id) ON DELETE RESTRICT",
        ),
        (
            "idempotency_records_approval_fkey",
            "FOREIGN KEY (tenant_id, human_principal_id, resource_id) REFERENCES"
            " agentpay.approvals(tenant_id, approver_id, id) ON DELETE RESTRICT"
            " DEFERRABLE INITIALLY DEFERRED",
        ),
        (
            "idempotency_records_human_fkey",
            "FOREIGN KEY (tenant_id, human_principal_id) REFERENCES"
            " agentpay.tenant_memberships(tenant_id, human_principal_id) ON DELETE RESTRICT",
        ),
    ]


def test_the_m4_indexes_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT indexname, indexdef FROM pg_catalog.pg_indexes WHERE schemaname = %s"
        " AND (tablename = 'approvals' OR indexname IN ('purchase_requests_pending_queue_idx',"
        " 'purchase_requests_open_expiry_idx', 'idempotency_records_human_scope_key',"
        " 'tenant_memberships_tenant_principal_key')) ORDER BY 1",
        (SCHEMA,),
    ).fetchall()
    assert rows == [
        ("approvals_pkey", "CREATE UNIQUE INDEX approvals_pkey ON agentpay.approvals USING btree"
         " (id)"),
        ("approvals_purchase_key", "CREATE UNIQUE INDEX approvals_purchase_key ON"
         " agentpay.approvals USING btree (purchase_request_id)"),
        ("approvals_tenant_approver_id_key", "CREATE UNIQUE INDEX"
         " approvals_tenant_approver_id_key ON agentpay.approvals USING btree"
         " (tenant_id, approver_id, id)"),
        ("idempotency_records_human_scope_key", "CREATE UNIQUE INDEX"
         " idempotency_records_human_scope_key ON agentpay.idempotency_records USING btree"
         " (tenant_id, human_principal_id, operation, idempotency_key)"),
        # AUTHORIZED added when 3ce4f2d51d45 re-created it (ADR-128).
        ("purchase_requests_open_expiry_idx", "CREATE INDEX purchase_requests_open_expiry_idx ON"
         " agentpay.purchase_requests USING btree (expires_at, id) WHERE (status = ANY"
         " (ARRAY['PENDING_APPROVAL'::text, 'APPROVED'::text, 'AUTHORIZED'::text]))"),
        ("purchase_requests_pending_queue_idx", "CREATE INDEX purchase_requests_pending_queue_idx"
         " ON agentpay.purchase_requests USING btree (tenant_id, expires_at, id) WHERE"
         " (status = 'PENDING_APPROVAL'::text)"),
        ("tenant_memberships_tenant_principal_key", "CREATE UNIQUE INDEX"
         " tenant_memberships_tenant_principal_key ON agentpay.tenant_memberships USING btree"
         " (tenant_id, human_principal_id)"),
    ]  # fmt: skip


# ---- the purchase-request trigger (AP-6, ADR-107) --------------------------------------------


def _update(w: World, request_id: uuid.UUID, assignment: str, params: tuple[Any, ...] = ()) -> int:
    return w.conn.execute(
        # Only test-authored literals are interpolated; values travel as parameters.
        "UPDATE agentpay.purchase_requests SET " + assignment + " WHERE id = %s",  # noqa: S608
        (*params, request_id),
    ).rowcount


def _refused(
    w: World, request_id: uuid.UUID, constraint: str, assignment: str, params: tuple[Any, ...] = ()
) -> None:
    _rejected(
        w.conn,
        "UPDATE agentpay.purchase_requests SET " + assignment + " WHERE id = %s",  # noqa: S608
        (*params, request_id),
        constraint,
    )


# Every status the M4 status CHECK or M5 might hold, plus noise; only three are born.
NOT_BORN = ("EXPIRED", "AUTHORIZED", "EXECUTING", *TERMINAL_M5, "pending_approval", "")


def _born_only(w: World) -> None:
    for status in NOT_BORN:
        _insert_rejected(w.conn, "purchase_requests", w.purchase(status=status),
                         "purchase_requests_created_status")  # fmt: skip
    # The refusals above are the trigger's, not a broken fixture: the three born states go in.
    w.add(w.purchase())
    w.add(w.authorized())
    w.add(w.denied())
    w.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_a_request_is_born_denied_pending_or_approved(world: World) -> None:
    _born_only(world)


def test_a_request_is_born_denied_pending_or_approved_for_the_owner_too(
    owner_world: World,
) -> None:
    _born_only(owner_world)


# ADR-111: every (decision, born status) pair outside the three creation pairs, including the
# ones purchase_requests_decision_status admits because a transition reaches them.
NOT_CREATION_PAIRS = sorted(
    (decision, status)
    for decision in DECISION_REASONS
    for status in ("DENIED", "PENDING_APPROVAL", "APPROVED")
    if (decision, status) not in CREATION_PAIRS
)


def _born_in_creation_pair_only(w: World) -> None:
    for decision, status in NOT_CREATION_PAIRS:
        _insert_rejected(w.conn, "purchase_requests", _decided(w, decision, status),
                         "purchase_requests_created_status")  # fmt: skip
    # Nor born EXPIRED, even with every CHECK satisfied (updated_at at the deadline).
    for decision in ("REQUIRE_HUMAN_APPROVAL", "AUTHORIZE"):
        _insert_rejected(
            w.conn,
            "purchase_requests",
            _decided(w, decision, "EXPIRED") | {"updated_at": NOW + TTL},
            "purchase_requests_created_status",
        )
    for decision, status in sorted(CREATION_PAIRS):
        w.add(_decided(w, decision, status))
    w.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_a_request_is_born_only_in_its_creation_pair(world: World) -> None:
    _born_in_creation_pair_only(world)


def test_a_request_is_born_only_in_its_creation_pair_for_the_owner_too(
    owner_world: World,
) -> None:
    _born_in_creation_pair_only(owner_world)


# (from-row builder, to-status): the four M4 transitions (DATA_MODEL §18.4).
LEGAL = [
    ("purchase", "APPROVED"),
    ("purchase", "DENIED"),
    ("purchase", "EXPIRED"),
    ("authorized", "EXPIRED"),
]


def _legal_transitions(w: World) -> None:
    for builder, to_status in LEGAL:
        request_id = w.add(getattr(w, builder)())
        # updated_at = GREATEST(updated_at, :now) with now = the deadline (AP-8's boundary).
        moved = _update(w, request_id, "status = %s, updated_at = GREATEST(updated_at, %s)",
                        (to_status, NOW + TTL))  # fmt: skip
        assert moved == 1, (builder, to_status)


def test_the_four_m4_transitions_are_allowed(world: World) -> None:
    _legal_transitions(world)


def test_the_four_m4_transitions_are_allowed_for_the_owner(owner_world: World) -> None:
    _legal_transitions(owner_world)


# (from-row builder, assignment): updates of an open request that are not an M4 transition,
# within the application role's grant (status, updated_at).
ILLEGAL_GRANTED = [
    ("purchase", "status = 'PENDING_APPROVAL'"),
    ("purchase", "status = status"),
    ("purchase", "updated_at = updated_at"),
    ("purchase", "updated_at = updated_at + interval '1 second'"),
    ("purchase", "status = 'AUTHORIZED'"),
    ("purchase", "status = 'SUCCEEDED'"),
    ("authorized", "status = 'PENDING_APPROVAL'"),
    # APPROVED -> DENIED is legal from 3ce4f2d51d45 (ADR-127, boundary re-evaluation).
    ("authorized", "status = 'APPROVED'"),
    ("authorized", "updated_at = updated_at"),
]
# Columns only the owner can write; frozen for it too while the request is open.
ILLEGAL_OWNER_ONLY = [
    ("purchase", "expires_at = expires_at + interval '1 hour'"),
    ("purchase", "expires_at = expires_at"),
    ("purchase", "amount_minor = 1"),
    ("authorized", "decision = 'REQUIRE_HUMAN_APPROVAL',"
                   " reason_codes = ARRAY['AMOUNT_ABOVE_APPROVAL_THRESHOLD']"),
    ("authorized", "purpose = 'Something else'"),
]  # fmt: skip


@pytest.mark.parametrize(("builder", "assignment"), ILLEGAL_GRANTED)
def test_an_open_request_moves_only_by_an_m4_transition(
    world: World, builder: str, assignment: str
) -> None:
    request_id = world.add(getattr(world, builder)())
    _refused(world, request_id, "purchase_requests_transition", assignment)


@pytest.mark.parametrize(("builder", "assignment"), ILLEGAL_GRANTED + ILLEGAL_OWNER_ONLY)
def test_an_open_request_moves_only_by_an_m4_transition_for_the_owner_too(
    owner_world: World, builder: str, assignment: str
) -> None:
    request_id = owner_world.add(getattr(owner_world, builder)())
    _refused(owner_world, request_id, "purchase_requests_transition", assignment)


def _terminal_request(w: World, status: str) -> uuid.UUID:
    if status == "DENIED":
        return w.add(w.denied())
    request_id = w.add(w.purchase())
    assert _update(w, request_id, "status = 'EXPIRED', updated_at = %s", (NOW + TTL,)) == 1
    return request_id


TERMINAL_UPDATES = [
    "status = 'PENDING_APPROVAL'",
    "status = 'APPROVED'",
    "status = 'DENIED'",
    "status = 'EXPIRED'",
    "status = status",
    "updated_at = updated_at + interval '1 second'",
    "status = status, updated_at = updated_at",
]


@pytest.mark.parametrize("status", TERMINAL_M4)
def test_a_terminal_request_never_changes(world: World, status: str) -> None:
    request_id = _terminal_request(world, status)
    for assignment in TERMINAL_UPDATES:
        _refused(world, request_id, "purchase_requests_terminal", assignment)


@pytest.mark.parametrize("status", TERMINAL_M4)
def test_a_terminal_request_never_changes_for_the_owner_too(
    owner_world: World, status: str
) -> None:
    request_id = _terminal_request(owner_world, status)
    for assignment in [*TERMINAL_UPDATES, "expires_at = NULL", "amount_minor = 1"]:
        _refused(owner_world, request_id, "purchase_requests_terminal", assignment)


@pytest.mark.parametrize("status", TERMINAL_M5)
def test_the_m5_terminal_states_are_already_final(
    migrator: psycopg.Connection, status: str
) -> None:
    # No M4 path reaches these; a row is forced into one with the trigger and the status
    # CHECKs out of the way, then both are restored. Rolled back.
    with migrator.transaction(force_rollback=True):
        w = _build_world(migrator)
        request_id = w.add(w.authorized())
        migrator.execute("SET CONSTRAINTS ALL IMMEDIATE")
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests"
            " DROP CONSTRAINT purchase_requests_status_valid,"
            " DROP CONSTRAINT purchase_requests_decision_status,"
            " DISABLE TRIGGER purchase_requests_forbid_reopen"
        )
        assert _update(w, request_id, "status = %s", (status,)) == 1
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests ENABLE TRIGGER purchase_requests_forbid_reopen"
        )
        for assignment in ("status = 'APPROVED'", "status = status", "expires_at = NULL"):
            _refused(w, request_id, "purchase_requests_terminal", assignment)


def test_the_trigger_is_exactly_this(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT t.tgname, pg_get_triggerdef(t.oid), t.tgenabled FROM pg_catalog.pg_trigger t"
        " WHERE t.tgrelid = 'agentpay.purchase_requests'::regclass AND NOT t.tgisinternal"
    ).fetchall()
    assert rows == [
        (
            "purchase_requests_forbid_reopen",
            "CREATE TRIGGER purchase_requests_forbid_reopen BEFORE INSERT OR UPDATE"
            " ON agentpay.purchase_requests FOR EACH ROW"
            " EXECUTE FUNCTION agentpay.forbid_purchase_request_reopen()",
            "O",
        )
    ]


def test_nobody_but_the_owner_can_execute_the_trigger_function(
    migrator: psycopg.Connection,
) -> None:
    # EXECUTE is checked at CREATE TRIGGER only, so the application's updates still run it.
    row = migrator.execute(
        "SELECT p.proacl::text, pg_get_userbyid(p.proowner), p.prosecdef,"
        " has_function_privilege('public', p.oid, 'EXECUTE'),"
        " has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_catalog.pg_proc p"
        " WHERE p.oid = 'agentpay.forbid_purchase_request_reopen()'::regprocedure",
        (APP_ROLE,),
    ).fetchone()
    assert row == (
        f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}",
        MIGRATION_ROLE,
        False,  # SECURITY INVOKER
        False,
        False,
    )


# ---- privileges (DATA_MODEL §18.5) -----------------------------------------------------------

# (SELECT, INSERT, UPDATE on the whole table, DELETE, TRUNCATE, REFERENCES, TRIGGER)
TABLE_PRIVILEGES: dict[str, tuple[bool, ...]] = {
    "approvals": (True, True, False, False, False, False, False),
    "purchase_requests": (True, True, False, False, False, False, False),
    "idempotency_records": (True, True, False, True, False, False, False),
    "tenant_memberships": (True, True, False, False, False, False, False),
}
UPDATABLE_COLUMNS: dict[str, set[str]] = {
    "approvals": set(),
    "purchase_requests": {"status", "updated_at"},
    "idempotency_records": {"response_status", "response_body"},
    # Unchanged by M4 (DATA_MODEL §4): the FK target columns are not updatable.
    "tenant_memberships": {"tenant_admin", "approver", "updated_at"},
}


def test_application_role_privileges_are_exactly_data_model_section_18_5(
    migrator: psycopg.Connection,
) -> None:
    for table, expected in TABLE_PRIVILEGES.items():
        qualified = f"{SCHEMA}.{table}"
        privileges = migrator.execute(
            "SELECT has_table_privilege(%(r)s, %(t)s, 'SELECT'),"
            " has_table_privilege(%(r)s, %(t)s, 'INSERT'),"
            " has_table_privilege(%(r)s, %(t)s, 'UPDATE'),"
            " has_table_privilege(%(r)s, %(t)s, 'DELETE'),"
            " has_table_privilege(%(r)s, %(t)s, 'TRUNCATE'),"
            " has_table_privilege(%(r)s, %(t)s, 'REFERENCES'),"
            " has_table_privilege(%(r)s, %(t)s, 'TRIGGER')",
            {"r": APP_ROLE, "t": qualified},
        ).fetchone()
        assert privileges == expected, table
        updatable = {
            str(r[0])
            for r in migrator.execute(
                "SELECT attname FROM pg_catalog.pg_attribute"
                " WHERE attrelid = %(t)s::regclass AND attnum > 0 AND NOT attisdropped"
                " AND has_column_privilege(%(r)s, attrelid, attnum, 'UPDATE')",
                {"r": APP_ROLE, "t": qualified},
            )
        }
        assert updatable == UPDATABLE_COLUMNS[table], table


def _columns(conn: psycopg.Connection, table: str) -> list[str]:
    return [
        str(r[0])
        for r in conn.execute(
            "SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid = %s::regclass"
            " AND attnum > 0 AND NOT attisdropped ORDER BY attnum",
            (f"{SCHEMA}.{table}",),
        )
    ]


def test_application_role_cannot_update_any_other_request_column(world: World) -> None:
    others = [c for c in _columns(world.conn, "purchase_requests") if c not in UPDATABLE_COLUMNS[
        "purchase_requests"]]  # fmt: skip
    assert "expires_at" in others and len(others) == 15
    for column in others:
        _denied(
            world.conn,
            sql.SQL("UPDATE {} SET {} = {} WHERE id = %s").format(
                _table("purchase_requests"), sql.Identifier(column), sql.Identifier(column)
            ),
            (world.pending_id,),
        )
    # Not even together with a legal transition.
    _denied(
        world.conn,
        "UPDATE agentpay.purchase_requests SET status = 'APPROVED', updated_at = %s,"
        " expires_at = %s WHERE id = %s",
        (NOW + TICK, NOW + 2 * TTL, world.pending_id),
    )


def test_application_role_cannot_change_or_remove_an_approval(world: World) -> None:
    # AP-3.
    for column in _columns(world.conn, "approvals"):
        _denied(
            world.conn,
            sql.SQL("UPDATE {} SET {} = {} WHERE id = %s").format(
                _table("approvals"), sql.Identifier(column), sql.Identifier(column)
            ),
            (world.approval_id,),
        )
    _denied(world.conn, "DELETE FROM agentpay.approvals WHERE id = %s", (world.approval_id,))
    _denied(world.conn, "TRUNCATE agentpay.approvals")
    _denied(
        world.conn,
        "SELECT id FROM agentpay.approvals WHERE id = %s FOR UPDATE",
        (world.approval_id,),
    )


def test_application_role_cannot_delete_a_purchase_request(world: World) -> None:
    _denied(world.conn, "DELETE FROM agentpay.purchase_requests WHERE id = %s", (world.pending_id,))


def test_application_role_can_lock_and_transition_a_request(world: World) -> None:
    # The UPDATE (status, updated_at) grant is what allows FOR UPDATE (DATA_MODEL §18.5).
    locked = world.conn.execute(
        "SELECT id FROM agentpay.purchase_requests WHERE id = %s FOR UPDATE NOWAIT",
        (world.pending_id,),
    ).fetchone()
    assert locked == (world.pending_id,)
    assert _update(world, world.pending_id, "status = 'APPROVED', updated_at = %s",
                   (NOW + TICK,)) == 1  # fmt: skip
    # The approval rows are readable.
    found = world.conn.execute(
        "SELECT outcome FROM agentpay.approvals WHERE purchase_request_id = %s AND tenant_id = %s",
        (world.decided_id, world.tenant_id),
    ).fetchone()
    assert found == ("APPROVED",)
