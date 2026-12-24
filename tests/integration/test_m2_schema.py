"""The M2 schema (DATA_MODEL §16.3, §16.4; revision f4472ce48603) enforced by PostgreSQL.

Task M2-04a: every CHECK, UNIQUE and foreign key of the five M2 tables rejects a violating row
by its constraint name and accepts a valid one; the two deferred foreign keys are checked at
commit (simulated with ``SET CONSTRAINTS ... IMMEDIATE``, which checks retroactively); the
application role has exactly the §16.4 privileges; the revision's upgrade and downgrade change
exactly what they should; and the ADR-089 name CHECKs stop an upgrade over a stored credential.

Every test that writes runs inside a transaction that is rolled back, so the session database
stays empty. Each expected violation runs in its own savepoint and is identified by the
constraint name PostgreSQL reports, never by message text. PostgreSQL tests a row's CHECKs in
alphabetical order of name, so each violating row breaks only the rule under test, or breaks it
first.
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

from agentpay.infrastructure.settings import APP_ROLE

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
MAX_MINOR = 9_007_199_254_740_991  # 2^53 - 1 (ADR-081)
M2_REVISION = "f4472ce48603"
PREVIOUS_REVISION = "446d3cbf2d46"
M2_TABLES = (
    "spending_policies",
    "policy_versions",
    "policy_limits",
    "purchase_requests",
    "idempotency_records",
)
# Not NFC: a decomposed e-acute.
NFD_TEXT = "Cafe" + chr(0x0301)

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


def _all_constraints_now(conn: psycopg.Connection) -> None:
    conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def _denied(
    conn: psycopg.Connection, statement: sql.SQL | sql.Composed | str, params: Any = None
) -> None:
    with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
        conn.execute(statement, params)


def _table(name: str) -> sql.Identifier:
    return sql.Identifier(SCHEMA, name)


# ---- valid rows ------------------------------------------------------------------------------


@dataclass
class World:
    """One tenant with two agents, a policy at version 1 for the first agent with an INR limit,
    an AUTHORIZE purchase judged against it, and the idempotency record that created it."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    other_agent_id: uuid.UUID
    principal_id: uuid.UUID
    policy_id: uuid.UUID
    version_id: uuid.UUID
    purchase_id: uuid.UUID
    record_id: uuid.UUID

    def policy(self, **overrides: Any) -> Row:
        # The second agent has no policy yet, so this row is insertable as is.
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.other_agent_id,
                    "current_version": 1, "created_at": NOW, "updated_at": NOW}  # fmt: skip
        return row | overrides

    def version(self, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "policy_id": self.policy_id, "version": 2,
                    "allowed_merchants": ["acme", "globex"], "blocked_merchants": [],
                    "valid_until": None, "content_hash": b"\x02" * 32,
                    "created_by": self.principal_id, "effective_at": NOW,
                    "created_at": NOW}  # fmt: skip
        return row | overrides

    def limits(self, **overrides: Any) -> Row:
        row: Row = {"tenant_id": self.tenant_id, "policy_version_id": self.version_id,
                    "currency": "USD", "per_transaction_max_minor": 50_000,
                    "approval_threshold_minor": 20_000,
                    "daily_limit_minor": 100_000}  # fmt: skip
        return row | overrides

    def purchase(self, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "merchant_id": "acme", "amount_minor": 1_000, "currency": "INR",
                    "purpose": "Buy a cloud credit pack", "description": None,
                    "status": "APPROVED", "decision": "AUTHORIZE",
                    "reason_codes": ["WITHIN_POLICY"], "policy_version_id": self.version_id,
                    "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x03" * 32,
                    "created_at": NOW, "updated_at": NOW}  # fmt: skip
        row |= overrides
        if "expires_at" not in overrides:
            # From 69a91957fb9a every non-DENY request has a deadline and a DENY none
            # (purchase_requests_expiry_presence, test_m4_schema.py).
            row["expires_at"] = None if row["decision"] == "DENY" else NOW + timedelta(hours=1)
        return row

    def denied(self, *reasons: str, **overrides: Any) -> Row:
        return self.purchase(status="DENIED", decision="DENY", reason_codes=list(reasons),
                             **overrides)  # fmt: skip

    def record(self, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "operation": "purchase_request.create", "idempotency_key": _unique("key"),
                    "request_hash": b"\x03" * 32, "resource_id": self.purchase_id,
                    "response_status": 201, "response_body": b'{"id":"x"}',
                    "created_at": NOW,
                    "expires_at": NOW + timedelta(hours=24)}  # fmt: skip
        return row | overrides

    def row(self, table: str, **overrides: Any) -> Row:
        builders = {
            "spending_policies": self.policy,
            "policy_versions": self.version,
            "policy_limits": self.limits,
            "purchase_requests": self.purchase,
            "idempotency_records": self.record,
        }
        return builders[table](**overrides)


def _build_world(conn: psycopg.Connection) -> World:
    tenant_id, agent_id, other_agent_id, principal_id = _id(), _id(), _id(), _id()
    w = World(conn=conn, tenant_id=tenant_id, agent_id=agent_id, other_agent_id=other_agent_id,
              principal_id=principal_id, policy_id=_id(), version_id=_id(), purchase_id=_id(),
              record_id=_id())  # fmt: skip
    _insert(conn, "tenants", {"id": tenant_id, "name": _unique("tenant"), "status": "ACTIVE",
                              "created_at": NOW})  # fmt: skip
    for aid in (agent_id, other_agent_id):
        _insert(conn, "agents", {"id": aid, "tenant_id": tenant_id, "name": _unique("agent"),
                                 "status": "ACTIVE", "created_at": NOW, "updated_at": NOW,
                                 "revoked_at": None})  # fmt: skip
    _insert(conn, "human_principals", {"id": principal_id,
                                       "issuer": "https://issuer.example.test",
                                       "subject": _unique("admin"), "created_at": NOW,
                                       "updated_at": NOW})  # fmt: skip
    # Policy before its version: the deferred current-version FK allows it (PR-3).
    _insert(conn, "spending_policies", w.policy(id=w.policy_id, agent_id=agent_id))
    _insert(conn, "policy_versions", w.version(id=w.version_id, version=1))
    _insert(conn, "policy_limits", w.limits(currency="INR"))
    # Record before its purchase: the deferred resource FK allows it (claim first, §16.8).
    _insert(conn, "idempotency_records", w.record(id=w.record_id))
    _insert(conn, "purchase_requests", w.purchase(id=w.purchase_id))
    _all_constraints_now(conn)
    conn.execute("SET CONSTRAINTS ALL DEFERRED")
    return w


@pytest.fixture
def world(app: psycopg.Connection) -> Iterator[World]:
    """The valid rows, inserted as ``agentpay_app``; rolled back afterwards."""
    with app.transaction(force_rollback=True):
        yield _build_world(app)


# ---- valid rows are accepted -----------------------------------------------------------------


def test_the_application_role_can_insert_and_read_a_valid_row_in_every_m2_table(
    world: World,
) -> None:
    for table in M2_TABLES:
        found = world.conn.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE tenant_id = %s").format(_table(table)),
            (world.tenant_id,),
        ).fetchone()
        assert found == (1,), table


ACCEPTED_CASES: list[tuple[str, dict[str, Any]]] = [
    ("spending_policies", {}),
    ("policy_versions", {"allowed_merchants": ["a"], "blocked_merchants": ["b-2", "z"]}),
    ("policy_versions", {"allowed_merchants": [f"m{i}" for i in range(100)]}),
    ("policy_versions", {"allowed_merchants": ["x" * 64]}),
    ("policy_versions", {"valid_until": NOW + timedelta(microseconds=1)}),
    ("policy_limits", {"approval_threshold_minor": 0}),
    (
        "policy_limits",
        {
            "per_transaction_max_minor": MAX_MINOR,
            "approval_threshold_minor": MAX_MINOR,
            "daily_limit_minor": MAX_MINOR,
        },
    ),
    ("purchase_requests", {"amount_minor": MAX_MINOR}),
    ("purchase_requests", {"amount_minor": 1, "merchant_id": "a", "currency": "EUR"}),
    (
        "purchase_requests",
        {"merchant_id": "a" + "-" * 62 + "z", "purpose": "x" * 200, "description": "y" * 1000},
    ),
    ("purchase_requests", {"purpose": "Café réservation", "description": ""}),
    (
        "purchase_requests",
        {
            "status": "PENDING_APPROVAL",
            "decision": "REQUIRE_HUMAN_APPROVAL",
            "reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        },
    ),
    (
        "purchase_requests",
        {
            "status": "DENIED",
            "decision": "DENY",
            "reason_codes": ["MERCHANT_BLOCKED", "AMOUNT_EXCEEDS_TRANSACTION_MAX"],
        },
    ),
    (
        "purchase_requests",
        {
            "status": "DENIED",
            "decision": "DENY",
            "reason_codes": ["POLICY_NOT_CONFIGURED"],
            "policy_version_id": None,
            "policy_snapshot": None,
        },
    ),
    ("idempotency_records", {"response_status": None, "response_body": None}),
    ("idempotency_records", {"idempotency_key": "A" * 128, "response_body": b"x" * 65536}),
    ("idempotency_records", {"idempotency_key": "order:2026.12-18_x"}),
]


@pytest.mark.parametrize(("table", "overrides"), ACCEPTED_CASES)
def test_a_valid_row_is_accepted(world: World, table: str, overrides: dict[str, Any]) -> None:
    row = world.row(table, **overrides)
    if table == "idempotency_records":
        row["resource_id"] = _id()
        _insert(world.conn, "purchase_requests", world.purchase(id=row["resource_id"]))
    _insert(world.conn, table, row)
    if table == "spending_policies":
        version = world.version(agent_id=row["agent_id"], policy_id=row["id"], version=1)
        _insert(world.conn, "policy_versions", version)
    _all_constraints_now(world.conn)


def test_retention_is_24_hours_of_elapsed_time_across_a_dst_change(world: World) -> None:
    # 2026-03-08 is the US spring-forward day: a calendar day is 23 hours there.
    world.conn.execute("SET LOCAL TimeZone = 'America/New_York'")
    created = datetime(2026, 3, 7, 12, 0, tzinfo=UTC)
    _insert(world.conn, "idempotency_records",
            world.record(created_at=created, expires_at=created + timedelta(hours=24)))  # fmt: skip
    _insert_rejected(world.conn, "idempotency_records",
                     world.record(created_at=created, expires_at=created + timedelta(hours=23)),
                     "idempotency_records_retention")  # fmt: skip


# ---- CHECK constraints -----------------------------------------------------------------------

_101 = [f"m{i}" for i in range(101)]

CHECK_CASES: list[tuple[str, str, dict[str, Any]]] = [
    ("spending_policies", "spending_policies_current_version_positive", {"current_version": 0}),
    (
        "spending_policies",
        "spending_policies_timestamps",
        {"updated_at": NOW - timedelta(microseconds=1)},
    ),
    ("policy_versions", "policy_versions_version_positive", {"version": 0}),
    ("policy_versions", "policy_versions_content_hash_length", {"content_hash": b"\x01" * 31}),
    ("policy_versions", "policy_versions_content_hash_length", {"content_hash": b"\x01" * 33}),
    (
        "policy_versions",
        "policy_versions_effective_is_creation",
        {"effective_at": NOW + timedelta(seconds=1)},
    ),
    ("policy_versions", "policy_versions_valid_until_sane", {"valid_until": NOW}),
    ("policy_versions", "policy_versions_valid_until_sane", {"valid_until": "infinity"}),
    ("policy_versions", "policy_versions_allowed_merchants_valid", {"allowed_merchants": []}),
    ("policy_versions", "policy_versions_allowed_merchants_valid", {"allowed_merchants": _101}),
    ("policy_versions", "policy_versions_allowed_merchants_valid", {"allowed_merchants": ["Acme"]}),
    (
        "policy_versions",
        "policy_versions_allowed_merchants_valid",
        {"allowed_merchants": ["x" * 65]},
    ),
    ("policy_versions", "policy_versions_allowed_merchants_valid", {"allowed_merchants": [""]}),
    (
        "policy_versions",
        "policy_versions_allowed_merchants_valid",
        {"allowed_merchants": ["acme", None]},
    ),
    (
        "policy_versions",
        "policy_versions_allowed_merchants_valid",
        {"allowed_merchants": [["acme"]]},
    ),
    (
        "policy_versions",
        "policy_versions_allowed_merchants_valid",
        {"allowed_merchants": _literal("'[0:0]={acme}'::text[]")},
    ),
    ("policy_versions", "policy_versions_blocked_merchants_valid", {"blocked_merchants": _101}),
    (
        "policy_versions",
        "policy_versions_blocked_merchants_valid",
        {"blocked_merchants": ["bad_merchant"]},
    ),
    ("policy_versions", "policy_versions_blocked_merchants_valid", {"blocked_merchants": [None]}),
    (
        "policy_versions",
        "policy_versions_blocked_merchants_valid",
        {"blocked_merchants": [["evil"]]},
    ),
    (
        "policy_versions",
        "policy_versions_blocked_merchants_valid",
        {"blocked_merchants": _literal("'[2:2]={evil}'::text[]")},
    ),
    (
        "policy_versions",
        "policy_versions_merchant_lists_disjoint",
        {"allowed_merchants": ["acme"], "blocked_merchants": ["acme"]},
    ),
    ("policy_limits", "policy_limits_currency_supported", {"currency": "EUR"}),
    ("policy_limits", "policy_limits_currency_supported", {"currency": "usd"}),
    (
        "policy_limits",
        "policy_limits_max_range",
        {"per_transaction_max_minor": 0, "approval_threshold_minor": 0},
    ),
    ("policy_limits", "policy_limits_max_range", {"per_transaction_max_minor": MAX_MINOR + 1}),
    ("policy_limits", "policy_limits_threshold_range", {"approval_threshold_minor": -1}),
    ("policy_limits", "policy_limits_threshold_range", {"approval_threshold_minor": 50_001}),
    ("policy_limits", "policy_limits_daily_range", {"daily_limit_minor": 0}),
    ("policy_limits", "policy_limits_daily_range", {"daily_limit_minor": MAX_MINOR + 1}),
    ("purchase_requests", "purchase_requests_merchant_id_format", {"merchant_id": ""}),
    ("purchase_requests", "purchase_requests_merchant_id_format", {"merchant_id": "Acme"}),
    ("purchase_requests", "purchase_requests_merchant_id_format", {"merchant_id": "-acme"}),
    ("purchase_requests", "purchase_requests_merchant_id_format", {"merchant_id": "acme-"}),
    ("purchase_requests", "purchase_requests_merchant_id_format", {"merchant_id": "a_b"}),
    ("purchase_requests", "purchase_requests_merchant_id_format", {"merchant_id": "x" * 65}),
    ("purchase_requests", "purchase_requests_amount_range", {"amount_minor": 0}),
    ("purchase_requests", "purchase_requests_amount_range", {"amount_minor": -1}),
    ("purchase_requests", "purchase_requests_amount_range", {"amount_minor": MAX_MINOR + 1}),
    ("purchase_requests", "purchase_requests_currency_format", {"currency": "inr"}),
    ("purchase_requests", "purchase_requests_currency_format", {"currency": "IN"}),
    ("purchase_requests", "purchase_requests_currency_format", {"currency": "1NR"}),
    ("purchase_requests", "purchase_requests_purpose_valid", {"purpose": ""}),
    ("purchase_requests", "purchase_requests_purpose_valid", {"purpose": "x" * 201}),
    ("purchase_requests", "purchase_requests_purpose_valid", {"purpose": " leading"}),
    ("purchase_requests", "purchase_requests_purpose_valid", {"purpose": "tab\tinside"}),
    ("purchase_requests", "purchase_requests_purpose_valid", {"purpose": NFD_TEXT}),
    ("purchase_requests", "purchase_requests_purpose_valid", {"purpose": "pay with agp_x"}),
    ("purchase_requests", "purchase_requests_purpose_valid", {"purpose": "AGP_"}),
    ("purchase_requests", "purchase_requests_description_valid", {"description": "x" * 1001}),
    ("purchase_requests", "purchase_requests_description_valid", {"description": "trailing "}),
    ("purchase_requests", "purchase_requests_description_valid", {"description": "bell\x07"}),
    ("purchase_requests", "purchase_requests_description_valid", {"description": NFD_TEXT}),
    ("purchase_requests", "purchase_requests_description_valid", {"description": "key aGp_1"}),
    # A decision and status that do not belong together are refused on insert by the
    # purchase_requests_forbid_reopen trigger's creation-pair rule (69a91957fb9a, ADR-111) before
    # any CHECK: see test_a_mismatched_decision_and_status_are_refused.
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        {"decision": "DENY", "status": "DENIED", "reason_codes": []},
    ),
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        {"decision": "DENY", "status": "DENIED", "reason_codes": ["MERCHANT_BLOCKED"] * 9},
    ),
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        # DAILY_LIMIT_EXCEEDED joined the catalogue in f86fd9327d90 (test_m3_schema.py).
        {"decision": "DENY", "status": "DENIED", "reason_codes": ["BUDGET_EXCEEDED"]},
    ),
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        {"decision": "DENY", "status": "DENIED", "reason_codes": [None, "MERCHANT_BLOCKED"]},
    ),
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        {"decision": "DENY", "status": "DENIED", "reason_codes": [["MERCHANT_BLOCKED"]]},
    ),
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        {
            "decision": "DENY",
            "status": "DENIED",
            "reason_codes": _literal("'[0:0]={MERCHANT_BLOCKED}'::text[]"),
        },
    ),
    (
        "purchase_requests",
        "purchase_requests_decision_reasons",
        {"reason_codes": ["WITHIN_POLICY", "MERCHANT_BLOCKED"]},
    ),
    (
        "purchase_requests",
        "purchase_requests_decision_reasons",
        {"reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]},
    ),
    (
        "purchase_requests",
        "purchase_requests_decision_reasons",
        {
            "decision": "REQUIRE_HUMAN_APPROVAL",
            "status": "PENDING_APPROVAL",
            "reason_codes": ["WITHIN_POLICY"],
        },
    ),
    (
        "purchase_requests",
        "purchase_requests_decision_reasons",
        {"decision": "DENY", "status": "DENIED", "reason_codes": ["WITHIN_POLICY"]},
    ),
    (
        "purchase_requests",
        "purchase_requests_decision_reasons",
        {
            "decision": "DENY",
            "status": "DENIED",
            "reason_codes": ["MERCHANT_BLOCKED", "AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        },
    ),
    (
        "purchase_requests",
        "purchase_requests_policy_presence",
        {"decision": "DENY", "status": "DENIED", "reason_codes": ["POLICY_NOT_CONFIGURED"]},
    ),
    (
        "purchase_requests",
        "purchase_requests_policy_presence",
        {
            "decision": "DENY",
            "status": "DENIED",
            "reason_codes": ["MERCHANT_BLOCKED"],
            "policy_version_id": None,
            "policy_snapshot": None,
        },
    ),
    ("purchase_requests", "purchase_requests_snapshot_presence", {"policy_snapshot": None}),
    (
        "purchase_requests",
        "purchase_requests_snapshot_presence",
        {
            "decision": "DENY",
            "status": "DENIED",
            "reason_codes": ["POLICY_NOT_CONFIGURED"],
            "policy_version_id": None,
        },
    ),
    ("purchase_requests", "purchase_requests_snapshot_shape", {"policy_snapshot": Jsonb([])}),
    ("purchase_requests", "purchase_requests_snapshot_shape", {"policy_snapshot": Jsonb(7)}),
    (
        "purchase_requests",
        "purchase_requests_snapshot_shape",
        {"policy_snapshot": Jsonb({"pad": "x" * 32768})},
    ),
    ("purchase_requests", "purchase_requests_request_hash_length", {"request_hash": b""}),
    (
        "purchase_requests",
        "purchase_requests_timestamps",
        {"updated_at": NOW - timedelta(microseconds=1)},
    ),
    (
        "idempotency_records",
        "idempotency_records_operation_valid",
        {"operation": "purchase_request.update"},
    ),
    ("idempotency_records", "idempotency_records_key_format", {"idempotency_key": ""}),
    ("idempotency_records", "idempotency_records_key_format", {"idempotency_key": "k" * 129}),
    ("idempotency_records", "idempotency_records_key_format", {"idempotency_key": "has space"}),
    ("idempotency_records", "idempotency_records_key_format", {"idempotency_key": "x/y"}),
    ("idempotency_records", "idempotency_records_key_format", {"idempotency_key": "xagp_y"}),
    ("idempotency_records", "idempotency_records_key_format", {"idempotency_key": "AGP_1"}),
    (
        "idempotency_records",
        "idempotency_records_request_hash_length",
        {"request_hash": b"\x01" * 33},
    ),
    ("idempotency_records", "idempotency_records_response_status_valid", {"response_status": 200}),
    ("idempotency_records", "idempotency_records_response_complete", {"response_body": None}),
    ("idempotency_records", "idempotency_records_response_complete", {"response_status": None}),
    ("idempotency_records", "idempotency_records_response_size", {"response_body": b"x" * 65537}),
    (
        "idempotency_records",
        "idempotency_records_retention",
        {"expires_at": NOW + timedelta(hours=24, microseconds=1)},
    ),
    (
        "idempotency_records",
        "idempotency_records_retention",
        {"expires_at": NOW + timedelta(days=1) - timedelta(hours=1)},
    ),
    (
        "idempotency_records",
        "idempotency_records_retention",
        {"created_at": "infinity", "expires_at": "infinity"},
    ),
]
# Reported only once the trigger (and, for the lists, purchase_requests_decision_status) is out
# of the way (see below).
SHADOWED = {
    "purchase_requests_status_valid",
    "purchase_requests_decision_valid",
    "purchase_requests_decision_status",
}
# Added to an M2 table by a later revision; its rejection cases live with that revision's tests.
ADDED_LATER = {
    "purchase_requests_daily_limit_alone",  # f86fd9327d90, test_m3_schema.py
    # 69a91957fb9a, test_m4_schema.py
    "purchase_requests_expiry_presence",
    "purchase_requests_expiry_valid",
    "purchase_requests_expiry_not_early",
    "idempotency_records_principal_shape",
}


@pytest.mark.parametrize(
    ("table", "constraint", "overrides"),
    CHECK_CASES,
    ids=[f"{c}-{i}" for i, (_, c, _o) in enumerate(CHECK_CASES)],
)
def test_check_constraint_rejects_a_violating_row(
    world: World, table: str, constraint: str, overrides: dict[str, Any]
) -> None:
    _insert_rejected(world.conn, table, world.row(table, **overrides), constraint)


def test_every_m2_check_constraint_has_a_rejection_case(migrator: psycopg.Connection) -> None:
    declared = {
        str(r[0])
        for r in migrator.execute(
            "SELECT k.conname FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_class c ON c.oid = k.conrelid"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = %s AND k.contype = 'c' AND c.relname = ANY(%s)",
            (SCHEMA, list(M2_TABLES)),
        )
    }
    assert declared == {constraint for _, constraint, _ in CHECK_CASES} | SHADOWED | ADDED_LATER


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        # AUTHORIZED and CANCELLED joined the list in 3ce4f2d51d45 (M5, all nine plan states).
        ({"status": "REVOKED"}, "purchase_requests_status_valid"),
        ({"status": "authorized"}, "purchase_requests_status_valid"),
        ({"decision": "ALLOW", "reason_codes": ["MERCHANT_BLOCKED"]},
         "purchase_requests_decision_valid"),
    ],
)  # fmt: skip
def test_status_and_decision_lists_reject_on_their_own(
    migrator: psycopg.Connection, overrides: dict[str, Any], constraint: str
) -> None:
    # Every value outside these lists also breaks purchase_requests_decision_status (M4's
    # replacement of purchase_requests_decision_status_m2), which PostgreSQL tests first
    # (alphabetical order), and a status outside the born states is refused even earlier by the
    # purchase_requests_forbid_reopen trigger (69a91957fb9a). Prove the two lists work without
    # either. The DDL is rolled back.
    with migrator.transaction(force_rollback=True):
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests"
            " DROP CONSTRAINT purchase_requests_decision_status"
        )
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests DISABLE TRIGGER purchase_requests_forbid_reopen"
        )
        w = _build_world(migrator)
        _insert_rejected(migrator, "purchase_requests", w.purchase(**overrides), constraint)


MISMATCHED = [
    {"status": "PENDING_APPROVAL"},
    {"decision": "DENY", "status": "APPROVED", "reason_codes": ["MERCHANT_BLOCKED"]},
]


@pytest.mark.parametrize("overrides", MISMATCHED)
def test_a_mismatched_decision_and_status_are_refused(
    world: World, overrides: dict[str, Any]
) -> None:
    # The M2 pairs that do not belong together. On insert the trigger refuses them first, as not
    # a creation pair (ADR-111).
    _insert_rejected(world.conn, "purchase_requests", world.purchase(**overrides),
                     "purchase_requests_created_status")  # fmt: skip


@pytest.mark.parametrize("overrides", MISMATCHED)
def test_a_mismatched_decision_and_status_break_the_check_on_their_own(
    migrator: psycopg.Connection, overrides: dict[str, Any]
) -> None:
    # With the trigger out of the way, the permanent purchase_requests_decision_status (M4's
    # replacement of purchase_requests_decision_status_m2) still refuses them. Rolled back.
    with migrator.transaction(force_rollback=True):
        migrator.execute(
            "ALTER TABLE agentpay.purchase_requests DISABLE TRIGGER purchase_requests_forbid_reopen"
        )
        w = _build_world(migrator)
        _insert_rejected(migrator, "purchase_requests", w.purchase(**overrides),
                         "purchase_requests_decision_status")  # fmt: skip


# ---- NOT NULL --------------------------------------------------------------------------------

NULLABLE: dict[str, set[str]] = {
    "spending_policies": set(),
    "policy_versions": {"valid_until"},
    "policy_limits": set(),
    # expires_at from 69a91957fb9a (NULL exactly for DENY).
    "purchase_requests": {"description", "policy_version_id", "policy_snapshot", "expires_at"},
    # From 69a91957fb9a exactly one of agent_id and human_principal_id is set
    # (idempotency_records_principal_shape, test_m4_schema.py).
    "idempotency_records": {
        "response_status",
        "response_body",
        "agent_id",
        "human_principal_id",
    },
}


def test_exactly_the_data_model_columns_are_nullable(migrator: psycopg.Connection) -> None:
    nullable: dict[str, set[str]] = {t: set() for t in M2_TABLES}
    for table, column, not_null in migrator.execute(
        "SELECT c.relname, a.attname, a.attnotnull FROM pg_catalog.pg_attribute a"
        " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND c.relname = ANY(%s) AND a.attnum > 0"
        " AND NOT a.attisdropped",
        (SCHEMA, list(M2_TABLES)),
    ):
        if not not_null:
            nullable[str(table)].add(str(column))
    assert nullable == NULLABLE


def test_every_required_m2_column_rejects_an_explicit_null(
    world: World, migrator: psycopg.Connection
) -> None:
    required = migrator.execute(
        "SELECT c.relname, a.attname FROM pg_catalog.pg_attribute a"
        " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND c.relname = ANY(%s) AND a.attnum > 0"
        " AND NOT a.attisdropped AND a.attnotnull ORDER BY 1, a.attnum",
        (SCHEMA, list(M2_TABLES)),
    ).fetchall()
    for table, column in required:
        row = world.row(str(table), **{str(column): None})
        with pytest.raises(errors.NotNullViolation) as caught, world.conn.transaction():
            _insert(world.conn, str(table), row)
        assert caught.value.diag.column_name == column, (table, column)
    # 6 + 12 + 6 + 16 + 11 columns in DATA_MODEL §16.3, 6 of them nullable; 69a91957fb9a adds
    # two nullable columns and makes idempotency_records.agent_id nullable (§18.3).
    assert len(required) == 51 + 2 - (6 + 3)


# ---- unique constraints ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("table", "constraint", "duplicate"),
    [
        ("spending_policies", "spending_policies_pkey", "policy_id"),
        ("policy_versions", "policy_versions_pkey", "version_id"),
        ("purchase_requests", "purchase_requests_pkey", "purchase_id"),
        ("idempotency_records", "idempotency_records_pkey", "record_id"),
    ],
)
def test_primary_key_rejects_a_duplicate_id(
    world: World, table: str, constraint: str, duplicate: str
) -> None:
    row = world.row(table, id=getattr(world, duplicate))
    _insert_rejected(world.conn, table, row, constraint, errors.UniqueViolation)


def test_one_limit_row_per_version_and_currency(world: World) -> None:
    _insert_rejected(world.conn, "policy_limits", world.limits(currency="INR"),
                     "policy_limits_pkey", errors.UniqueViolation)  # fmt: skip
    _insert(world.conn, "policy_limits", world.limits(currency="USD"))


def test_one_policy_per_agent(world: World) -> None:
    _insert_rejected(world.conn, "spending_policies", world.policy(agent_id=world.agent_id),
                     "spending_policies_agent_key", errors.UniqueViolation)  # fmt: skip


def test_one_version_row_per_policy_and_number(world: World) -> None:
    _insert_rejected(world.conn, "policy_versions", world.version(version=1),
                     "policy_versions_policy_version_key", errors.UniqueViolation)  # fmt: skip


def test_one_idempotency_record_per_scope(world: World) -> None:
    taken = world.conn.execute(
        "SELECT idempotency_key FROM agentpay.idempotency_records WHERE id = %s",
        (world.record_id,),
    ).fetchone()
    assert taken is not None
    _insert_rejected(world.conn, "idempotency_records", world.record(idempotency_key=taken[0]),
                     "idempotency_records_scope_key", errors.UniqueViolation)  # fmt: skip
    # The same key for another agent is another scope (ADR-023).
    other_purchase = world.denied("POLICY_NOT_CONFIGURED", agent_id=world.other_agent_id,
                                  policy_version_id=None, policy_snapshot=None)  # fmt: skip
    _insert(world.conn, "purchase_requests", other_purchase)
    _insert(world.conn, "idempotency_records",
            world.record(agent_id=world.other_agent_id, idempotency_key=taken[0],
                         resource_id=other_purchase["id"]))  # fmt: skip
    _all_constraints_now(world.conn)


def test_the_fk_target_keys_exist(migrator: psycopg.Connection) -> None:
    # Implied by a primary key or by spending_policies_agent_key, so no row can break one
    # alone; they exist so the composite foreign keys have a target (PR-1).
    rows = migrator.execute(
        "SELECT k.conname, pg_get_constraintdef(k.oid) FROM pg_catalog.pg_constraint k"
        " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace"
        " WHERE n.nspname = %s AND k.contype = 'u'",
        (SCHEMA,),
    ).fetchall()
    definitions = {str(name): str(definition) for name, definition in rows}
    assert (
        definitions["spending_policies_tenant_agent_id_key"] == "UNIQUE (tenant_id, agent_id, id)"
    )
    assert definitions["policy_versions_tenant_id_key"] == "UNIQUE (tenant_id, id)"
    assert definitions["policy_versions_tenant_agent_id_key"] == "UNIQUE (tenant_id, agent_id, id)"
    assert (
        definitions["purchase_requests_tenant_agent_id_key"] == "UNIQUE (tenant_id, agent_id, id)"
    )


# ---- foreign keys ----------------------------------------------------------------------------

FK_CASES: list[tuple[str, str, dict[str, Any]]] = [
    ("spending_policies", "spending_policies_agent_fkey", {"agent_id": "new"}),
    ("policy_versions", "policy_versions_policy_fkey", {"policy_id": "new"}),
    ("policy_versions", "policy_versions_created_by_fkey", {"created_by": "new"}),
    ("policy_limits", "policy_limits_version_fkey", {"policy_version_id": "new"}),
    ("purchase_requests", "purchase_requests_policy_version_fkey", {"policy_version_id": "new"}),
    ("idempotency_records", "idempotency_records_agent_fkey", {"agent_id": "new"}),
]


@pytest.mark.parametrize(("table", "constraint", "overrides"), FK_CASES)
def test_foreign_key_rejects_a_dangling_reference(
    world: World, table: str, constraint: str, overrides: dict[str, Any]
) -> None:
    row = world.row(table, **{column: _id() for column in overrides})
    _insert_rejected(world.conn, table, row, constraint, errors.ForeignKeyViolation)


def test_a_purchase_needs_an_existing_agent(world: World) -> None:
    # POLICY_NOT_CONFIGURED: no version, so only the agent key is checked (MATCH SIMPLE).
    row = world.denied("POLICY_NOT_CONFIGURED", agent_id=_id(), policy_version_id=None,
                       policy_snapshot=None)  # fmt: skip
    _insert_rejected(world.conn, "purchase_requests", row, "purchase_requests_agent_fkey",
                     errors.ForeignKeyViolation)  # fmt: skip


def test_rows_cannot_cross_agents_or_tenants(world: World) -> None:
    other_tenant = _id()
    _insert(world.conn, "tenants", {"id": other_tenant, "name": _unique("t2"),
                                    "status": "ACTIVE", "created_at": NOW})  # fmt: skip
    # A version under the first agent's policy, claimed for the second agent.
    _insert_rejected(world.conn, "policy_versions", world.version(agent_id=world.other_agent_id),
                     "policy_versions_policy_fkey", errors.ForeignKeyViolation)  # fmt: skip
    # Limits pointing at the version from another tenant.
    _insert_rejected(world.conn, "policy_limits", world.limits(tenant_id=other_tenant),
                     "policy_limits_version_fkey", errors.ForeignKeyViolation)  # fmt: skip
    # A purchase by the second agent judged against the first agent's version.
    _insert_rejected(world.conn, "purchase_requests",
                     world.purchase(agent_id=world.other_agent_id),
                     "purchase_requests_policy_version_fkey",
                     errors.ForeignKeyViolation)  # fmt: skip
    # An idempotency record of the second agent pointing at the first agent's purchase.
    _deferred_rejected(world.conn, "idempotency_records",
                       world.record(agent_id=world.other_agent_id),
                       "idempotency_records_resource_fkey")  # fmt: skip


def test_the_current_version_must_exist_by_commit(world: World) -> None:
    _deferred_rejected(world.conn, "spending_policies", world.policy(current_version=1),
                       "spending_policies_current_version_fkey")  # fmt: skip
    # Pointing the existing policy at a version that is never inserted fails the same way.
    with pytest.raises(errors.ForeignKeyViolation) as caught, world.conn.transaction():
        world.conn.execute(
            "UPDATE agentpay.spending_policies SET current_version = 2 WHERE id = %s",
            (world.policy_id,),
        )
        _all_constraints_now(world.conn)
    assert caught.value.diag.constraint_name == "spending_policies_current_version_fkey"
    # Version 2 then the pointer, in one transaction, as PUT does (§16.9).
    _insert(world.conn, "policy_versions", world.version(version=2))
    world.conn.execute(
        "UPDATE agentpay.spending_policies SET current_version = 2, updated_at = %s WHERE id = %s",
        (NOW + timedelta(seconds=1), world.policy_id),
    )
    _all_constraints_now(world.conn)


def test_an_idempotency_record_must_point_at_a_purchase_by_commit(world: World) -> None:
    _deferred_rejected(world.conn, "idempotency_records", world.record(resource_id=_id()),
                       "idempotency_records_resource_fkey")  # fmt: skip


def test_the_deferred_foreign_keys_are_the_only_deferrable_constraints(
    migrator: psycopg.Connection,
) -> None:
    deferrable = migrator.execute(
        "SELECT k.conname, k.condeferred FROM pg_catalog.pg_constraint k"
        " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace"
        " WHERE n.nspname = %s AND k.condeferrable ORDER BY 1",
        (SCHEMA,),
    ).fetchall()
    assert deferrable == [
        # 69a91957fb9a: the claim precedes the approval insert (test_m4_schema.py).
        ("idempotency_records_approval_fkey", True),
        ("idempotency_records_resource_fkey", True),
        ("spending_policies_current_version_fkey", True),
    ]


# ---- privileges (DATA_MODEL §16.4) -----------------------------------------------------------

# (SELECT, INSERT, UPDATE on the whole table, DELETE, TRUNCATE, REFERENCES, TRIGGER)
TABLE_PRIVILEGES: dict[str, tuple[bool, ...]] = {
    "spending_policies": (True, True, False, False, False, False, False),
    "policy_versions": (True, True, False, False, False, False, False),
    "policy_limits": (True, True, False, False, False, False, False),
    "purchase_requests": (True, True, False, False, False, False, False),
    "idempotency_records": (True, True, False, True, False, False, False),
}
UPDATABLE_COLUMNS: dict[str, set[str]] = {
    "spending_policies": {"current_version", "updated_at"},
    "policy_versions": set(),
    "policy_limits": set(),
    # 69a91957fb9a (DATA_MODEL §18.5), with the transition trigger (test_m4_schema.py).
    "purchase_requests": {"status", "updated_at"},
    "idempotency_records": {"response_status", "response_body"},
}


def test_application_role_privileges_are_exactly_data_model_section_16_4(
    migrator: psycopg.Connection,
) -> None:
    for table in M2_TABLES:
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
        assert privileges == TABLE_PRIVILEGES[table], table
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


@pytest.mark.parametrize(
    ("table", "assignment", "key"),
    [
        ("policy_versions", "valid_until = NULL", "version_id"),
        ("policy_versions", "allowed_merchants = ARRAY['evil']", "version_id"),
        ("policy_limits", "per_transaction_max_minor = 1", None),
        # status and updated_at are granted from 69a91957fb9a; every other column stays
        # immutable (test_m4_schema.py covers each one).
        ("purchase_requests", "decision = 'DENY'", "purchase_id"),
        ("purchase_requests", "expires_at = expires_at", "purchase_id"),
        ("spending_policies", "agent_id = agent_id", "policy_id"),
        ("spending_policies", "created_at = created_at", "policy_id"),
        ("idempotency_records", "request_hash = request_hash", "record_id"),
        ("idempotency_records", "expires_at = expires_at", "record_id"),
    ],
)
def test_application_role_cannot_update_outside_its_grant(
    world: World, table: str, assignment: str, key: str | None
) -> None:
    where, params = (
        ("tenant_id = %s", (world.tenant_id,))
        if key is None
        else ("id = %s", (getattr(world, key),))
    )
    _denied(
        world.conn,
        # Only test-authored literals are interpolated; values travel as parameters.
        sql.SQL("UPDATE {} SET " + assignment + " WHERE " + where).format(_table(table)),  # noqa: S608
        params,
    )


def test_application_role_can_update_its_granted_columns(world: World) -> None:
    updated = world.conn.execute(
        "UPDATE agentpay.idempotency_records SET response_status = NULL, response_body = NULL"
        " WHERE id = %s",
        (world.record_id,),
    ).rowcount
    assert updated == 1
    updated = world.conn.execute(
        "UPDATE agentpay.spending_policies SET current_version = 1, updated_at = %s WHERE id = %s",
        (NOW + timedelta(seconds=1), world.policy_id),
    ).rowcount
    assert updated == 1


@pytest.mark.parametrize("table", [t for t in M2_TABLES if t != "idempotency_records"])
def test_application_role_cannot_delete(world: World, table: str) -> None:
    _denied(
        world.conn,
        sql.SQL("DELETE FROM {} WHERE tenant_id = %s").format(_table(table)),
        (world.tenant_id,),
    )


def test_application_role_can_delete_an_idempotency_record(world: World) -> None:
    deleted = world.conn.execute(
        "DELETE FROM agentpay.idempotency_records WHERE id = %s AND expires_at <= %s",
        (world.record_id, NOW + timedelta(hours=24)),
    ).rowcount
    assert deleted == 1


@pytest.mark.parametrize("table", M2_TABLES)
def test_application_role_cannot_truncate(world: World, table: str) -> None:
    _denied(world.conn, sql.SQL("TRUNCATE {}").format(_table(table)))


@pytest.mark.parametrize(
    ("table", "key", "lockable"),
    [
        ("spending_policies", "policy_id", True),
        ("idempotency_records", "record_id", True),
        ("policy_versions", "version_id", False),
        # The UPDATE (status, updated_at) grant of 69a91957fb9a is what lets approve, deny and
        # the expiry janitor lock a request (DATA_MODEL §18.5).
        ("purchase_requests", "purchase_id", True),
    ],
)
def test_row_locks_need_an_update_grant(world: World, table: str, key: str, lockable: bool) -> None:
    statement = sql.SQL("SELECT id FROM {} WHERE id = %s FOR UPDATE").format(_table(table))
    if lockable:
        assert world.conn.execute(statement, (getattr(world, key),)).fetchone() is not None
    else:
        _denied(world.conn, statement, (getattr(world, key),))


# ---- audit resource types and ADR-089 names --------------------------------------------------


@pytest.mark.parametrize("resource_type", ["policy_version", "purchase_request"])
def test_audit_events_accept_the_m2_resource_types(world: World, resource_type: str) -> None:
    _insert(world.conn, "audit_events", {"id": _id(), "tenant_id": world.tenant_id,
                                         "created_at": NOW, "actor_type": "agent",
                                         "actor_id": world.agent_id,
                                         "action": "purchase_request.created",
                                         "resource_type": resource_type,
                                         "resource_id": world.purchase_id,
                                         "correlation_id": _unique("req")})  # fmt: skip


def test_names_refuse_agp_on_insert_and_rename(world: World) -> None:
    _insert_rejected(world.conn, "agents",
                     {"id": _id(), "tenant_id": world.tenant_id, "name": "bot AgP_9",
                      "status": "ACTIVE", "created_at": NOW, "updated_at": NOW},
                     "agents_name_no_credential")  # fmt: skip
    with pytest.raises(errors.CheckViolation) as caught, world.conn.transaction():
        world.conn.execute(
            "UPDATE agentpay.agents SET name = 'xagp_y' WHERE id = %s", (world.agent_id,)
        )
    assert caught.value.diag.constraint_name == "agents_name_no_credential"
    # 'agp' without the underscore, and agp-, are ordinary names.
    world.conn.execute(
        "UPDATE agentpay.agents SET name = 'agp agp-1 AGP' WHERE id = %s", (world.agent_id,)
    )


# ---- the revision: upgrade, downgrade, upgrade -----------------------------------------------

_CATALOG = {
    "columns": """
SELECT c.relname, a.attnum, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %(s)s AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY 1, 2""",
    "constraints": """
SELECT c.relname, k.conname, pg_get_constraintdef(k.oid)
FROM pg_catalog.pg_constraint k
JOIN pg_catalog.pg_class c ON c.oid = k.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %(s)s ORDER BY 1, 2""",
    "indexes": "SELECT tablename, indexname, indexdef FROM pg_catalog.pg_indexes"
    " WHERE schemaname = %(s)s ORDER BY 1, 2",
    "table_acl": """
SELECT c.relname, c.relacl::text FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %(s)s ORDER BY 1""",
    "column_acl": """
SELECT c.relname, a.attname, a.attacl::text FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %(s)s AND a.attacl IS NOT NULL ORDER BY 1, 2""",
    "functions": """
SELECT p.oid::regprocedure::text FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = %(s)s ORDER BY 1""",
}


def _catalog(conn: psycopg.Connection) -> dict[str, list[tuple[Any, ...]]]:
    return {
        part: [tuple(r) for r in conn.execute(query, {"s": SCHEMA})]
        for part, query in _CATALOG.items()
    }


def _ok(result: Any, what: str) -> None:
    assert result.returncode == 0, (
        f"{what} exited {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


def _versions(conn: psycopg.Connection) -> list[str]:
    return [str(r[0]) for r in conn.execute("SELECT version_num FROM public.alembic_version")]


def _constraint_names(catalog: dict[str, list[tuple[Any, ...]]]) -> dict[str, str]:
    return {str(name): str(definition) for _table, name, definition in catalog["constraints"]}


def test_upgrade_downgrade_upgrade_changes_exactly_the_m2_objects(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", PREVIOUS_REVISION, database=db), "upgrade previous")
    with postgres.connect_migrator(db) as conn:
        before = _catalog(conn)

    _ok(postgres.alembic("upgrade", M2_REVISION, database=db), "upgrade M2")
    with postgres.connect_migrator(db) as conn:
        after = _catalog(conn)
        assert _versions(conn) == [M2_REVISION]

    tables_before = {r[0] for r in before["columns"]}
    assert {r[0] for r in after["columns"]} == tables_before | set(M2_TABLES)
    old, new = _constraint_names(before), _constraint_names(after)
    assert old.keys() <= new.keys()
    added_elsewhere = {
        name for name in new.keys() - old.keys()
        if not any(name.startswith(f"{t}_") for t in M2_TABLES)
    }  # fmt: skip
    assert added_elsewhere == {"tenants_name_no_credential", "agents_name_no_credential"}
    assert {name for name in old if old[name] != new[name]} == {"audit_events_resource_type_valid"}
    assert "'purchase_request'" in new["audit_events_resource_type_valid"]
    assert "'policy_version'" in new["audit_events_resource_type_valid"]
    m2_indexes = {r[1] for r in after["indexes"] if r[0] in M2_TABLES} - {
        r[1] for r in after["constraints"] if r[0] in M2_TABLES
    }
    assert m2_indexes == {
        "purchase_requests_tenant_created_idx",
        "purchase_requests_tenant_agent_created_idx",
        "idempotency_records_expires_idx",
    }
    assert after["functions"] == before["functions"]

    _ok(postgres.alembic("downgrade", PREVIOUS_REVISION, database=db), "downgrade M2")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == before
        assert _versions(conn) == [PREVIOUS_REVISION]

    _ok(postgres.alembic("upgrade", M2_REVISION, database=db), "upgrade M2 again")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == after


@pytest.mark.parametrize("table", ["tenants", "agents"])
def test_upgrade_stops_on_a_stored_name_holding_a_credential(
    postgres: PostgresInstance, fresh_database: str, table: str
) -> None:
    # ADR-089: no rewrite; the upgrade fails loudly and rolls back as a whole.
    db = fresh_database
    _ok(postgres.alembic("upgrade", PREVIOUS_REVISION, database=db), "upgrade previous")
    with postgres.connect_migrator(db) as conn:
        tenant_id = _id()
        tenant_name = "Acme AGP_leak" if table == "tenants" else _unique("t")
        _insert(conn, "tenants", {"id": tenant_id, "name": tenant_name, "status": "ACTIVE",
                                  "created_at": NOW})  # fmt: skip
        if table == "agents":
            _insert(conn, "agents", {"id": _id(), "tenant_id": tenant_id, "name": "agp_x",
                                     "status": "ACTIVE", "created_at": NOW,
                                     "updated_at": NOW})  # fmt: skip
        before = _catalog(conn)

    result = postgres.alembic("upgrade", "head", database=db)

    assert result.returncode != 0
    assert f"{table}_name_no_credential" in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [PREVIOUS_REVISION]
        assert _catalog(conn) == before


def test_downgrade_stops_on_an_audit_row_naming_an_m2_resource(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M2_REVISION, database=db), "upgrade M2")
    with postgres.connect_migrator(db) as conn:
        tenant_id = _id()
        _insert(conn, "tenants", {"id": tenant_id, "name": _unique("t"), "status": "ACTIVE",
                                  "created_at": NOW})  # fmt: skip
        _insert(conn, "audit_events", {"id": _id(), "tenant_id": tenant_id, "created_at": NOW,
                                       "actor_type": "operator", "action": "policy.created",
                                       "resource_type": "policy_version", "resource_id": _id(),
                                       "correlation_id": _unique("req")})  # fmt: skip
        before = _catalog(conn)

    result = postgres.alembic("downgrade", PREVIOUS_REVISION, database=db)

    assert result.returncode != 0
    assert "audit_events_resource_type_valid" in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M2_REVISION]
        assert _catalog(conn) == before


def test_alembic_check_sees_drift_in_an_m2_index_and_foreign_key(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")
    _ok(postgres.alembic("check", database=db), "alembic check")
    # Committed (autocommit), because alembic check reads from another connection; undone after.
    drifts = (
        (
            "DROP INDEX agentpay.purchase_requests_tenant_agent_created_idx",
            "CREATE INDEX purchase_requests_tenant_agent_created_idx ON agentpay.purchase_requests"
            " (tenant_id, agent_id, created_at DESC, id DESC)",
        ),
        (
            "ALTER TABLE agentpay.idempotency_records"
            " DROP CONSTRAINT idempotency_records_resource_fkey",
            "ALTER TABLE agentpay.idempotency_records ADD CONSTRAINT"
            " idempotency_records_resource_fkey FOREIGN KEY (tenant_id, agent_id, resource_id)"
            " REFERENCES agentpay.purchase_requests (tenant_id, agent_id, id)"
            " ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED",
        ),
    )
    with postgres.connect_migrator(db) as conn:
        for drift, undo in drifts:
            conn.execute(drift)
            try:
                check = postgres.alembic("check", database=db)
            finally:
                conn.execute(undo)
            assert check.returncode != 0, drift
            assert "New upgrade operations detected" in check.stdout + check.stderr, drift
    _ok(postgres.alembic("check", database=db), "alembic check after undo")
