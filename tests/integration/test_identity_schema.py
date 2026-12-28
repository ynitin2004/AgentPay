"""The M1 identity schema (DATA_MODEL §3 and §4) enforced by PostgreSQL, seen by ``agentpay_app``.

Task M1-03: every CHECK, UNIQUE, and foreign key rejects a violating row; the application
role has exactly the privileges DATA_MODEL §4 lists (no DELETE, column-limited UPDATE,
append-only event tables); the trigger keeps revoked agents and credentials revoked; and the
SQLAlchemy tables in ``agentpay.infrastructure.db.tables`` match the migration.
Task M1-14: the application role cannot execute a function the migration role creates
unless it is granted EXECUTE.

Every test that writes runs inside a transaction that is rolled back, so the session
database stays empty for the other tests. Each expected violation runs in its own savepoint
and is identified by the constraint name PostgreSQL reports, never by message text.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb
from sqlalchemy import create_engine
from sqlalchemy import text as sa_text

from agentpay.infrastructure.db import tables
from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 17, 9, 0, tzinfo=UTC)
IDENTITY_TABLES = (
    "tenants",
    "agents",
    "agent_credentials",
    "human_principals",
    "tenant_memberships",
)
EVENT_TABLES = ("audit_events", "security_events")
ALL_TABLES = IDENTITY_TABLES + EVENT_TABLES
# Revision f4472ce48603 (DATA_MODEL §16); their rules are tests/integration/test_m2_schema.py's.
M2_TABLES = (
    "spending_policies",
    "policy_versions",
    "policy_limits",
    "purchase_requests",
    "idempotency_records",
)
# Revision f86fd9327d90 (DATA_MODEL §17); their rules are tests/integration/test_m3_schema.py's.
M3_TABLES = ("budget_buckets", "spending_reservations")
# Revision 69a91957fb9a (DATA_MODEL §18); its rules are tests/integration/test_m4_schema.py's.
M4_TABLES = ("approvals",)
# Revision 3ce4f2d51d45 (DATA_MODEL §19); its rules are tests/integration/test_m5_schema.py's.
M5_TABLES = ("authorization_grants", "execution_attempts")
# Revision 083e20abea67 (DATA_MODEL §20); its rules are tests/integration/test_m6_schema.py's.
M6_TABLES = ("outbox_events", "consumer_inbox")
# Revision 054dda388d6a (DATA_MODEL §22); its rules are tests/integration/test_m8_schema.py's.
M8_TABLES = ("webhook_endpoints", "webhook_deliveries")
SCHEMA_TABLES = ALL_TABLES + M2_TABLES + M3_TABLES + M4_TABLES + M5_TABLES + M6_TABLES + M8_TABLES
IDENTITY_REVISION = "18bb3aa4fb5a"
FUNCTION_DEFAULT_REVISION = "da22c6d2308c"
HARDENING_REVISION = "4f0ffc4a5b5a"
# Not NFC (M1-22): a decomposed e-acute, and the Kelvin sign that NFC maps to "K".
NFD_NAME = "Cafe" + chr(0x0301)
KELVIN_SIGN_NAME = chr(0x212A) + "elvin"

Row = dict[str, Any]


# ---- helpers ---------------------------------------------------------------------------------


def _new_id() -> uuid.UUID:
    return uuid.uuid4()


def _unique(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    columns = list(row)
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
        ),
        dict(row),
    )


def _rejected(
    conn: psycopg.Connection,
    error: type[psycopg.Error],
    constraint: str,
    statement: sql.SQL | sql.Composed | str,
    params: Mapping[str, Any] | None = None,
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


def _denied(
    conn: psycopg.Connection, statement: sql.SQL | sql.Composed | str, params: Any = None
) -> None:
    with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
        conn.execute(statement, params)


def _update(table: str, assignments: str, where: str = "id = %(id)s") -> sql.Composed:
    # Only test-authored literals are interpolated here; values travel as parameters.
    return sql.SQL("UPDATE {} SET " + assignments + " WHERE " + where).format(  # noqa: S608
        sql.Identifier(SCHEMA, table)
    )


# ---- valid rows ------------------------------------------------------------------------------


@dataclass
class World:
    """One valid row in each identity table, inserted by the application role."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    credential_id: uuid.UUID
    principal_id: uuid.UUID
    membership_id: uuid.UUID
    audit_id: uuid.UUID
    security_event_id: uuid.UUID

    def tenant(self, **overrides: Any) -> Row:
        row: Row = {"id": _new_id(), "name": _unique("tenant"), "status": "ACTIVE"}
        row["created_at"] = NOW
        return {**row, **overrides}

    def agent(self, **overrides: Any) -> Row:
        row: Row = {
            "id": _new_id(),
            "tenant_id": self.tenant_id,
            "name": _unique("agent"),
            "status": "ACTIVE",
            "created_at": NOW,
            "updated_at": NOW,
            "revoked_at": None,
        }
        return {**row, **overrides}

    def new_agent(self, tenant_id: uuid.UUID | None = None) -> uuid.UUID:
        row = self.agent(tenant_id=tenant_id or self.tenant_id)
        _insert(self.conn, "agents", row)
        return uuid.UUID(str(row["id"]))

    def credential(self, agent_id: uuid.UUID | None = None, **overrides: Any) -> Row:
        """A valid current credential; by default for a new agent that has none yet."""
        row: Row = {
            "id": _new_id(),
            "tenant_id": self.tenant_id,
            "agent_id": agent_id or self.new_agent(),
            "credential_hash": uuid.uuid4().bytes + uuid.uuid4().bytes,
            "hash_key_id": "local",
            "scopes": ["purchase:create", "purchase:read"],
            "replaces_credential_id": None,
            "created_at": NOW,
            "expires_at": NOW + timedelta(days=90),
            "revoked_at": None,
            "revocation_reason": None,
            "last_used_at": None,
        }
        return {**row, **overrides}

    def principal(self, **overrides: Any) -> Row:
        row: Row = {
            "id": _new_id(),
            "issuer": "https://issuer.example.test",
            "subject": _unique("subject"),
            "platform_admin": False,
            "created_at": NOW,
            "updated_at": NOW,
        }
        return {**row, **overrides}

    def new_principal(self) -> uuid.UUID:
        row = self.principal()
        _insert(self.conn, "human_principals", row)
        return uuid.UUID(str(row["id"]))

    def membership(self, **overrides: Any) -> Row:
        row: Row = {
            "id": _new_id(),
            "tenant_id": self.tenant_id,
            "human_principal_id": overrides.pop("human_principal_id", None) or self.new_principal(),
            "tenant_admin": True,
            "approver": False,
            "created_at": NOW,
            "updated_at": NOW,
        }
        return {**row, **overrides}

    def audit(self, **overrides: Any) -> Row:
        row: Row = {
            "id": _new_id(),
            "tenant_id": self.tenant_id,
            "created_at": NOW,
            "actor_type": "human",
            "actor_id": self.principal_id,
            "action": "agent.created",
            "resource_type": "agent",
            "resource_id": self.agent_id,
            "correlation_id": "corr-0001",
            "metadata": Jsonb({"name": "agent"}),
        }
        return {**row, **overrides}

    def security_event(self, **overrides: Any) -> Row:
        row: Row = {
            "id": _new_id(),
            "created_at": NOW,
            "reason": "unknown_credential",
            "principal_type": "agent",
            "credential_id": _new_id(),
            "human_issuer": None,
            "human_subject": None,
            "request_method": "GET",
            "request_path": "/v1/agents/me",
            "client_address": "127.0.0.1",
            "correlation_id": "corr-0001",
        }
        return {**row, **overrides}

    def row(self, table: str, **overrides: Any) -> Row:
        builders: dict[str, Callable[..., Row]] = {
            "tenants": self.tenant,
            "agents": self.agent,
            "agent_credentials": self.credential,
            "human_principals": self.principal,
            "tenant_memberships": self.membership,
            "audit_events": self.audit,
            "security_events": self.security_event,
        }
        return builders[table](**overrides)


@pytest.fixture
def world(app: psycopg.Connection) -> Iterator[World]:
    """Valid rows in every table, inserted as ``agentpay_app``; rolled back afterwards."""
    with app.transaction(force_rollback=True):
        tenant_id, agent_id, credential_id = _new_id(), _new_id(), _new_id()
        principal_id, membership_id = _new_id(), _new_id()
        w = World(
            conn=app,
            tenant_id=tenant_id,
            agent_id=agent_id,
            credential_id=credential_id,
            principal_id=principal_id,
            membership_id=membership_id,
            audit_id=_new_id(),
            security_event_id=_new_id(),
        )
        _insert(app, "tenants", w.tenant(id=tenant_id))
        _insert(app, "agents", w.agent(id=agent_id))
        _insert(app, "agent_credentials", w.credential(agent_id, id=credential_id))
        _insert(app, "human_principals", w.principal(id=principal_id))
        _insert(
            app,
            "tenant_memberships",
            w.membership(id=membership_id, human_principal_id=principal_id),
        )
        _insert(app, "audit_events", w.audit(id=w.audit_id))
        _insert(app, "security_events", w.security_event(id=w.security_event_id))
        yield w


def _revoke_credential(w: World, credential_id: uuid.UUID, reason: str) -> None:
    w.conn.execute(
        _update("agent_credentials", "revoked_at = %(at)s, revocation_reason = %(reason)s"),
        {"id": credential_id, "at": NOW + timedelta(hours=1), "reason": reason},
    )


# ---- metadata matches the migration ----------------------------------------------------------

_CATALOG_COLUMNS = """
SELECT c.relname, a.attnum, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull,
       pg_get_expr(d.adbin, d.adrelid)
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE n.nspname = %s AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY c.relname, a.attnum
"""
_CATALOG_CONSTRAINTS = """
SELECT c.relname, k.conname, k.contype, pg_get_constraintdef(k.oid)
FROM pg_catalog.pg_constraint k
JOIN pg_catalog.pg_class c ON c.oid = k.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %s
ORDER BY 1, 2
"""
_CATALOG_INDEXES = (
    "SELECT tablename, indexname, indexdef FROM pg_catalog.pg_indexes"
    " WHERE schemaname = %s ORDER BY 1, 2"
)


def _catalog(conn: psycopg.Connection) -> dict[str, list[tuple[Any, ...]]]:
    return {
        name: [tuple(r) for r in conn.execute(query, (SCHEMA,))]
        for name, query in (
            ("columns", _CATALOG_COLUMNS),
            ("constraints", _CATALOG_CONSTRAINTS),
            ("indexes", _CATALOG_INDEXES),
        )
    }


def test_sqlalchemy_tables_build_the_same_catalog_as_the_migration(
    postgres: PostgresInstance, fresh_database: str, migrator: psycopg.Connection
) -> None:
    engine = create_engine(
        postgres.settings({"postgres_db": fresh_database}).migration_database_url()
    )
    try:
        with engine.begin() as connection:
            connection.execute(sa_text(f"CREATE SCHEMA {SCHEMA}"))
            tables.metadata.create_all(connection)
    finally:
        engine.dispose()

    with postgres.connect_migrator(fresh_database) as built_from_metadata:
        expected = _catalog(built_from_metadata)
    migrated = _catalog(migrator)

    assert {r[0] for r in migrated["columns"]} == set(SCHEMA_TABLES)
    for part in ("columns", "constraints", "indexes"):
        assert migrated[part] == expected[part], part


def test_alembic_check_finds_no_difference_between_metadata_and_the_migrated_database(
    postgres: PostgresInstance,
) -> None:
    result = postgres.alembic("check")

    assert result.returncode == 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    assert "No new upgrade operations detected" in result.stdout + result.stderr


def test_metadata_names_every_table_the_migration_creates(migrator: psycopg.Connection) -> None:
    migrated = {
        r[0]
        for r in migrator.execute(
            "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = %s", (SCHEMA,)
        )
    }
    assert migrated == {t.name for t in tables.metadata.sorted_tables} == set(SCHEMA_TABLES)


# ---- valid rows are accepted -----------------------------------------------------------------


def test_the_application_role_can_insert_and_read_a_valid_row_in_every_table(
    world: World,
) -> None:
    for table, row_id in (
        ("tenants", world.tenant_id),
        ("agents", world.agent_id),
        ("agent_credentials", world.credential_id),
        ("human_principals", world.principal_id),
        ("tenant_memberships", world.membership_id),
        ("audit_events", world.audit_id),
        ("security_events", world.security_event_id),
    ):
        found = world.conn.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE id = %s").format(sql.Identifier(SCHEMA, table)),
            (row_id,),
        ).fetchone()
        assert found == (1,), table


def test_column_defaults_fill_flags_and_metadata(world: World) -> None:
    principal_id = _new_id()
    world.conn.execute(
        "INSERT INTO agentpay.human_principals (id, issuer, subject, created_at, updated_at)"
        " VALUES (%s, 'https://issuer.example.test', %s, %s, %s)",
        (principal_id, _unique("subject"), NOW, NOW),
    )
    membership_id = _new_id()
    world.conn.execute(
        "INSERT INTO agentpay.tenant_memberships"
        " (id, tenant_id, human_principal_id, approver, created_at, updated_at)"
        " VALUES (%s, %s, %s, true, %s, %s)",
        (membership_id, world.tenant_id, principal_id, NOW, NOW),
    )
    audit_id = _new_id()
    world.conn.execute(
        "INSERT INTO agentpay.audit_events"
        " (id, tenant_id, created_at, actor_type, action, correlation_id)"
        " VALUES (%s, %s, %s, 'operator', 'membership.role_granted', 'corr-0002')",
        (audit_id, world.tenant_id, NOW),
    )

    assert world.conn.execute(
        "SELECT platform_admin FROM agentpay.human_principals WHERE id = %s", (principal_id,)
    ).fetchone() == (False,)
    assert world.conn.execute(
        "SELECT tenant_admin FROM agentpay.tenant_memberships WHERE id = %s", (membership_id,)
    ).fetchone() == (False,)
    assert world.conn.execute(
        "SELECT metadata FROM agentpay.audit_events WHERE id = %s", (audit_id,)
    ).fetchone() == ({},)


# ---- CHECK constraints -----------------------------------------------------------------------

CHECK_CASES: list[tuple[str, str, dict[str, Any]]] = [
    ("tenants", "tenants_name_length", {"name": ""}),
    ("tenants", "tenants_name_length", {"name": "x" * 101}),
    ("tenants", "tenants_name_chars", {"name": " leading"}),
    ("tenants", "tenants_name_chars", {"name": "trailing "}),
    ("tenants", "tenants_name_chars", {"name": "tab\tinside"}),
    ("tenants", "tenants_name_chars", {"name": "new\nline"}),
    ("tenants", "tenants_name_chars", {"name": "bell\x07"}),
    ("tenants", "tenants_name_chars", {"name": NFD_NAME}),  # M1-22
    # ADR-089 (f4472ce48603): agp_ anywhere in a name, in any letter case.
    ("tenants", "tenants_name_no_credential", {"name": "xagp_y"}),
    ("tenants", "tenants_name_no_credential", {"name": "AGP_"}),
    ("tenants", "tenants_status_valid", {"status": "SUSPENDED"}),
    ("tenants", "tenants_status_valid", {"status": "active"}),
    ("agents", "agents_name_length", {"name": ""}),
    ("agents", "agents_name_length", {"name": "x" * 101}),
    ("agents", "agents_name_chars", {"name": " agent"}),
    ("agents", "agents_name_chars", {"name": "agent\x1b"}),
    ("agents", "agents_name_chars", {"name": KELVIN_SIGN_NAME}),
    ("agents", "agents_name_chars", {"name": NFD_NAME}),
    ("agents", "agents_name_no_credential", {"name": "agp_" + "A" * 40}),
    ("agents", "agents_name_no_credential", {"name": "my aGp_ bot"}),
    ("agents", "agents_status_valid", {"status": "DELETED"}),
    ("agents", "agents_revoked_at_matches_status", {"status": "REVOKED", "revoked_at": None}),
    ("agents", "agents_revoked_at_matches_status", {"status": "ACTIVE", "revoked_at": NOW}),
    ("agents", "agents_revoked_at_matches_status", {"status": "SUSPENDED", "revoked_at": NOW}),
    ("agent_credentials", "agent_credentials_hash_length", {"credential_hash": b"\x00" * 31}),
    ("agent_credentials", "agent_credentials_hash_length", {"credential_hash": b"\x00" * 33}),
    ("agent_credentials", "agent_credentials_hash_length", {"credential_hash": b""}),
    ("agent_credentials", "agent_credentials_hash_key_id_format", {"hash_key_id": ""}),
    ("agent_credentials", "agent_credentials_hash_key_id_format", {"hash_key_id": "Local"}),
    ("agent_credentials", "agent_credentials_hash_key_id_format", {"hash_key_id": "-local"}),
    ("agent_credentials", "agent_credentials_hash_key_id_format", {"hash_key_id": "k" * 17}),
    ("agent_credentials", "agent_credentials_scopes_valid", {"scopes": ["purchase:delete"]}),
    ("agent_credentials", "agent_credentials_scopes_valid", {"scopes": ["purchase:read", None]}),
    ("agent_credentials", "agent_credentials_scopes_valid", {"scopes": ["purchase:read"] * 17}),
    # Array literals with a lower bound other than 1 (M1-22); psycopg sends a str untyped.
    ("agent_credentials", "agent_credentials_scopes_valid", {"scopes": "[0:0]={purchase:read}"}),
    ("agent_credentials", "agent_credentials_scopes_valid", {"scopes": "[2:2]={purchase:read}"}),
    # Multi-dimensional arrays are refused by the CHECK by name (M1-22-O1, M1-23).
    ("agent_credentials", "agent_credentials_scopes_valid", {"scopes": "{{purchase:read}}"}),
    (
        "agent_credentials",
        "agent_credentials_scopes_valid",
        {"scopes": "[0:0][1:1]={{purchase:read}}"},
    ),
    (
        "agent_credentials",
        "agent_credentials_lifetime",
        {"created_at": "infinity", "expires_at": "infinity"},
    ),
    (
        "agent_credentials",
        "agent_credentials_lifetime",
        {"created_at": "-infinity", "expires_at": "-infinity"},
    ),
    ("agent_credentials", "agent_credentials_lifetime", {"expires_at": "infinity"}),
    (
        "agent_credentials",
        "agent_credentials_lifetime",
        {"expires_at": NOW + timedelta(hours=24) - timedelta(microseconds=1)},
    ),
    (
        "agent_credentials",
        "agent_credentials_lifetime",
        {"expires_at": NOW + timedelta(days=365, microseconds=1)},
    ),
    ("agent_credentials", "agent_credentials_lifetime", {"expires_at": NOW - timedelta(days=1)}),
    (
        "agent_credentials",
        "agent_credentials_revocation_reason_valid",
        {"revoked_at": NOW, "revocation_reason": "EXPIRED"},
    ),
    (
        "agent_credentials",
        "agent_credentials_revocation_consistent",
        {"revoked_at": NOW, "revocation_reason": None},
    ),
    (
        "agent_credentials",
        "agent_credentials_revocation_consistent",
        {"revoked_at": None, "revocation_reason": "ROTATED"},
    ),
    ("human_principals", "human_principals_issuer_length", {"issuer": ""}),
    ("human_principals", "human_principals_issuer_length", {"issuer": "i" * 256}),
    ("human_principals", "human_principals_subject_length", {"subject": ""}),
    ("human_principals", "human_principals_subject_length", {"subject": "s" * 256}),
    ("human_principals", "human_principals_no_control_chars", {"issuer": "https://issuer\x01"}),
    ("human_principals", "human_principals_no_control_chars", {"subject": "user\r\n"}),
    (
        "tenant_memberships",
        "tenant_memberships_has_role",
        {"tenant_admin": False, "approver": False},
    ),
    # 'system' is an actor from f86fd9327d90 (ADR-096).
    ("audit_events", "audit_events_actor_type_valid", {"actor_type": "janitor"}),
    (
        "audit_events",
        "audit_events_actor_id_matches_type",
        {"actor_type": "operator", "actor_id": uuid.UUID(int=1)},
    ),
    (
        "audit_events",
        "audit_events_actor_id_matches_type",
        {"actor_type": "human", "actor_id": None},
    ),
    ("audit_events", "audit_events_action_format", {"action": "agent"}),
    ("audit_events", "audit_events_action_format", {"action": "Agent.created"}),
    ("audit_events", "audit_events_action_format", {"action": "agent..created"}),
    ("audit_events", "audit_events_action_format", {"action": "agent.created "}),
    ("audit_events", "audit_events_resource_type_valid", {"resource_type": "credential"}),
    ("audit_events", "audit_events_correlation_id_format", {"correlation_id": ""}),
    ("audit_events", "audit_events_correlation_id_format", {"correlation_id": "-starts-badly"}),
    ("audit_events", "audit_events_correlation_id_format", {"correlation_id": "has space"}),
    ("audit_events", "audit_events_correlation_id_format", {"correlation_id": "c" * 129}),
    # ADR-069 (M1-22): agp_ anywhere, in any letter case.
    (
        "audit_events",
        "audit_events_correlation_id_format",
        {"correlation_id": f"agp_{uuid.UUID(int=7)}_{'A' * 43}"},
    ),
    ("audit_events", "audit_events_correlation_id_format", {"correlation_id": "req.AGP_x"}),
    ("audit_events", "audit_events_correlation_id_format", {"correlation_id": "x-aGp_"}),
    ("audit_events", "audit_events_metadata_object", {"metadata": Jsonb(["a", "b"])}),
    ("audit_events", "audit_events_metadata_object", {"metadata": Jsonb("text")}),
    ("audit_events", "audit_events_metadata_size", {"metadata": Jsonb({"k": "x" * 8200})}),
    ("security_events", "security_events_reason_valid", {"reason": "something_else"}),
    ("security_events", "security_events_principal_type_valid", {"principal_type": "operator"}),
    (
        "security_events",
        "security_events_human_pair",
        {"human_issuer": "https://issuer.example.test", "human_subject": None},
    ),
    (
        "security_events",
        "security_events_human_pair",
        {"human_issuer": None, "human_subject": "someone"},
    ),
    (
        "security_events",
        "security_events_human_lengths",
        {"human_issuer": "i" * 256, "human_subject": "someone"},
    ),
    (
        "security_events",
        "security_events_human_lengths",
        {"human_issuer": "https://issuer.example.test", "human_subject": "s" * 256},
    ),
    ("security_events", "security_events_method_format", {"request_method": "get"}),
    ("security_events", "security_events_method_format", {"request_method": "X" * 17}),
    ("security_events", "security_events_method_format", {"request_method": ""}),
    ("security_events", "security_events_path_length", {"request_path": "/" * 2049}),
    # ADR-072 (M1-23): agp_ anywhere in the path, in any letter case.
    ("security_events", "security_events_path_no_credential", {"request_path": "/v1/agp_x"}),
    ("security_events", "security_events_path_no_credential", {"request_path": "/v1/%0AGP_"}),
    ("security_events", "security_events_path_no_credential", {"request_path": "/aGp_"}),
    ("security_events", "security_events_correlation_id_format", {"correlation_id": ""}),
    ("security_events", "security_events_correlation_id_format", {"correlation_id": "a/b"}),
    (
        "security_events",
        "security_events_correlation_id_format",
        {"correlation_id": f"agp_{uuid.UUID(int=7)}_{'A' * 43}"},
    ),
    ("security_events", "security_events_correlation_id_format", {"correlation_id": "Agp_1"}),
]
# Needs the row's own id, so it is a separate test below.
SELF_REPLACING = "agent_credentials_not_self_replacing"


@pytest.mark.parametrize(
    ("table", "constraint", "overrides"),
    CHECK_CASES,
    ids=[f"{c}-{i}" for i, (_, c, _o) in enumerate(CHECK_CASES)],
)
def test_check_constraint_rejects_a_violating_row(
    world: World, table: str, constraint: str, overrides: dict[str, Any]
) -> None:
    _insert_rejected(world.conn, table, world.row(table, **overrides), constraint)


def test_every_check_constraint_has_a_rejection_case(migrator: psycopg.Connection) -> None:
    declared = {
        r[0]
        for r in migrator.execute(
            "SELECT k.conname FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace"
            " JOIN pg_catalog.pg_class c ON c.oid = k.conrelid"
            " WHERE n.nspname = %s AND k.contype = 'c' AND c.relname = ANY(%s)",
            (SCHEMA, list(ALL_TABLES)),
        )
    }
    assert declared == {constraint for _, constraint, _ in CHECK_CASES} | {SELF_REPLACING}


def test_the_m1_22_checks_still_accept_what_they_should(world: World) -> None:
    # The tightened CHECKs refuse only what they target: NFC non-ASCII names, an empty scope
    # list (no lower bound, so the comparison is null), and IDs that mention agp without the
    # underscore are all accepted.
    conn = world.conn
    _insert(conn, "tenants", world.tenant(name=f"Caf{chr(0xE9)} {_unique('t')}"))
    _insert(conn, "agents", world.agent(name=f"Ünïcode {_unique('a')}"))
    _insert(conn, "agent_credentials", world.credential(scopes=[]))
    _insert(conn, "agent_credentials", world.credential(scopes=["purchase:read"]))
    for correlation_id in ("agp", "agp-1", "agp.x", "x_agp", "a_g_p_"):
        _insert(conn, "audit_events", world.audit(correlation_id=correlation_id))
        _insert(conn, "security_events", world.security_event(correlation_id=correlation_id))


def test_a_credential_cannot_replace_itself(world: World) -> None:
    row = world.credential()
    row["replaces_credential_id"] = row["id"]
    _insert_rejected(world.conn, "agent_credentials", row, SELF_REPLACING)


def test_boundary_values_are_accepted(world: World) -> None:
    _insert(world.conn, "tenants", world.tenant(name="x" * 100))
    _insert(world.conn, "tenants", world.tenant(name="Ünïcode name, inner  spaces"))
    _insert(world.conn, "agents", world.agent(name="a"))
    _insert(
        world.conn,
        "agent_credentials",
        world.credential(expires_at=NOW + timedelta(days=1), hash_key_id="k" * 16, scopes=[]),
    )
    _insert(world.conn, "agent_credentials", world.credential(expires_at=NOW + timedelta(days=365)))
    _insert(world.conn, "human_principals", world.principal(issuer="i" * 255, subject="s" * 255))
    _insert(world.conn, "audit_events", world.audit(correlation_id="c" * 128, action="a.b.c"))
    _insert(
        world.conn,
        "security_events",
        world.security_event(
            reason="platform_admin_revoked",
            principal_type=None,
            credential_id=None,
            human_issuer="https://issuer.example.test",
            human_subject="someone",
            request_method=None,
            request_path=None,
            client_address=None,
            correlation_id=str(uuid.uuid4()),
        ),
    )


# ---- credential lifetime does not depend on the session TimeZone -----------------------------

# America/New_York changes offset at 2026-11-01 06:00 UTC (fall back) and 2027-03-14 07:00 UTC
# (spring forward). Calendar arithmetic (`+ interval '1 day'`) in that zone gives 25 h or 23 h
# across those instants; the lifetime bounds are fixed hours, so they must not.
LIFETIME_MIN = timedelta(hours=24)
LIFETIME_MAX = timedelta(hours=8760)
DST_CREATED_AT: dict[str, tuple[datetime, str]] = {
    "1-day-over-fall-back": (datetime(2026, 10, 31, 16, 0, tzinfo=UTC), "1 day"),
    "1-day-over-spring-forward": (datetime(2027, 3, 13, 17, 0, tzinfo=UTC), "1 day"),
    "365-days-over-fall-back-only": (datetime(2026, 3, 10, 16, 0, tzinfo=UTC), "365 days"),
    "365-days-over-spring-forward-only": (datetime(2026, 11, 5, 17, 0, tzinfo=UTC), "365 days"),
}


def _lifetime_accepted(w: World, created_at: datetime, expires_at: datetime) -> bool:
    row = w.credential(created_at=created_at, expires_at=expires_at)
    try:
        with w.conn.transaction():
            _insert(w.conn, "agent_credentials", row)
    except errors.CheckViolation as rejected:
        assert rejected.diag.constraint_name == "agent_credentials_lifetime"
        return False
    return True


@pytest.mark.parametrize("timezone", ["UTC", "America/New_York"])
@pytest.mark.parametrize("case", list(DST_CREATED_AT))
def test_credential_lifetime_bounds_are_exact_hours_in_any_session_timezone(
    world: World, timezone: str, case: str
) -> None:
    created_at, calendar_span = DST_CREATED_AT[case]
    # SET LOCAL lasts until the world fixture's transaction is rolled back.
    world.conn.execute(sql.SQL("SET LOCAL TimeZone = {}").format(sql.Literal(timezone)))
    assert world.conn.execute("SHOW TimeZone").fetchone() == (timezone,)

    # The case really crosses one DST change: calendar arithmetic in New York is off by 1 h.
    calendar = world.conn.execute(
        "SELECT (%s::timestamptz + %s::interval) - %s::timestamptz",
        (created_at, calendar_span, created_at),
    ).fetchone()
    assert calendar is not None
    fixed = LIFETIME_MIN if calendar_span == "1 day" else LIFETIME_MAX
    if timezone == "UTC":
        assert calendar[0] == fixed
    else:
        assert abs(calendar[0] - fixed) == timedelta(hours=1)

    us = timedelta(microseconds=1)
    outcomes = {
        "min": _lifetime_accepted(world, created_at, created_at + LIFETIME_MIN),
        "min - 1us": _lifetime_accepted(world, created_at, created_at + LIFETIME_MIN - us),
        "max": _lifetime_accepted(world, created_at, created_at + LIFETIME_MAX),
        "max + 1us": _lifetime_accepted(world, created_at, created_at + LIFETIME_MAX + us),
    }
    assert outcomes == {"min": True, "min - 1us": False, "max": True, "max + 1us": False}


# ---- UNIQUE constraints and unique indexes ---------------------------------------------------


@pytest.mark.parametrize("table", ALL_TABLES)
def test_primary_key_rejects_a_duplicate_id(world: World, table: str) -> None:
    existing = {
        "tenants": world.tenant_id,
        "agents": world.agent_id,
        "agent_credentials": world.credential_id,
        "human_principals": world.principal_id,
        "tenant_memberships": world.membership_id,
        "audit_events": world.audit_id,
        "security_events": world.security_event_id,
    }[table]
    _insert_rejected(
        world.conn, table, world.row(table, id=existing), f"{table}_pkey", errors.UniqueViolation
    )


def test_tenant_names_are_unique_case_insensitively(world: World) -> None:
    _insert(world.conn, "tenants", world.tenant(name="Acme Labs"))
    _insert_rejected(
        world.conn,
        "tenants",
        world.tenant(name="ACME labs"),
        "tenants_name_ci_key",
        errors.UniqueViolation,
    )


def test_agent_names_are_unique_per_tenant_case_insensitively_revoked_included(
    world: World,
) -> None:
    other_tenant = world.tenant()
    _insert(world.conn, "tenants", other_tenant)
    _insert(world.conn, "agents", world.agent(name="Buyer", status="REVOKED", revoked_at=NOW))

    _insert_rejected(
        world.conn,
        "agents",
        world.agent(name="buyer"),
        "agents_tenant_name_ci_key",
        errors.UniqueViolation,
    )
    # The same name in another tenant is fine.
    _insert(world.conn, "agents", world.agent(name="BUYER", tenant_id=other_tenant["id"]))


def test_a_credential_hash_is_unique(world: World) -> None:
    first = world.credential()
    _insert(world.conn, "agent_credentials", first)
    _insert_rejected(
        world.conn,
        "agent_credentials",
        world.credential(credential_hash=first["credential_hash"]),
        "agent_credentials_credential_hash_key",
        errors.UniqueViolation,
    )


def test_a_credential_is_replaced_at_most_once(world: World) -> None:
    agent_id = world.new_agent()
    old = world.credential(agent_id)
    _insert(world.conn, "agent_credentials", old)
    _revoke_credential(world, old["id"], "ROTATED")
    _insert(
        world.conn,
        "agent_credentials",
        world.credential(agent_id, replaces_credential_id=old["id"]),
    )

    # Not current (rotated out), so only the "replaced once" rule can reject it.
    second_replacement = world.credential(
        agent_id,
        replaces_credential_id=old["id"],
        revoked_at=NOW + timedelta(hours=2),
        revocation_reason="ROTATED",
    )
    _insert_rejected(
        world.conn,
        "agent_credentials",
        second_replacement,
        "agent_credentials_replaces_key",
        errors.UniqueViolation,
    )


def test_issuer_and_subject_identify_one_human(world: World) -> None:
    existing = world.conn.execute(
        "SELECT issuer, subject FROM agentpay.human_principals WHERE id = %s",
        (world.principal_id,),
    ).fetchone()
    assert existing is not None
    _insert_rejected(
        world.conn,
        "human_principals",
        world.principal(issuer=existing[0], subject=existing[1]),
        "human_principals_issuer_subject_key",
        errors.UniqueViolation,
    )
    # The same subject from another issuer is another human.
    _insert(
        world.conn,
        "human_principals",
        world.principal(issuer="https://other-issuer.example.test", subject=existing[1]),
    )


def test_a_human_belongs_to_at_most_one_tenant(world: World) -> None:
    other_tenant = world.tenant()
    _insert(world.conn, "tenants", other_tenant)
    _insert_rejected(
        world.conn,
        "tenant_memberships",
        world.membership(tenant_id=other_tenant["id"], human_principal_id=world.principal_id),
        "tenant_memberships_one_tenant_per_human",
        errors.UniqueViolation,
    )


# ---- one current credential per agent (partial unique index) ---------------------------------


def test_an_agent_has_at_most_one_current_credential(world: World) -> None:
    _insert_rejected(
        world.conn,
        "agent_credentials",
        world.credential(world.agent_id),
        "agent_credentials_one_current_per_agent",
        errors.UniqueViolation,
    )


def test_a_credential_revoked_with_its_agent_still_counts_as_current(world: World) -> None:
    _insert_rejected(
        world.conn,
        "agent_credentials",
        world.credential(world.agent_id, revoked_at=NOW, revocation_reason="AGENT_REVOKED"),
        "agent_credentials_one_current_per_agent",
        errors.UniqueViolation,
    )


def test_rotating_out_the_current_credential_frees_the_slot_for_exactly_one(world: World) -> None:
    # A rotated-out credential can sit beside the current one.
    _insert(
        world.conn,
        "agent_credentials",
        world.credential(world.agent_id, revoked_at=NOW, revocation_reason="ROTATED"),
    )
    _revoke_credential(world, world.credential_id, "ROTATED")
    _insert(
        world.conn,
        "agent_credentials",
        world.credential(world.agent_id, replaces_credential_id=world.credential_id),
    )
    _insert_rejected(
        world.conn,
        "agent_credentials",
        world.credential(world.agent_id),
        "agent_credentials_one_current_per_agent",
        errors.UniqueViolation,
    )

    current = world.conn.execute(
        sql.SQL(
            "SELECT count(*) FROM agentpay.agent_credentials WHERE agent_id = %s AND ({})"
        ).format(sql.SQL(tables.CURRENT_CREDENTIAL_PREDICATE)),
        (world.agent_id,),
    ).fetchone()
    assert current == (1,)


# ---- foreign keys ----------------------------------------------------------------------------

FK_CASES: list[tuple[str, str, str]] = [
    ("agents", "agents_tenant_fkey", "tenant_id"),
    ("tenant_memberships", "tenant_memberships_tenant_fkey", "tenant_id"),
    ("tenant_memberships", "tenant_memberships_principal_fkey", "human_principal_id"),
    ("audit_events", "audit_events_tenant_fkey", "tenant_id"),
    ("agent_credentials", "agent_credentials_agent_fkey", "agent_id"),
]


@pytest.mark.parametrize(("table", "constraint", "column"), FK_CASES)
def test_foreign_key_rejects_a_dangling_reference(
    world: World, table: str, constraint: str, column: str
) -> None:
    _insert_rejected(
        world.conn,
        table,
        world.row(table, **{column: _new_id()}),
        constraint,
        errors.ForeignKeyViolation,
    )


def test_a_credentials_tenant_must_be_its_agents_tenant(world: World) -> None:
    other_tenant = world.tenant()
    _insert(world.conn, "tenants", other_tenant)
    agent_id = world.new_agent()  # in world.tenant_id

    _insert_rejected(
        world.conn,
        "agent_credentials",
        world.credential(agent_id, tenant_id=other_tenant["id"]),
        "agent_credentials_agent_fkey",
        errors.ForeignKeyViolation,
    )


def test_a_credential_can_only_replace_a_credential_of_the_same_agent(world: World) -> None:
    other_agent = world.new_agent()
    _revoke_credential(world, world.credential_id, "ROTATED")

    _insert_rejected(
        world.conn,
        "agent_credentials",
        world.credential(other_agent, replaces_credential_id=world.credential_id),
        "agent_credentials_replaces_fkey",
        errors.ForeignKeyViolation,
    )
    _insert_rejected(
        world.conn,
        "agent_credentials",
        world.credential(world.agent_id, replaces_credential_id=_new_id()),
        "agent_credentials_replaces_fkey",
        errors.ForeignKeyViolation,
    )


def test_security_events_reference_nothing(world: World) -> None:
    # credential_id is the parsed prefix of a presented credential that may not exist.
    _insert(world.conn, "security_events", world.security_event(credential_id=_new_id()))


# ---- privileges of the application role ------------------------------------------------------

UPDATABLE_COLUMNS: dict[str, set[str]] = {
    "tenants": set(),
    "agents": {"name", "status", "updated_at", "revoked_at"},
    "agent_credentials": {
        "revoked_at",
        "revocation_reason",
        "last_used_at",
        "credential_hash",
        "hash_key_id",
    },
    "human_principals": {"platform_admin", "updated_at"},
    "tenant_memberships": {"tenant_admin", "approver", "updated_at"},
    "audit_events": set(),
    "security_events": set(),
}


def test_application_role_privileges_are_exactly_data_model_section_4(
    migrator: psycopg.Connection,
) -> None:
    for table in ALL_TABLES:
        qualified = f"{SCHEMA}.{table}"
        table_privileges = migrator.execute(
            "SELECT has_table_privilege(%(r)s, %(t)s, 'SELECT'),"
            " has_table_privilege(%(r)s, %(t)s, 'INSERT'),"
            " has_table_privilege(%(r)s, %(t)s, 'UPDATE'),"
            " has_table_privilege(%(r)s, %(t)s, 'DELETE'),"
            " has_table_privilege(%(r)s, %(t)s, 'TRUNCATE'),"
            " has_table_privilege(%(r)s, %(t)s, 'REFERENCES'),"
            " has_table_privilege(%(r)s, %(t)s, 'TRIGGER')",
            {"r": APP_ROLE, "t": qualified},
        ).fetchone()
        assert table_privileges == (True, True, False, False, False, False, False), table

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


@pytest.mark.parametrize("table", ALL_TABLES)
def test_application_role_cannot_delete(world: World, table: str) -> None:
    row_id = {
        "tenants": world.tenant_id,
        "agents": world.agent_id,
        "agent_credentials": world.credential_id,
        "human_principals": world.principal_id,
        "tenant_memberships": world.membership_id,
        "audit_events": world.audit_id,
        "security_events": world.security_event_id,
    }[table]
    _denied(
        world.conn,
        sql.SQL("DELETE FROM {} WHERE id = %s").format(sql.Identifier(SCHEMA, table)),
        (row_id,),
    )


@pytest.mark.parametrize("table", ALL_TABLES)
def test_application_role_cannot_truncate(world: World, table: str) -> None:
    _denied(world.conn, sql.SQL("TRUNCATE {}").format(sql.Identifier(SCHEMA, table)))


FROZEN_COLUMN_CASES: list[tuple[str, str, Any]] = [
    ("tenants", "name", "renamed"),
    ("tenants", "status", "ACTIVE"),
    ("tenants", "id", uuid.UUID(int=7)),
    ("tenants", "created_at", NOW),
    ("agents", "id", uuid.UUID(int=7)),
    ("agents", "tenant_id", uuid.UUID(int=7)),
    ("agents", "created_at", NOW),
    ("agent_credentials", "id", uuid.UUID(int=7)),
    ("agent_credentials", "tenant_id", uuid.UUID(int=7)),
    ("agent_credentials", "agent_id", uuid.UUID(int=7)),
    ("agent_credentials", "scopes", ["purchase:read"]),
    ("agent_credentials", "expires_at", NOW + timedelta(days=365)),
    ("agent_credentials", "created_at", NOW),
    ("agent_credentials", "replaces_credential_id", None),
    ("human_principals", "id", uuid.UUID(int=7)),
    ("human_principals", "issuer", "https://other-issuer.example.test"),
    ("human_principals", "subject", "someone-else"),
    ("human_principals", "created_at", NOW),
    ("tenant_memberships", "id", uuid.UUID(int=7)),
    ("tenant_memberships", "tenant_id", uuid.UUID(int=7)),
    ("tenant_memberships", "human_principal_id", uuid.UUID(int=7)),
    ("tenant_memberships", "created_at", NOW),
    ("audit_events", "action", "agent.updated"),
    ("audit_events", "metadata", Jsonb({})),
    ("audit_events", "tenant_id", uuid.UUID(int=7)),
    ("audit_events", "created_at", NOW),
    ("security_events", "reason", "secret_mismatch"),
    ("security_events", "client_address", None),
    ("security_events", "correlation_id", "corr-0002"),
    ("security_events", "created_at", NOW),
]


@pytest.mark.parametrize(("table", "column", "value"), FROZEN_COLUMN_CASES)
def test_application_role_cannot_update_a_column_outside_its_grant(
    world: World, table: str, column: str, value: Any
) -> None:
    assert column not in UPDATABLE_COLUMNS[table]
    _denied(
        world.conn,
        sql.SQL("UPDATE {} SET {} = %s").format(
            sql.Identifier(SCHEMA, table), sql.Identifier(column)
        ),
        (value,),
    )


def test_application_role_can_update_every_granted_column(world: World) -> None:
    later = NOW + timedelta(minutes=5)
    changed = [
        world.conn.execute(
            _update("agents", "name = %(name)s, status = 'SUSPENDED', updated_at = %(at)s"),
            {"id": world.agent_id, "name": _unique("renamed"), "at": later},
        ).rowcount,
        world.conn.execute(
            _update("agents", "status = 'REVOKED', revoked_at = %(at)s, updated_at = %(at)s"),
            {"id": world.agent_id, "at": later},
        ).rowcount,
        world.conn.execute(
            _update(
                "agent_credentials",
                "credential_hash = %(hash)s, hash_key_id = 'k2', last_used_at = %(at)s",
            ),
            {"id": world.credential_id, "hash": b"\x01" * 32, "at": later},
        ).rowcount,
        world.conn.execute(
            _update(
                "agent_credentials",
                "revoked_at = %(at)s, revocation_reason = 'AGENT_REVOKED'",
            ),
            {"id": world.credential_id, "at": later},
        ).rowcount,
        world.conn.execute(
            _update("human_principals", "platform_admin = true, updated_at = %(at)s"),
            {"id": world.principal_id, "at": later},
        ).rowcount,
        world.conn.execute(
            _update(
                "tenant_memberships",
                "tenant_admin = true, approver = true, updated_at = %(at)s",
            ),
            {"id": world.membership_id, "at": later},
        ).rowcount,
    ]
    assert changed == [1] * 6


def test_application_role_can_lock_agent_and_credential_rows(world: World) -> None:
    locked = world.conn.execute(
        "SELECT a.id, c.id FROM agentpay.agents a"
        " JOIN agentpay.agent_credentials c ON c.tenant_id = a.tenant_id AND c.agent_id = a.id"
        " WHERE a.id = %s AND a.tenant_id = %s FOR UPDATE",
        (world.agent_id, world.tenant_id),
    ).fetchall()
    assert locked == [(world.agent_id, world.credential_id)]


@pytest.mark.parametrize("table", EVENT_TABLES)
def test_event_tables_are_append_only_for_the_application_role(world: World, table: str) -> None:
    row_id = world.audit_id if table == "audit_events" else world.security_event_id
    _denied(
        world.conn,
        sql.SQL("UPDATE {} SET created_at = created_at WHERE id = %s").format(
            sql.Identifier(SCHEMA, table)
        ),
        (row_id,),
    )
    _denied(
        world.conn,
        sql.SQL("DELETE FROM {} WHERE id = %s").format(sql.Identifier(SCHEMA, table)),
        (row_id,),
    )
    # Appending still works.
    _insert(world.conn, table, world.row(table))


# ---- terminal-state trigger ------------------------------------------------------------------


@pytest.fixture
def revoked_agent(world: World) -> uuid.UUID:
    world.conn.execute(
        _update("agents", "status = 'REVOKED', revoked_at = %(at)s, updated_at = %(at)s"),
        {"id": world.agent_id, "at": NOW},
    )
    return world.agent_id


@pytest.mark.parametrize(
    "assignments",
    [
        "status = 'ACTIVE', revoked_at = NULL",
        "status = 'SUSPENDED', revoked_at = NULL",
        "revoked_at = revoked_at + interval '1 second'",
    ],
)
def test_a_revoked_agent_cannot_be_reopened(
    world: World, revoked_agent: uuid.UUID, assignments: str
) -> None:
    _rejected(
        world.conn,
        errors.CheckViolation,
        "agents_revoked_is_terminal",
        _update("agents", assignments),
        {"id": revoked_agent},
    )


def test_a_revoked_agent_keeps_other_columns_writable(
    world: World, revoked_agent: uuid.UUID
) -> None:
    # The trigger guards status and revoked_at only; repeating the same values is not a reopen.
    updated = world.conn.execute(
        _update("agents", "status = 'REVOKED', updated_at = %(at)s"),
        {"id": revoked_agent, "at": NOW + timedelta(minutes=1)},
    ).rowcount
    assert updated == 1


@pytest.mark.parametrize("reason", ["ROTATED", "AGENT_REVOKED"])
@pytest.mark.parametrize(
    "assignments",
    [
        "revoked_at = NULL, revocation_reason = NULL",
        "revocation_reason = CASE revocation_reason WHEN 'ROTATED' THEN 'AGENT_REVOKED'"
        " ELSE 'ROTATED' END",
        "revoked_at = revoked_at + interval '1 second'",
    ],
)
def test_a_revoked_credential_cannot_be_reopened_or_rewritten(
    world: World, reason: str, assignments: str
) -> None:
    _revoke_credential(world, world.credential_id, reason)
    _rejected(
        world.conn,
        errors.CheckViolation,
        "agent_credentials_revoked_is_terminal",
        _update("agent_credentials", assignments),
        {"id": world.credential_id},
    )


def test_the_trigger_lets_active_rows_change(world: World) -> None:
    world.conn.execute(
        _update("agents", "status = 'SUSPENDED', updated_at = %(at)s"),
        {"id": world.agent_id, "at": NOW},
    )
    world.conn.execute(
        _update("agents", "status = 'ACTIVE', updated_at = %(at)s"),
        {"id": world.agent_id, "at": NOW},
    )
    world.conn.execute(
        _update("agent_credentials", "last_used_at = %(at)s"),
        {"id": world.credential_id, "at": NOW},
    )
    _revoke_credential(world, world.credential_id, "ROTATED")
    row = world.conn.execute(
        "SELECT a.status, c.revocation_reason FROM agentpay.agents a"
        " JOIN agentpay.agent_credentials c ON c.agent_id = a.id WHERE c.id = %s",
        (world.credential_id,),
    ).fetchone()
    assert row == ("ACTIVE", "ROTATED")


# ---- function EXECUTE (M1-14) ----------------------------------------------------------------


@pytest.fixture
def migrator_function(migrator: psycopg.Connection) -> Iterator[sql.Identifier]:
    """A function the migration role creates in schema ``agentpay`` with no explicit grant."""
    function = sql.Identifier(SCHEMA, f"probe_fn_{uuid.uuid4().hex[:12]}")
    migrator.execute(
        sql.SQL("CREATE FUNCTION {}() RETURNS int LANGUAGE sql AS 'SELECT 42'").format(function)
    )
    try:
        yield function
    finally:
        migrator.execute(sql.SQL("DROP FUNCTION IF EXISTS {}()").format(function))


def test_application_role_cannot_execute_a_migrator_function_unless_granted(
    app: psycopg.Connection, migrator: psycopg.Connection, migrator_function: sql.Identifier
) -> None:
    call = sql.SQL("SELECT {}()").format(migrator_function)
    _denied(app, call)

    migrator.execute(
        sql.SQL("GRANT EXECUTE ON FUNCTION {}() TO {}").format(
            migrator_function, sql.Identifier(APP_ROLE)
        )
    )
    assert app.execute(call).fetchone() == (42,)


def test_a_new_migrator_function_grants_execute_to_its_owner_only(
    migrator: psycopg.Connection, migrator_function: sql.Identifier
) -> None:
    acl = migrator.execute(
        "SELECT proacl::text FROM pg_catalog.pg_proc WHERE oid = %s::regprocedure",
        (migrator_function.as_string(migrator) + "()",),
    ).fetchone()
    assert acl == (f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}",)


def test_nobody_but_the_owner_can_execute_the_trigger_function(
    migrator: psycopg.Connection,
) -> None:
    row = migrator.execute(
        "SELECT p.proacl::text, pg_get_userbyid(p.proowner), p.prosecdef,"
        " has_function_privilege('public', p.oid, 'EXECUTE'),"
        " has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_catalog.pg_proc p"
        " WHERE p.oid = 'agentpay.forbid_identity_reopen()'::regprocedure",
        (APP_ROLE,),
    ).fetchone()
    assert row == (
        f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}",
        MIGRATION_ROLE,
        False,  # SECURITY INVOKER
        False,
        False,
    )


def test_the_only_functions_in_the_schema_are_the_migrations_own(
    migrator: psycopg.Connection,
) -> None:
    functions = [
        r[0]
        for r in migrator.execute(
            "SELECT p.oid::regprocedure::text FROM pg_catalog.pg_proc p"
            " JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace"
            " WHERE n.nspname = %s AND p.proname NOT LIKE 'probe\\_fn\\_%%'",
            (SCHEMA,),
        )
    ]
    assert sorted(functions) == [
        "agentpay.forbid_execution_reopen()",  # 3ce4f2d51d45
        "agentpay.forbid_grant_reopen()",  # 3ce4f2d51d45
        "agentpay.forbid_identity_reopen()",
        "agentpay.forbid_outbox_rewrite()",  # 083e20abea67
        "agentpay.forbid_purchase_request_reopen()",  # 69a91957fb9a
        "agentpay.forbid_reservation_reopen()",  # f86fd9327d90
        "agentpay.forbid_webhook_delivery_reopen()",  # 054dda388d6a
        "agentpay.forbid_webhook_endpoint_reopen()",  # 054dda388d6a
    ]


# ---- migration cycle ------------------------------------------------------------------------


def _objects(conn: psycopg.Connection) -> tuple[int, int, int]:
    row = conn.execute(
        "SELECT"
        " (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n"
        "   ON n.oid = c.relnamespace WHERE n.nspname = %(s)s),"
        " (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n"
        "   ON n.oid = p.pronamespace WHERE n.nspname = %(s)s),"
        " (SELECT count(*) FROM pg_catalog.pg_default_acl d"
        "   WHERE d.defaclobjtype = 'f' AND d.defaclnamespace = 0"
        "   AND d.defaclrole = %(r)s::regrole)",
        {"s": SCHEMA, "r": MIGRATION_ROLE},
    ).fetchone()
    assert row is not None
    return (int(row[0]), int(row[1]), int(row[2]))


def _ok(result: Any, what: str) -> None:
    assert result.returncode == 0, (
        f"{what} exited {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


def test_each_downgrade_removes_exactly_what_its_upgrade_added(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")
    with postgres.connect_migrator(db) as conn:
        tables_and_indexes, functions, function_defaults = _objects(conn)
        # forbid_identity_reopen, forbid_reservation_reopen (f86fd9327d90),
        # forbid_purchase_request_reopen (69a91957fb9a), forbid_grant_reopen and
        # forbid_execution_reopen (3ce4f2d51d45), forbid_outbox_rewrite (083e20abea67),
        # forbid_webhook_endpoint_reopen and forbid_webhook_delivery_reopen (054dda388d6a).
        assert functions == 8
        assert function_defaults == 1
        assert tables_and_indexes > len(ALL_TABLES)

    _ok(postgres.alembic("downgrade", FUNCTION_DEFAULT_REVISION, database=db), "downgrade -1")
    with postgres.connect_migrator(db) as conn:
        assert _objects(conn) == (0, 0, 1)

    _ok(postgres.alembic("downgrade", "base", database=db), "downgrade base")
    with postgres.connect_migrator(db) as conn:
        # No pg_default_acl row: the downgrade restored PostgreSQL's built-in default.
        row = conn.execute(
            "SELECT count(*) FROM pg_catalog.pg_default_acl WHERE defaclrole = %s::regrole",
            (MIGRATION_ROLE,),
        ).fetchone()
        assert row == (0,)

    # To head, where the counts were taken: f4472ce48603, f86fd9327d90, 69a91957fb9a,
    # 3ce4f2d51d45, 083e20abea67 and 054dda388d6a add relations (and every function but
    # forbid_identity_reopen) after the identity ones.
    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade again")
    with postgres.connect_migrator(db) as conn:
        assert _objects(conn) == (tables_and_indexes, 8, 1)


# ---- M1-22 schema hardening (4f0ffc4a5b5a) ---------------------------------------------------

HARDENED = {
    "tenants_name_chars": "IS NFC NORMALIZED",
    "agents_name_chars": "IS NFC NORMALIZED",
    "agent_credentials_scopes_valid": "array_lower(scopes, 1) = 1",
    "agent_credentials_lifetime": "isfinite(expires_at)",
    "audit_events_correlation_id_format": "!~* 'agp_'",
    "security_events_correlation_id_format": "!~* 'agp_'",
}


def _check_definitions(conn: psycopg.Connection) -> dict[str, str]:
    return {
        str(r[0]): str(r[1])
        for r in conn.execute(
            "SELECT k.conname, pg_get_constraintdef(k.oid) FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace"
            " WHERE n.nspname = %s AND k.contype = 'c'",
            (SCHEMA,),
        )
    }


def _versions(conn: psycopg.Connection) -> list[str]:
    return [str(r[0]) for r in conn.execute("SELECT version_num FROM public.alembic_version")]


def test_hardening_upgrade_and_downgrade_swap_exactly_six_checks(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", IDENTITY_REVISION, database=db), "upgrade identity")
    with postgres.connect_migrator(db) as conn:
        before = _check_definitions(conn)
        catalog_before = _catalog(conn)

    _ok(postgres.alembic("upgrade", HARDENING_REVISION, database=db), "upgrade hardening")
    with postgres.connect_migrator(db) as conn:
        after = _check_definitions(conn)
        assert _versions(conn) == [HARDENING_REVISION]
    assert after.keys() == before.keys()
    changed = {name for name in before if before[name] != after[name]}
    assert changed == set(HARDENED)
    for name, fragment in HARDENED.items():
        assert fragment in after[name], (name, after[name])
        assert fragment not in before[name], (name, before[name])

    _ok(postgres.alembic("downgrade", IDENTITY_REVISION, database=db), "downgrade hardening")
    with postgres.connect_migrator(db) as conn:
        assert _check_definitions(conn) == before
        assert _catalog(conn) == catalog_before
        assert _versions(conn) == [IDENTITY_REVISION]

    _ok(postgres.alembic("upgrade", HARDENING_REVISION, database=db), "upgrade hardening again")
    with postgres.connect_migrator(db) as conn:
        assert _check_definitions(conn) == after


def _seed_tenant_and_agent(conn: psycopg.Connection) -> tuple[uuid.UUID, uuid.UUID]:
    tenant_id, agent_id = _new_id(), _new_id()
    _insert(conn, "tenants", {"id": tenant_id, "name": _unique("t"), "status": "ACTIVE",
                              "created_at": NOW})  # fmt: skip
    _insert(
        conn,
        "agents",
        {"id": agent_id, "tenant_id": tenant_id, "name": _unique("a"), "status": "ACTIVE",
         "created_at": NOW, "updated_at": NOW, "revoked_at": None},
    )  # fmt: skip
    return tenant_id, agent_id


@pytest.mark.parametrize(
    ("table", "constraint"),
    [
        ("agent_credentials", "agent_credentials_lifetime"),
        ("tenants", "tenants_name_chars"),
        ("security_events", "security_events_correlation_id_format"),
    ],
)
def test_hardening_upgrade_refuses_an_existing_row_that_breaks_a_new_rule(
    postgres: PostgresInstance, fresh_database: str, table: str, constraint: str
) -> None:
    # A row stored under 18bb3aa4fb5a that the new CHECK refuses stops the upgrade, which rolls
    # back as a whole; no constraint is left NOT VALID or half-replaced.
    db = fresh_database
    _ok(postgres.alembic("upgrade", IDENTITY_REVISION, database=db), "upgrade identity")
    with postgres.connect_migrator(db) as conn:
        tenant_id, agent_id = _seed_tenant_and_agent(conn)
        if table == "agent_credentials":
            _insert(
                conn,
                table,
                {"id": _new_id(), "tenant_id": tenant_id, "agent_id": agent_id,
                 "credential_hash": b"\x01" * 32, "hash_key_id": "local",
                 "scopes": ["purchase:read"], "created_at": "infinity",
                 "expires_at": "infinity"},
            )  # fmt: skip
        elif table == "tenants":
            _insert(conn, table, {"id": _new_id(), "name": NFD_NAME, "status": "ACTIVE",
                                  "created_at": NOW})  # fmt: skip
        else:
            _insert(conn, table, {"id": _new_id(), "created_at": NOW,
                                  "reason": "missing_authorization",
                                  "correlation_id": "agp_leaked"})  # fmt: skip
        before = _check_definitions(conn)

    result = postgres.alembic("upgrade", "head", database=db)

    assert result.returncode != 0
    assert "CheckViolation" in result.stderr
    assert constraint in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [IDENTITY_REVISION]
        assert _check_definitions(conn) == before


# ---- M1-23: request path, forbidden_field, 1-D scopes (446d3cbf2d46) -------------------------

READINESS_REVISION = "343bce3dc788"
PATH_AND_REASON_REVISION = "446d3cbf2d46"


def _security_event(**overrides: Any) -> Row:
    row: Row = {"id": _new_id(), "created_at": NOW, "reason": "missing_authorization",
                "correlation_id": _unique("req")}  # fmt: skip
    return row | overrides


def test_path_and_reason_upgrade_and_downgrade_change_exactly_three_checks(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", READINESS_REVISION, database=db), "upgrade readiness")
    with postgres.connect_migrator(db) as conn:
        before = _check_definitions(conn)
        catalog_before = _catalog(conn)

    _ok(postgres.alembic("upgrade", PATH_AND_REASON_REVISION, database=db), "upgrade M1-23")
    with postgres.connect_migrator(db) as conn:
        after = _check_definitions(conn)
        assert _versions(conn) == [PATH_AND_REASON_REVISION]
    assert after.keys() == before.keys() | {"security_events_path_no_credential"}
    changed = {name for name in before if before[name] != after[name]}
    assert changed == {"security_events_reason_valid", "agent_credentials_scopes_valid"}
    assert "'forbidden_field'" in after["security_events_reason_valid"]
    assert "'forbidden_field'" not in before["security_events_reason_valid"]
    assert "array_ndims(scopes) > 1" in after["agent_credentials_scopes_valid"]
    assert "!~*" in after["security_events_path_no_credential"]

    _ok(postgres.alembic("downgrade", READINESS_REVISION, database=db), "downgrade M1-23")
    with postgres.connect_migrator(db) as conn:
        assert _check_definitions(conn) == before
        assert _catalog(conn) == catalog_before
        assert _versions(conn) == [READINESS_REVISION]


def test_path_and_reason_upgrade_stops_on_a_stored_credential_path(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", READINESS_REVISION, database=db), "upgrade readiness")
    with postgres.connect_migrator(db) as conn:
        leaked = _security_event(request_method="GET", request_path="/v1/AGP_leaked")
        _insert(conn, "security_events", leaked)
        before = _check_definitions(conn)

    result = postgres.alembic("upgrade", "head", database=db)

    assert result.returncode != 0
    assert "security_events_path_no_credential" in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [READINESS_REVISION]
        assert _check_definitions(conn) == before


def test_path_and_reason_downgrade_stops_on_a_forbidden_field_row(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", PATH_AND_REASON_REVISION, database=db), "upgrade M1-23")
    with postgres.connect_migrator(db) as conn:
        _insert(
            conn,
            "security_events",
            _security_event(reason="forbidden_field", principal_type="human",
                            human_issuer="https://issuer.example.test", human_subject="admin",
                            request_method="POST", request_path="/v1/tenants"),
        )  # fmt: skip
        before = _check_definitions(conn)

    result = postgres.alembic("downgrade", READINESS_REVISION, database=db)

    assert result.returncode != 0
    assert "security_events_reason_valid" in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [PATH_AND_REASON_REVISION]
        assert _check_definitions(conn) == before
