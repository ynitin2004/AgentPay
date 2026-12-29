"""QA attacks on the M1 identity schema (M1-03) and function EXECUTE (M1-14), as ``agentpay_app``.

Independent of the developer's ``test_identity_schema.py``: these cases try to get around the
constraints, the terminal-state trigger, and the privileges by routes that suite does not
exercise (upsert, MERGE, multi-row and joined updates, row locks, GUCs, infinite timestamps,
non-ASCII case, procedures, functions outside schema ``agentpay``), and check what
``alembic check`` can and cannot see. Concurrency cases are in
``tests/concurrency/test_identity_schema_races.py``.

Writes run inside a transaction that is rolled back; each expected failure runs in its own
savepoint and is identified by constraint name or SQLSTATE class, never by message text.
"""

from __future__ import annotations

import unicodedata
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.identity.names import normalize_name
from agentpay.infrastructure.db.schema_revision import KNOWN_SCHEMA_REVISIONS
from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import REPO_ROOT, SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 17, 9, 0, tzinfo=UTC)
ALL_TABLES = (
    "tenants",
    "agents",
    "agent_credentials",
    "human_principals",
    "tenant_memberships",
    "audit_events",
    "security_events",
    # DATA_MODEL §16.3 (M2-04a)
    "spending_policies",
    "policy_versions",
    "policy_limits",
    "purchase_requests",
    "idempotency_records",
    # DATA_MODEL §17.3 (M3-03)
    "budget_buckets",
    "spending_reservations",
    # DATA_MODEL §18.3 (M4-03)
    "approvals",
    # DATA_MODEL §19.3 (M5-03)
    "authorization_grants",
    "execution_attempts",
    # DATA_MODEL §20.3 (M6-02a)
    "outbox_events",
    "consumer_inbox",
    # DATA_MODEL §22.3 (M8-06a)
    "webhook_endpoints",
    "webhook_deliveries",
)
EVENT_TABLES = ("audit_events", "security_events")


def _id() -> uuid.UUID:
    return uuid.uuid4()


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


def _fails(
    conn: psycopg.Connection,
    error: type[psycopg.Error],
    statement: str | sql.SQL | sql.Composed,
    params: Any = None,
) -> psycopg.Error:
    with pytest.raises(error) as caught, conn.transaction():
        conn.execute(statement, params)
    return caught.value


@dataclass
class Tenant:
    conn: psycopg.Connection
    tenant_id: uuid.UUID

    def agent(self, name: str | None = None, *, status: str = "ACTIVE") -> uuid.UUID:
        agent_id = _id()
        _insert(
            self.conn,
            "agents",
            {
                "id": agent_id,
                "tenant_id": self.tenant_id,
                "name": name or f"agent-{agent_id.hex[:12]}",
                "status": status,
                "created_at": NOW,
                "updated_at": NOW,
                "revoked_at": NOW if status == "REVOKED" else None,
            },
        )
        return agent_id

    def credential_row(self, agent_id: uuid.UUID, **overrides: Any) -> dict[str, Any]:
        row: dict[str, Any] = {
            "id": _id(),
            "tenant_id": self.tenant_id,
            "agent_id": agent_id,
            "credential_hash": _id().bytes + _id().bytes,
            "hash_key_id": "local",
            "scopes": ["purchase:read"],
            "created_at": NOW,
            "expires_at": NOW + timedelta(days=90),
        }
        row.update(overrides)
        return row

    def credential(self, agent_id: uuid.UUID, **overrides: Any) -> uuid.UUID:
        row = self.credential_row(agent_id, **overrides)
        _insert(self.conn, "agent_credentials", row)
        return uuid.UUID(str(row["id"]))


def _new_tenant(conn: psycopg.Connection, name: str | None = None) -> Tenant:
    tenant_id = _id()
    _insert(
        conn,
        "tenants",
        {
            "id": tenant_id,
            "name": name or f"tenant-{tenant_id.hex[:12]}",
            "status": "ACTIVE",
            "created_at": NOW,
        },
    )
    return Tenant(conn, tenant_id)


@pytest.fixture
def tenant(app: psycopg.Connection) -> Iterator[Tenant]:
    """A tenant inserted by ``agentpay_app`` in a transaction that is always rolled back."""
    with app.transaction(force_rollback=True):
        yield _new_tenant(app)


def _audit_row(tenant_id: uuid.UUID, **overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": _id(),
        "tenant_id": tenant_id,
        "created_at": NOW,
        "actor_type": "operator",
        "actor_id": None,
        "action": "membership.role_granted",
        "correlation_id": "corr-qa",
    }
    row.update(overrides)
    return row


def _security_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": _id(),
        "created_at": NOW,
        "reason": "unknown_credential",
        "correlation_id": "corr-qa",
    }
    row.update(overrides)
    return row


def _event_row(table: str, tenant_id: uuid.UUID) -> dict[str, Any]:
    return _audit_row(tenant_id) if table == "audit_events" else _security_row()


# ---- NOT NULL: every required column rejects NULL -------------------------------------------

_REQUIRED_COLUMNS = """
SELECT c.relname, a.attname
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %s AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
  AND a.attnotnull
ORDER BY 1, a.attnum
"""

# DATA_MODEL §3: the columns that are nullable. Every other column must be NOT NULL.
NULLABLE: dict[str, set[str]] = {
    "tenants": set(),
    "agents": {"revoked_at"},
    "agent_credentials": {
        "replaces_credential_id",
        "revoked_at",
        "revocation_reason",
        "last_used_at",
    },
    "human_principals": set(),
    "tenant_memberships": set(),
    "audit_events": {"actor_id", "resource_type", "resource_id"},
    "security_events": {
        "principal_type",
        "credential_id",
        "human_issuer",
        "human_subject",
        "request_method",
        "request_path",
        "client_address",
    },
    # DATA_MODEL §16.3
    "spending_policies": set(),
    "policy_versions": {"valid_until"},
    "policy_limits": set(),
    # expires_at from M4 (§18.3): NULL exactly on a DENY.
    "purchase_requests": {"description", "policy_version_id", "policy_snapshot", "expires_at"},
    # agent_id NULL and human_principal_id from M4 (§18.3, ADR-106): exactly one principal.
    "idempotency_records": {"response_status", "response_body", "agent_id", "human_principal_id"},
    # DATA_MODEL §17.3
    "budget_buckets": set(),
    "spending_reservations": {"closed_at"},
    # DATA_MODEL §18.3: set on an APPROVE only (note on either action).
    "approvals": {
        "note",
        "revalidation_decision",
        "revalidation_reason_codes",
        "revalidation_policy_version_id",
    },
    # DATA_MODEL §19.3: set by a claim / a close only.
    "authorization_grants": {"claimed_at", "closed_at"},
    # DATA_MODEL §19.3: dispatch and outcome columns.
    "execution_attempts": {
        "lease_expires_at",
        "last_error_code",
        "failure_code",
        "simulator_reference",
        "result_recorded_at",
        "completed_at",
    },
    # DATA_MODEL §20.3: set by M6-07 / a failed delivery / the ack only.
    "outbox_events": {"trace_context", "last_error_code", "published_at"},
    "consumer_inbox": set(),
    # DATA_MODEL §22.3: the secret material is NULL once DISABLED; the previous secret exists
    # only during a rotation's overlap.
    "webhook_endpoints": {
        "secret_ciphertext",
        "secret_key_id",
        "previous_secret_id",
        "previous_secret_ciphertext",
        "previous_secret_key_id",
        "previous_secret_expires_at",
        "disabled_at",
    },
    # DATA_MODEL §22.3: attempt and outcome columns.
    "webhook_deliveries": {
        "next_attempt_at",
        "last_attempt_at",
        "last_response_status",
        "last_failure",
        "completed_at",
    },
}


def test_exactly_the_data_model_columns_are_nullable(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT c.relname, a.attname, a.attnotnull FROM pg_catalog.pg_attribute a"
        " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped",
        (SCHEMA,),
    ).fetchall()
    nullable: dict[str, set[str]] = {t: set() for t in ALL_TABLES}
    for table, column, not_null in rows:
        if not not_null:
            nullable[table].add(column)
    assert nullable == NULLABLE


def test_every_required_column_rejects_an_explicit_null(
    tenant: Tenant, migrator: psycopg.Connection
) -> None:
    conn = tenant.conn
    principal_id = _id()
    valid: dict[str, dict[str, Any]] = {
        "tenants": {"id": _id(), "name": "null-probe", "status": "ACTIVE", "created_at": NOW},
        "agents": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "name": "null-probe",
            "status": "ACTIVE",
            "created_at": NOW,
            "updated_at": NOW,
        },
        "agent_credentials": tenant.credential_row(tenant.agent()),
        "human_principals": {
            "id": principal_id,
            "issuer": "https://issuer.example.test",
            "subject": "null-probe",
            "platform_admin": False,
            "created_at": NOW,
            "updated_at": NOW,
        },
        "tenant_memberships": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "human_principal_id": principal_id,
            "tenant_admin": True,
            "approver": False,
            "created_at": NOW,
            "updated_at": NOW,
        },
        "audit_events": _audit_row(tenant.tenant_id),
        "security_events": _security_row(),
        **_valid_m2_rows(tenant),
        # NOT NULL is checked before any CHECK or FK, so these need no referenced rows.
        "budget_buckets": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "agent_id": _id(),
            "currency": "INR",
            "budget_period": NOW.date(),
            "limit_minor": 1,
            "reserved_minor": 0,
            "committed_minor": 0,
            "created_at": NOW,
            "updated_at": NOW,
        },
        "spending_reservations": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "agent_id": _id(),
            "purchase_request_id": _id(),
            "currency": "INR",
            "budget_period": NOW.date(),
            "amount_minor": 1,
            "status": "HELD",
            "expires_at": NOW + timedelta(hours=1),
            "created_at": NOW,
        },
        "approvals": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "agent_id": _id(),
            "purchase_request_id": _id(),
            "approver_id": _id(),
            "action": "DENY",
            "outcome": "DENIED",
            "decided_at": NOW,
        },
        "authorization_grants": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "agent_id": _id(),
            "purchase_request_id": _id(),
            "merchant_id": "acme",
            "amount_minor": 1,
            "currency": "INR",
            "grant_hash": b"\x01" * 32,
            "hash_key_id": "local",
            "status": "ISSUED",
            "expires_at": NOW + timedelta(minutes=5),
            "created_at": NOW,
            "updated_at": NOW,
        },
        "execution_attempts": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "agent_id": _id(),
            "purchase_request_id": _id(),
            "grant_id": _id(),
            "merchant_id": "acme",
            "amount_minor": 1,
            "currency": "INR",
            "status": "PENDING",
            "attempt_count": 0,
            "next_attempt_at": NOW,
            "outcome_uncertain": False,
            "created_at": NOW,
            "updated_at": NOW,
        },
        "outbox_events": {
            "event_id": _id(),
            "tenant_id": tenant.tenant_id,
            "aggregate_type": "purchase_request",
            "aggregate_id": _id(),
            "event_type": "purchase_request.created",
            "schema_version": 1,
            "topic": "agentpay.purchase-requests.v1",
            "correlation_id": "null-probe",
            "payload": Jsonb({}),
            "created_at": NOW,
            "next_attempt_at": NOW,
            "attempt_count": 0,
        },
        "consumer_inbox": {
            "consumer_name": "null-probe",
            "event_id": _id(),
            "event_type": "execution.requested",
            "processed_at": NOW,
        },
        "webhook_endpoints": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "url": "https://hooks.example.test/agentpay",
            "event_types": ["purchase_request.approved"],
            "status": "ACTIVE",
            "slot": 1,
            "secret_id": _id(),
            "secret_created_at": NOW,
            "secret_ciphertext": b"\x01" * 60,
            "secret_key_id": "local",
            "created_at": NOW,
            "updated_at": NOW,
        },
        "webhook_deliveries": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "endpoint_id": _id(),
            "event_id": _id(),
            "event_type": "purchase_request.approved",
            "body": "{}",
            "status": "PENDING",
            "attempt_count": 0,
            "next_attempt_at": NOW,
            "created_at": NOW,
        },
    }

    # The M8 BEFORE INSERT triggers (DATA_MODEL §22.3, WH-3/WH-7) refuse a row not created
    # ACTIVE / PENDING-and-unattempted before NOT NULL is evaluated, so a NULL in these columns
    # is refused by the trigger's named check; test_exactly_the_data_model_columns_are_nullable
    # proves the NOT NULL itself is declared.
    refused_by_creation_trigger = {
        ("webhook_endpoints", "status"): "webhook_endpoints_created_active",
        ("webhook_deliveries", "status"): "webhook_deliveries_created_pending",
        ("webhook_deliveries", "attempt_count"): "webhook_deliveries_created_pending",
    }
    trigger_probed: set[tuple[str, str]] = set()
    checked = 0
    for table, column in migrator.execute(_REQUIRED_COLUMNS, (SCHEMA,)).fetchall():
        row = dict(valid[table])
        row[column] = None  # also overrides a column DEFAULT (platform_admin, metadata, ...)
        trigger_constraint = refused_by_creation_trigger.get((table, column))
        if trigger_constraint is not None:
            with pytest.raises(errors.CheckViolation) as refused, conn.transaction():
                _insert(conn, table, row)
            assert refused.value.diag.constraint_name == trigger_constraint, (table, column)
            trigger_probed.add((table, column))
            checked += 1
            continue
        with pytest.raises(errors.NotNullViolation) as caught, conn.transaction():
            _insert(conn, table, row)
        assert caught.value.diag.column_name == column, (table, column)
        checked += 1
    assert trigger_probed == set(refused_by_creation_trigger)
    # 57 columns in DATA_MODEL §3, 15 of them nullable; 51 in §16.3, 6 of them nullable;
    # 21 in §17.3, 1 of them nullable. M4 (§18.3): §16.3 tables gain 2 columns, both nullable,
    # and idempotency_records.agent_id becomes nullable; approvals has 12, 4 of them nullable.
    # M5 (§19.3): authorization_grants has 15, 2 of them nullable; execution_attempts has 20,
    # 6 of them nullable. M6 (§20.3): outbox_events has 15, 3 of them nullable; consumer_inbox
    # has 4, none nullable. M8 (§22.3): webhook_endpoints has 17, 7 of them nullable;
    # webhook_deliveries has 14, 5 of them nullable.
    assert checked == (
        (57 - 15) + ((51 + 2) - (6 + 3)) + (21 - 1) + (12 - 4) + (15 - 2) + (20 - 6)
        + (15 - 3) + 4 + (17 - 7) + (14 - 5)
    )  # fmt: skip


def _valid_m2_rows(tenant: Tenant) -> dict[str, dict[str, Any]]:
    """One row per §16.3 table that the application role could insert as it stands.

    A policy with version 1 is stored first so every immediate FK has a target; the deferred
    ones are never checked because the fixture rolls back.
    """
    conn = tenant.conn
    creator = _id()
    _insert(
        conn,
        "human_principals",
        {
            "id": creator,
            "issuer": "https://issuer.example.test",
            "subject": f"m2-null-probe-{creator.hex}",
            "platform_admin": False,
            "created_at": NOW,
            "updated_at": NOW,
        },
    )
    agent_id = tenant.agent()
    policy_id, version_id = _id(), _id()
    version_row: dict[str, Any] = {
        "id": version_id,
        "tenant_id": tenant.tenant_id,
        "agent_id": agent_id,
        "policy_id": policy_id,
        "version": 1,
        "allowed_merchants": ["acme"],
        "blocked_merchants": [],
        "content_hash": bytes(32),
        "created_by": creator,
        "effective_at": NOW,
        "created_at": NOW,
    }
    policy_row: dict[str, Any] = {
        "id": policy_id,
        "tenant_id": tenant.tenant_id,
        "agent_id": agent_id,
        "current_version": 1,
        "created_at": NOW,
        "updated_at": NOW,
    }
    _insert(conn, "spending_policies", policy_row)
    _insert(conn, "policy_versions", version_row)
    return {
        "spending_policies": {**policy_row, "id": _id(), "agent_id": tenant.agent()},
        "policy_versions": {**version_row, "id": _id(), "version": 2},
        "policy_limits": {
            "tenant_id": tenant.tenant_id,
            "policy_version_id": version_id,
            "currency": "INR",
            "per_transaction_max_minor": 1000,
            "approval_threshold_minor": 500,
            "daily_limit_minor": 5000,
        },
        "purchase_requests": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "agent_id": agent_id,
            "merchant_id": "acme",
            "amount_minor": 100,
            "currency": "INR",
            "purpose": "null probe",
            "status": "APPROVED",
            "decision": "AUTHORIZE",
            "reason_codes": ["WITHIN_POLICY"],
            "policy_version_id": version_id,
            "policy_snapshot": Jsonb({}),
            "request_hash": bytes(32),
            "created_at": NOW,
            "updated_at": NOW,
        },
        "idempotency_records": {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "agent_id": agent_id,
            "operation": "purchase_request.create",
            "idempotency_key": "null-probe",
            "request_hash": bytes(32),
            "resource_id": _id(),
            "created_at": NOW,
            "expires_at": NOW + timedelta(hours=24),
        },
    }


# ---- timestamps: the credential lifetime backstop -------------------------------------------


# QA-M1-03-1 (fixed in M1-22, 4f0ffc4a5b5a): infinity + interval is infinity, so without
# isfinite both bounds held and the database stored a credential that never expires. Every
# spelling PostgreSQL accepts for the special values is tried, and a mixed pair.
@pytest.mark.parametrize(
    ("created_at", "expires_at"),
    [
        ("infinity", "infinity"),
        ("-infinity", "-infinity"),
        ("+infinity", "+infinity"),
        ("Infinity", "INFINITY"),
        (" infinity ", "infinity"),
        ("-infinity", "infinity"),
        (NOW, "infinity"),
        ("-infinity", NOW + timedelta(days=90)),
    ],
)
def test_lifetime_check_rejects_infinite_timestamps(
    tenant: Tenant, created_at: Any, expires_at: Any
) -> None:
    # Python datetimes cannot hold infinity, but a raw SQL path, a bad cast, or a future
    # driver adapter can; the CHECK is the backstop that DATA_MODEL §3.3 relies on.
    row = tenant.credential_row(tenant.agent(), created_at=created_at, expires_at=expires_at)
    with pytest.raises(errors.CheckViolation) as caught, tenant.conn.transaction():
        _insert(tenant.conn, "agent_credentials", row)
    assert caught.value.diag.constraint_name == "agent_credentials_lifetime"


# ---- M1-22: names stored in NFC; Python and PostgreSQL must agree on what NFC is ------------
#
# normalize_name NFC-normalises with Python's unicodedata; the CHECK asks PostgreSQL whether the
# result IS NFC NORMALIZED. If the two Unicode versions disagree, a name the API accepts trips
# the CHECK and becomes a 500. These tests fail on a Python or PostgreSQL upgrade that changes
# normalisation, which is when the pin needs a decision.

_PY_NOT_NFC_SQL = """
SELECT c, normalize(chr(c), NFC) FROM generate_series(1, 1114111) AS c
WHERE (c < 55296 OR c > 57343) AND NOT (chr(c) IS NFC NORMALIZED)
"""


def test_postgres_and_python_agree_on_nfc_for_every_code_point(
    migrator: psycopg.Connection,
) -> None:
    in_postgres = {int(c): str(n) for c, n in migrator.execute(_PY_NOT_NFC_SQL).fetchall()}
    in_python = {
        c: unicodedata.normalize("NFC", chr(c))
        for c in range(1, 0x110000)
        if not 0xD800 <= c <= 0xDFFF and not unicodedata.is_normalized("NFC", chr(c))
    }
    assert in_postgres == in_python
    assert len(in_python) > 1000  # the singletons and composition exclusions exist


def _decomposed_samples() -> list[str]:
    # Every character with a canonical decomposition, plus every Hangul syllable (whose
    # decomposition is algorithmic, so unicodedata.decomposition() reports none), in NFD.
    samples = []
    for c in range(0x110000):
        if 0xD800 <= c <= 0xDFFF:
            continue
        character = chr(c)
        nfd = unicodedata.normalize("NFD", character)
        if nfd != character:
            samples.append(nfd)
    return samples


def test_postgres_composes_every_decomposed_sequence_as_python_does(
    migrator: psycopg.Connection,
) -> None:
    samples = _decomposed_samples()
    expected = [unicodedata.normalize("NFC", s) for s in samples]
    rows = migrator.execute(
        "SELECT normalize(s, NFC), normalize(s, NFC) IS NFC NORMALIZED"
        " FROM unnest(%s::text[]) WITH ORDINALITY AS t(s, i) ORDER BY i",
        (samples,),
    ).fetchall()
    assert len(samples) > 13000  # 11172 Hangul syllables and the canonical decompositions
    assert [str(r[0]) for r in rows] == expected
    assert all(r[1] for r in rows)


# Names normalize_name accepts that exercise NFC: composition, singletons (Kelvin, Angstrom,
# Ohm), Hangul jamo, emoji ZWJ sequences, CJK compatibility ideographs that NFC maps elsewhere.
_TRICKY_NAMES = [
    "Cafe" + chr(0x0301),
    chr(0x212A) + "elvin " + chr(0x212B) + " " + chr(0x2126),
    chr(0x1100) + chr(0x1161) + chr(0x11A8) + "-bot",
    "team " + chr(0x1F469) + chr(0x200D) + chr(0x1F4BB) + " ops",
    chr(0xF900) + chr(0x2F800) + " agent",
    "a" + chr(0x0323) + chr(0x0302) + "-ordered marks",
    "q" + chr(0x0307) + chr(0x0323),
]


@pytest.mark.parametrize("raw", _TRICKY_NAMES, ids=range(len(_TRICKY_NAMES)))
def test_every_name_normalize_name_accepts_satisfies_both_name_checks(
    app: psycopg.Connection, raw: str
) -> None:
    name = normalize_name(raw)
    with app.transaction(force_rollback=True):
        tenant = _new_tenant(app, name=name)
        tenant.agent(name)


# ---- M1-22: scopes arrays -----------------------------------------------------------------


@pytest.mark.parametrize(
    "literal",
    [
        "{{purchase:read}}",
        "[1:1][1:1]={{purchase:read}}",
        "{{purchase:read,purchase:create}}",
        "[1:1][0:0]={{purchase:read}}",
        "[0:0][1:1]={{purchase:read}}",
    ],
)
def test_a_multi_dimensional_scopes_array_is_refused(tenant: Tenant, literal: str) -> None:
    agent = tenant.agent()
    row = tenant.credential_row(agent, scopes=literal)
    with pytest.raises(psycopg.Error) as caught, tenant.conn.transaction():
        _insert(tenant.conn, "agent_credentials", row)
    stored = tenant.conn.execute(
        sql.SQL("SELECT count(*) FROM {} WHERE id = %s").format(
            sql.Identifier(SCHEMA, "agent_credentials")
        ),
        (row["id"],),
    ).fetchone()
    assert stored == (0,)
    # M1-22-O1, fixed in M1-23 (migration 446d3cbf2d46): the CHECK tests array_ndims first, so
    # the refusal is a CheckViolation naming the constraint, which the repository can map.
    assert isinstance(caught.value, errors.CheckViolation)
    assert caught.value.diag.constraint_name == "agent_credentials_scopes_valid"


# ---- M1-22: upgrading a database that already holds rows ---------------------------------

PRE_HARDENING = "18bb3aa4fb5a"
HARDENING = "4f0ffc4a5b5a"


def _checks(conn: psycopg.Connection) -> dict[str, str]:
    return {
        str(name): str(definition)
        for name, definition in conn.execute(
            "SELECT k.conname, pg_get_constraintdef(k.oid) FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace"
            " WHERE n.nspname = %s AND k.contype = 'c'",
            (SCHEMA,),
        )
    }


def _alembic_ok(postgres: PostgresInstance, database: str, *arguments: str) -> None:
    result = postgres.alembic(*arguments, database=database)
    assert result.returncode == 0, result.stdout + result.stderr


# The three new rules the developer's upgrade test does not seed (it covers the lifetime, the
# tenant name and the security_events correlation ID).
@pytest.mark.parametrize(
    ("table", "constraint", "bad"),
    [
        ("agents", "agents_name_chars", {"name": "Cafe" + chr(0x0301)}),
        (
            "agent_credentials",
            "agent_credentials_scopes_valid",
            {"scopes": "[0:0]={purchase:read}"},
        ),
        ("audit_events", "audit_events_correlation_id_format", {"correlation_id": "x-AGP_y"}),
    ],
)
def test_upgrade_stops_on_an_existing_row_that_breaks_a_new_rule(
    postgres: PostgresInstance,
    fresh_database: str,
    table: str,
    constraint: str,
    bad: dict[str, Any],
) -> None:
    db = fresh_database
    _alembic_ok(postgres, db, "upgrade", PRE_HARDENING)
    with postgres.connect_migrator(db) as conn:
        tenant = _new_tenant(conn)
        agent = tenant.agent()
        if table == "agents":
            tenant.agent(bad["name"])
        elif table == "agent_credentials":
            tenant.credential(agent, **bad)
        else:
            _insert(conn, table, _audit_row(tenant.tenant_id, **bad))
        before = _checks(conn)

    result = postgres.alembic("upgrade", "head", database=db)

    assert result.returncode != 0
    assert constraint in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert conn.execute("SELECT version_num FROM public.alembic_version").fetchall() == [
            (PRE_HARDENING,)
        ]
        assert _checks(conn) == before


def test_valid_rows_survive_upgrade_and_downgrade_unchanged(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _alembic_ok(postgres, db, "upgrade", PRE_HARDENING)
    tables = ("tenants", "agents", "agent_credentials", "audit_events", "security_events")
    with postgres.connect_migrator(db) as conn:
        tenant = _new_tenant(conn, name="Caf" + chr(0xE9) + " tenant")
        agent = tenant.agent("team " + chr(0x1F469) + chr(0x200D) + chr(0x1F4BB))
        tenant.credential(agent, scopes=[])
        creator_scopes = ["purchase:create", "purchase:read"]
        # M5 (3ce4f2d51d45, ADR-133) backfills the execution scopes onto a credential that
        # holds purchase:create and is active by the database clock at upgrade. The lifetimes
        # are anchored to the wall clock, not to NOW, so the same credential is backfilled on
        # every run date: one active for a year from now, one that lapsed long ago, one revoked.
        issued = datetime.now(UTC).replace(microsecond=0)
        creator = tenant.credential(
            tenant.agent(),
            scopes=creator_scopes,
            created_at=issued,
            expires_at=issued + timedelta(hours=8760),
        )
        lapsed_at = issued - timedelta(days=400)
        tenant.credential(
            tenant.agent(),
            scopes=creator_scopes,
            created_at=lapsed_at,
            expires_at=lapsed_at + timedelta(hours=24),
        )
        tenant.credential(
            tenant.agent(),
            scopes=creator_scopes,
            created_at=issued,
            expires_at=issued + timedelta(hours=8760),
            revoked_at=issued,
            revocation_reason="AGENT_REVOKED",
        )
        _insert(conn, "audit_events", _audit_row(tenant.tenant_id, correlation_id="agp-1"))
        _insert(conn, "security_events", _security_row(correlation_id="x_agp"))
        rows = _snapshot(conn, tables)
    assert all(rows.values())
    assert len(rows["agent_credentials"]) == 4
    # On the way to head only the active creator changes; nothing else does.
    at_head = rows | {
        "agent_credentials": [
            (r[0] | {"scopes": ["execution:create", "execution:read", *r[0]["scopes"]]},)
            if r[0]["id"] == str(creator)
            else r
            for r in rows["agent_credentials"]
        ]
    }
    assert at_head != rows

    for step, expected in (
        (("upgrade", HARDENING), rows),
        (("downgrade", PRE_HARDENING), rows),
        (("upgrade", "head"), at_head),
    ):
        _alembic_ok(postgres, db, *step)
        with postgres.connect_migrator(db) as conn:
            assert _snapshot(conn, tables) == expected, step


def _snapshot(conn: psycopg.Connection, tables: tuple[str, ...]) -> dict[str, list[Any]]:
    return {
        t: conn.execute(
            sql.SQL("SELECT to_jsonb(r) FROM {} r ORDER BY id").format(sql.Identifier(SCHEMA, t))
        ).fetchall()
        for t in tables
    }


# The fragment each M1-22 CHECK gained over 18bb3aa4fb5a, as pg_get_constraintdef renders it.
_HARDENING_FRAGMENTS = {
    ("tenants", "tenants_name_chars"): "NFC NORMALIZED",
    ("agents", "agents_name_chars"): "NFC NORMALIZED",
    ("agent_credentials", "agent_credentials_scopes_valid"): "array_lower(scopes, 1) = 1",
    ("agent_credentials", "agent_credentials_lifetime"): "isfinite(expires_at)",
    ("audit_events", "audit_events_correlation_id_format"): "!~* 'agp_'",
    ("security_events", "security_events_correlation_id_format"): "!~* 'agp_'",
}


def test_the_migration_graph_has_one_head_and_hardening_is_in_force_at_it(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    # One head, the hardening revision is on its chain, and after `upgrade head` its six CHECKs
    # still carry the M1-22 rules: a later revision may follow it, but may not undo it.
    heads = postgres.alembic("heads", database=fresh_database)
    assert heads.returncode == 0, heads.stderr
    head_ids = [line.split()[0] for line in heads.stdout.splitlines() if line.strip()]
    assert len(head_ids) == 1, head_ids
    # The single head is the revision the code expects (ADR-071), not a pinned literal.
    assert head_ids[0] == KNOWN_SCHEMA_REVISIONS[-1], (head_ids, KNOWN_SCHEMA_REVISIONS)
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.attributes["configure_logger"] = False
    chain = {
        rev.revision
        for rev in ScriptDirectory.from_config(config).iterate_revisions(head_ids[0], "base")
    }
    assert HARDENING in chain

    _alembic_ok(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_migrator(fresh_database) as conn:
        rows = conn.execute(
            "SELECT c.relname, k.conname, pg_get_constraintdef(k.oid)"
            " FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_class c ON c.oid = k.conrelid"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = %s AND k.contype = 'c' AND k.convalidated",
            (SCHEMA,),
        ).fetchall()
    definitions = {(str(t), str(c)): str(d) for t, c, d in rows}
    for key, fragment in _HARDENING_FRAGMENTS.items():
        assert key in definitions, key
        assert fragment in definitions[key], (key, definitions[key])


# ---- M1-22: correlation IDs never carry agp_ (ADR-069) -----------------------------------------

_AGP_VARIANTS = [
    "agp_",
    "AGP_",
    "aGP_x",
    "x.agp_",
    "req:agp_" + "a" * 40,
    "1agp_" + "b" * 100,
    "agp_" + str(uuid.UUID(int=9)) + "_" + "A" * 43,
    # Lookalikes are refused by the ASCII-only base pattern: Cyrillic a, fullwidth letters and
    # low line, dotless i in a mixed case pair, and a newline before the end anchor.
    chr(0x0430) + "gp_x",
    chr(0xFF41) + chr(0xFF47) + chr(0xFF50) + chr(0xFF3F) + "x",
    "agp" + chr(0x2017) + "x",
    "corr\n",
    "corr-ok\nagp_",
]


@pytest.mark.parametrize("table", EVENT_TABLES)
@pytest.mark.parametrize("correlation_id", _AGP_VARIANTS, ids=range(len(_AGP_VARIANTS)))
def test_no_event_row_can_carry_agp_in_any_form(
    tenant: Tenant, table: str, correlation_id: str
) -> None:
    row = _event_row(table, tenant.tenant_id)
    row["correlation_id"] = correlation_id
    with pytest.raises(errors.CheckViolation) as caught, tenant.conn.transaction():
        _insert(tenant.conn, table, row)
    assert caught.value.diag.constraint_name == f"{table}_correlation_id_format"


@pytest.mark.parametrize("table", EVENT_TABLES)
@pytest.mark.parametrize("correlation_id", ["agp", "agp-x", "agpx", "ag_p", "a.gp_", "AGP:1"])
def test_ids_that_only_resemble_agp_are_still_stored(
    tenant: Tenant, table: str, correlation_id: str
) -> None:
    row = _event_row(table, tenant.tenant_id)
    row["correlation_id"] = correlation_id
    _insert(tenant.conn, table, row)


# ---- names: case-insensitive uniqueness beyond ASCII ----------------------------------------


def test_the_database_folds_non_ascii_case(migrator: psycopg.Connection) -> None:
    # lower() follows the database LC_CTYPE; under C/POSIX it folds ASCII only, and
    # 'ÄPFEL' / 'äpfel' would both be accepted. The harness database must not be such a one.
    row = migrator.execute(
        "SELECT datctype, lower('ÄPFEL ÉCOLE ΣΟΦΙΑ') FROM pg_catalog.pg_database"
        " WHERE datname = current_database()"
    ).fetchone()
    assert row is not None
    assert row[1] == "äpfel école σοφια", row


def test_tenant_names_differing_only_in_non_ascii_case_collide(tenant: Tenant) -> None:
    conn = tenant.conn
    _new_tenant(conn, "Äpfel Straße")
    with pytest.raises(errors.UniqueViolation) as caught, conn.transaction():
        _new_tenant(conn, "äPFEL STRAße")
    assert caught.value.diag.constraint_name == "tenants_name_ci_key"


def test_agent_names_differing_only_in_non_ascii_case_collide(tenant: Tenant) -> None:
    conn = tenant.conn
    tenant.agent("Ünïcode Bot")
    with pytest.raises(errors.UniqueViolation) as caught, conn.transaction():
        tenant.agent("üNÏCODE bot")
    assert caught.value.diag.constraint_name == "agents_tenant_name_ci_key"


# ---- tenant isolation at the schema level ---------------------------------------------------


def test_a_credential_cannot_name_another_tenants_agent_in_either_column_order(
    tenant: Tenant,
) -> None:
    conn = tenant.conn
    other = _new_tenant(conn)
    own_agent, foreign_agent = tenant.agent(), other.agent()
    for row in (
        tenant.credential_row(foreign_agent),  # own tenant, the other tenant's agent
        other.credential_row(own_agent),  # the other tenant, own agent
    ):
        with pytest.raises(errors.ForeignKeyViolation) as caught, conn.transaction():
            _insert(conn, "agent_credentials", row)
        assert caught.value.diag.constraint_name == "agent_credentials_agent_fkey"


def test_a_rotation_cannot_chain_onto_another_tenants_credential(tenant: Tenant) -> None:
    conn = tenant.conn
    other = _new_tenant(conn)
    foreign_agent = other.agent()
    foreign_credential = other.credential(
        foreign_agent, revoked_at=NOW, revocation_reason="ROTATED"
    )
    row = tenant.credential_row(tenant.agent(), replaces_credential_id=foreign_credential)
    with pytest.raises(errors.ForeignKeyViolation) as caught, conn.transaction():
        _insert(conn, "agent_credentials", row)
    assert caught.value.diag.constraint_name == "agent_credentials_replaces_fkey"


def test_the_application_cannot_move_a_credential_or_membership_to_another_tenant(
    tenant: Tenant,
) -> None:
    conn = tenant.conn
    other = _new_tenant(conn)
    credential_id = tenant.credential(tenant.agent())
    # Even a self-consistent pair (tenant + agent of the other tenant) is refused: no grant.
    _fails(
        conn,
        errors.InsufficientPrivilege,
        "UPDATE agentpay.agent_credentials SET tenant_id = %s, agent_id = %s WHERE id = %s",
        (other.tenant_id, other.agent(), credential_id),
    )
    _fails(
        conn,
        errors.InsufficientPrivilege,
        "UPDATE agentpay.tenant_memberships SET tenant_id = %s",
        (other.tenant_id,),
    )
    _fails(
        conn,
        errors.InsufficientPrivilege,
        "UPDATE agentpay.agents SET tenant_id = %s",
        (other.tenant_id,),
    )


# ---- terminal-state trigger: routes other than a single-row UPDATE --------------------------


def test_a_multi_row_update_that_reopens_one_revoked_agent_changes_nothing(
    tenant: Tenant,
) -> None:
    conn = tenant.conn
    active = [tenant.agent() for _ in range(3)]
    revoked = tenant.agent(status="REVOKED")
    error = _fails(
        conn,
        errors.CheckViolation,
        "UPDATE agentpay.agents SET status = 'ACTIVE', revoked_at = NULL, updated_at = %s"
        " WHERE tenant_id = %s",
        (NOW, tenant.tenant_id),
    )
    assert error.diag.constraint_name == "agents_revoked_is_terminal"
    statuses: dict[uuid.UUID, str] = dict(
        conn.execute(
            "SELECT id, status FROM agentpay.agents WHERE tenant_id = %s", (tenant.tenant_id,)
        ).fetchall()
    )
    assert statuses == {**dict.fromkeys(active, "ACTIVE"), revoked: "REVOKED"}


def test_an_update_from_join_cannot_reopen_revoked_credentials(tenant: Tenant) -> None:
    conn = tenant.conn
    agent_id = tenant.agent()
    tenant.credential(agent_id, revoked_at=NOW, revocation_reason="AGENT_REVOKED")
    error = _fails(
        conn,
        errors.CheckViolation,
        "UPDATE agentpay.agent_credentials c SET revoked_at = NULL, revocation_reason = NULL"
        " FROM agentpay.agents a WHERE a.tenant_id = c.tenant_id AND a.id = c.agent_id"
        " AND a.tenant_id = %s",
        (tenant.tenant_id,),
    )
    assert error.diag.constraint_name == "agent_credentials_revoked_is_terminal"


def test_an_upsert_cannot_reopen_a_revoked_agent(tenant: Tenant) -> None:
    conn = tenant.conn
    revoked = tenant.agent("upsert-target", status="REVOKED")
    error = _fails(
        conn,
        errors.CheckViolation,
        "INSERT INTO agentpay.agents"
        " (id, tenant_id, name, status, created_at, updated_at, revoked_at)"
        " VALUES (%(id)s, %(t)s, 'upsert-target', 'ACTIVE', %(now)s, %(now)s, NULL)"
        " ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, revoked_at = NULL",
        {"id": revoked, "t": tenant.tenant_id, "now": NOW},
    )
    assert error.diag.constraint_name == "agents_revoked_is_terminal"


def test_an_upsert_cannot_reopen_a_revoked_credential(tenant: Tenant) -> None:
    conn = tenant.conn
    agent_id = tenant.agent()
    row = tenant.credential_row(agent_id, revoked_at=NOW, revocation_reason="ROTATED")
    _insert(conn, "agent_credentials", row)
    columns = list(row)
    error = _fails(
        conn,
        errors.CheckViolation,
        sql.SQL(
            "INSERT INTO {} ({}) VALUES ({}) ON CONFLICT (id) DO UPDATE"
            " SET revoked_at = NULL, revocation_reason = NULL"
        ).format(
            sql.Identifier(SCHEMA, "agent_credentials"),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
        ),
        row,
    )
    assert error.diag.constraint_name == "agent_credentials_revoked_is_terminal"


def test_a_revoked_credentials_slot_cannot_be_taken_by_a_new_current_credential(
    tenant: Tenant,
) -> None:
    # The revoke-agent flow leaves the AGENT_REVOKED credential current; the trigger stops it
    # being relabelled ROTATED, so no new current credential can ever join a revoked agent.
    conn = tenant.conn
    agent_id = tenant.agent(status="REVOKED")
    credential_id = tenant.credential(agent_id, revoked_at=NOW, revocation_reason="AGENT_REVOKED")
    error = _fails(
        conn,
        errors.CheckViolation,
        "UPDATE agentpay.agent_credentials SET revocation_reason = 'ROTATED' WHERE id = %s",
        (credential_id,),
    )
    assert error.diag.constraint_name == "agent_credentials_revoked_is_terminal"
    with pytest.raises(errors.UniqueViolation) as caught, conn.transaction():
        tenant.credential(agent_id, replaces_credential_id=credential_id)
    assert caught.value.diag.constraint_name == "agent_credentials_one_current_per_agent"


@pytest.mark.parametrize(
    "statement",
    [
        "SET session_replication_role = replica",
        "SET LOCAL session_replication_role = replica",
        "ALTER TABLE agentpay.agents DISABLE TRIGGER agents_forbid_reopen",
        "ALTER TABLE agentpay.agent_credentials DISABLE TRIGGER ALL",
        "DROP TRIGGER agents_forbid_reopen ON agentpay.agents",
        "CREATE OR REPLACE FUNCTION agentpay.forbid_identity_reopen() RETURNS trigger"
        " LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
        f"SET ROLE {MIGRATION_ROLE}",
    ],
)
def test_the_application_role_cannot_switch_the_trigger_off(
    app: psycopg.Connection, statement: str
) -> None:
    with pytest.raises(psycopg.Error) as caught, app.transaction():
        app.execute(statement)
    # 42501 insufficient_privilege; ownership checks report the same class.
    assert caught.value.sqlstate == "42501", (caught.value.sqlstate, str(caught.value))


# ---- append-only event tables: every write path other than plain UPDATE/DELETE --------------


@pytest.mark.parametrize("table", EVENT_TABLES)
def test_event_rows_cannot_be_changed_by_upsert(tenant: Tenant, table: str) -> None:
    conn = tenant.conn
    row = _event_row(table, tenant.tenant_id)
    _insert(conn, table, row)
    columns = list(row)
    _fails(
        conn,
        errors.InsufficientPrivilege,
        sql.SQL(
            "INSERT INTO {} ({}) VALUES ({}) ON CONFLICT (id) DO UPDATE SET created_at = %(later)s"
        ).format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
        ),
        {**row, "later": NOW + timedelta(days=1)},
    )
    # ON CONFLICT DO NOTHING is allowed (it needs only INSERT) and leaves the row untouched.
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT (id) DO NOTHING").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
        ),
        {**row, "created_at": NOW + timedelta(days=1)},
    )
    stored = conn.execute(
        sql.SQL("SELECT created_at FROM {} WHERE id = %s").format(sql.Identifier(SCHEMA, table)),
        (row["id"],),
    ).fetchone()
    assert stored == (NOW,)


@pytest.mark.parametrize("table", EVENT_TABLES)
@pytest.mark.parametrize(
    "template",
    [
        "MERGE INTO {t} AS e USING (SELECT %(id)s::uuid AS id) AS s ON e.id = s.id"
        " WHEN MATCHED THEN DELETE",
        "MERGE INTO {t} AS e USING (SELECT %(id)s::uuid AS id) AS s ON e.id = s.id"
        " WHEN MATCHED THEN UPDATE SET created_at = e.created_at",
        "WITH gone AS (DELETE FROM {t} WHERE id = %(id)s RETURNING id) SELECT count(*) FROM gone",
        "WITH moved AS (UPDATE {t} SET created_at = created_at WHERE id = %(id)s RETURNING id)"
        " SELECT count(*) FROM moved",
        "SELECT id FROM {t} WHERE id = %(id)s FOR UPDATE",
        "SELECT id FROM {t} WHERE id = %(id)s FOR NO KEY UPDATE",
        "SELECT id FROM {t} WHERE id = %(id)s FOR SHARE",
        "SELECT id FROM {t} WHERE id = %(id)s FOR KEY SHARE",
        "LOCK TABLE {t} IN ACCESS EXCLUSIVE MODE",
        "TRUNCATE {t} CASCADE",
        "ALTER TABLE {t} DISABLE ROW LEVEL SECURITY",
        "CREATE RULE qa_rewrite AS ON INSERT TO {t} DO INSTEAD NOTHING",
        "COPY {t} TO '/tmp/qa-audit-copy'",
    ],
)
def test_event_rows_cannot_be_changed_locked_or_exfiltrated_to_a_file(
    tenant: Tenant, table: str, template: str
) -> None:
    conn = tenant.conn
    row = _event_row(table, tenant.tenant_id)
    _insert(conn, table, row)
    statement = sql.SQL(template.replace("{t}", "{}")).format(sql.Identifier(SCHEMA, table))
    params = {"id": row["id"]} if "%(id)s" in template else None
    with pytest.raises(psycopg.Error) as caught, conn.transaction():
        conn.execute(statement, params)
    assert caught.value.sqlstate == "42501", (caught.value.sqlstate, str(caught.value))
    assert conn.execute(
        sql.SQL("SELECT count(*) FROM {} WHERE id = %s").format(sql.Identifier(SCHEMA, table)),
        (row["id"],),
    ).fetchone() == (1,)


# ---- column-level UPDATE grants and what they still allow ----------------------------------


def test_the_cli_and_rotation_paths_can_lock_their_rows(tenant: Tenant) -> None:
    # DATA_MODEL §9.3 and §9.10 lock agents, credentials, principals, and memberships.
    # FOR UPDATE needs UPDATE on at least one column; each of these tables has a column grant.
    conn = tenant.conn
    agent_id = tenant.agent()
    tenant.credential(agent_id)
    principal_id = _id()
    _insert(
        conn,
        "human_principals",
        {
            "id": principal_id,
            "issuer": "https://issuer.example.test",
            "subject": f"s-{principal_id.hex[:8]}",
            "created_at": NOW,
            "updated_at": NOW,
        },
    )
    _insert(
        conn,
        "tenant_memberships",
        {
            "id": _id(),
            "tenant_id": tenant.tenant_id,
            "human_principal_id": principal_id,
            "approver": True,
            "created_at": NOW,
            "updated_at": NOW,
        },
    )
    for statement, params in (
        ("SELECT id FROM agentpay.agents WHERE id = %s FOR UPDATE", (agent_id,)),
        (
            "SELECT id FROM agentpay.agent_credentials WHERE agent_id = %s"
            " AND (revocation_reason IS NULL OR revocation_reason <> 'ROTATED') FOR UPDATE",
            (agent_id,),
        ),
        ("SELECT id FROM agentpay.human_principals WHERE id = %s FOR UPDATE", (principal_id,)),
        (
            "SELECT id FROM agentpay.tenant_memberships WHERE human_principal_id = %s FOR UPDATE",
            (principal_id,),
        ),
    ):
        assert len(conn.execute(statement, params).fetchall()) == 1, statement


def test_tenants_cannot_be_locked_by_the_application(tenant: Tenant) -> None:
    # No UPDATE on tenants at all (DATA_MODEL §4), so no row lock either; §4 says tenants are
    # never locked in M1. A later use case that needs one must add a column grant first.
    for strength in ("UPDATE", "NO KEY UPDATE", "SHARE", "KEY SHARE"):
        _fails(
            tenant.conn,
            errors.InsufficientPrivilege,
            sql.SQL("SELECT id FROM agentpay.tenants WHERE id = %s FOR {}").format(
                sql.SQL(strength)
            ),
            (tenant.tenant_id,),
        )


def test_update_returning_reads_back_through_the_column_grant(tenant: Tenant) -> None:
    conn = tenant.conn
    agent_id = tenant.agent()
    credential_id = tenant.credential(agent_id)
    returned = conn.execute(
        "UPDATE agentpay.agent_credentials SET revoked_at = %s, revocation_reason = 'AGENT_REVOKED'"
        " WHERE tenant_id = %s AND agent_id = %s AND revoked_at IS NULL RETURNING *",
        (NOW, tenant.tenant_id, agent_id),
    ).fetchall()
    assert [r[0] for r in returned] == [credential_id]


def test_a_granted_column_cannot_smuggle_a_frozen_one_through_an_upsert(tenant: Tenant) -> None:
    # ON CONFLICT DO UPDATE may only SET granted columns, even when EXCLUDED holds others.
    conn = tenant.conn
    agent_id = tenant.agent()
    row = tenant.credential_row(agent_id)
    _insert(conn, "agent_credentials", row)
    columns = list(row)
    _fails(
        conn,
        errors.InsufficientPrivilege,
        sql.SQL(
            "INSERT INTO {} ({}) VALUES ({})"
            " ON CONFLICT (id) DO UPDATE SET scopes = EXCLUDED.scopes"
        ).format(
            sql.Identifier(SCHEMA, "agent_credentials"),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
        ),
        {**row, "scopes": ["purchase:create", "purchase:read"]},
    )


# ---- catalog-wide privilege checks -----------------------------------------------------------


def test_public_holds_no_privilege_on_any_table_or_column(migrator: psycopg.Connection) -> None:
    leaks = migrator.execute(
        "SELECT c.relname, p.privilege_type FROM pg_catalog.pg_class c"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',"
        "  'REFERENCES','TRIGGER']) AS p(privilege_type)"
        " WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm', 'S')"
        " AND has_table_privilege('public', c.oid, p.privilege_type)",
        (SCHEMA,),
    ).fetchall()
    assert leaks == []
    column_acls = migrator.execute(
        "SELECT c.relname, a.attname, a.attacl::text FROM pg_catalog.pg_attribute a"
        " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND a.attacl IS NOT NULL",
        (SCHEMA,),
    ).fetchall()
    # Column ACLs exist only for the application role's UPDATE grants and, since M7 (ADR-166),
    # the token-service role's SELECT on exactly nine identity columns. No PUBLIC entry
    # (an aclitem with an empty grantee, "=r/..."), no other grantee, no other privilege.
    token_role = "agentpay_token_service"  # noqa: S105 -- a role name, not a password
    allowed_entries = {f"{APP_ROLE}=w/{MIGRATION_ROLE}", f"{token_role}=r/{MIGRATION_ROLE}"}
    token_columns: set[tuple[str, str]] = set()
    for relname, attname, acl in column_acls:
        entries = acl.strip("{}").split(",")
        assert entries and all(e in allowed_entries for e in entries), (relname, attname, acl)
        assert not any(e.startswith("=") for e in entries), (relname, attname, acl)
        if f"{token_role}=r/{MIGRATION_ROLE}" in entries:
            token_columns.add((relname, attname))
    assert token_columns == {
        ("human_principals", "id"),
        ("human_principals", "issuer"),
        ("human_principals", "subject"),
        ("tenant_memberships", "human_principal_id"),
        ("tenant_memberships", "tenant_id"),
        ("tenant_memberships", "tenant_admin"),
        ("tenant_memberships", "approver"),
        ("tenants", "id"),
        ("tenants", "name"),
    }


def test_the_schema_has_no_sequences_and_no_security_definer_functions(
    migrator: psycopg.Connection,
) -> None:
    sequences = migrator.execute(
        "SELECT c.relname FROM pg_catalog.pg_class c"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND c.relkind = 'S'",
        (SCHEMA,),
    ).fetchall()
    assert sequences == []
    callable_routines = migrator.execute(
        "SELECT p.oid::regprocedure::text, p.prosecdef,"
        " has_function_privilege('public', p.oid, 'EXECUTE'),"
        " has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace"
        " WHERE n.nspname = %s",
        (APP_ROLE, SCHEMA),
    ).fetchall()
    assert all(row[1:] == (False, False, False) for row in callable_routines), callable_routines


def test_the_application_role_cannot_create_in_the_schema_or_use_another_role(
    migrator: psycopg.Connection,
) -> None:
    row = migrator.execute(
        "SELECT has_schema_privilege(%(a)s, %(s)s, 'CREATE'),"
        " has_schema_privilege(%(a)s, %(s)s, 'USAGE'),"
        " has_schema_privilege('public', %(s)s, 'USAGE'),"
        " pg_has_role(%(a)s, %(m)s, 'MEMBER'),"
        " (SELECT count(*) FROM pg_catalog.pg_auth_members"
        "   WHERE member = %(a)s::regrole OR roleid = %(a)s::regrole)",
        {"a": APP_ROLE, "s": SCHEMA, "m": MIGRATION_ROLE},
    ).fetchone()
    assert row == (False, True, False, False, 0)


# ---- M1-14: routines beyond a plain function in schema agentpay -----------------------------


@pytest.fixture
def migrator_routines(migrator: psycopg.Connection) -> Iterator[dict[str, sql.Composed]]:
    """A procedure in ``agentpay`` and a function in ``public``, both created by the migrator."""
    suffix = uuid.uuid4().hex[:12]
    procedure = sql.Identifier(SCHEMA, f"qa_proc_{suffix}")
    public_function = sql.Identifier("public", f"qa_fn_{suffix}")
    migrator.execute(sql.SQL("CREATE PROCEDURE {}() LANGUAGE sql AS 'SELECT 1'").format(procedure))
    migrator.execute(
        sql.SQL("CREATE FUNCTION {}() RETURNS int LANGUAGE sql AS 'SELECT 7'").format(
            public_function
        )
    )
    try:
        yield {
            "call": sql.SQL("CALL {}()").format(procedure),
            "select": sql.SQL("SELECT {}()").format(public_function),
        }
    finally:
        migrator.execute(sql.SQL("DROP PROCEDURE IF EXISTS {}()").format(procedure))
        migrator.execute(sql.SQL("DROP FUNCTION IF EXISTS {}()").format(public_function))


def test_the_application_role_cannot_call_a_migrator_procedure(
    app: psycopg.Connection, migrator_routines: dict[str, sql.Composed]
) -> None:
    _fails(app, errors.InsufficientPrivilege, migrator_routines["call"])


def test_the_function_default_also_covers_schema_public(
    app: psycopg.Connection, migrator_routines: dict[str, sql.Composed]
) -> None:
    # da22c6d2308c uses the global default privilege; it must cover every schema the migrator
    # can create functions in, including `public` (where it has CREATE for alembic_version).
    _fails(app, errors.InsufficientPrivilege, migrator_routines["select"])


def test_the_application_role_can_still_fire_the_trigger_without_execute(
    tenant: Tenant, migrator: psycopg.Connection
) -> None:
    # EXECUTE on a trigger function is checked at CREATE TRIGGER only (DATA_MODEL §3.8), so
    # revoking it from PUBLIC must not stop the application's own updates from running it.
    assert migrator.execute(
        "SELECT has_function_privilege(%s, 'agentpay.forbid_identity_reopen()', 'EXECUTE')",
        (APP_ROLE,),
    ).fetchone() == (False,)
    agent_id = tenant.agent()
    updated = tenant.conn.execute(
        "UPDATE agentpay.agents SET status = 'SUSPENDED', updated_at = %s WHERE id = %s",
        (NOW, agent_id),
    ).rowcount
    assert updated == 1


# ---- migrations: downgrade leaves nothing, alembic check has teeth -------------------------


def test_downgrade_to_base_leaves_no_object_privilege_or_default_behind(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    for step in (("upgrade", "head"), ("downgrade", "base")):
        result = postgres.alembic(*step, database=fresh_database)
        assert result.returncode == 0, result.stderr

    with postgres.connect_superuser(fresh_database) as conn:
        dependencies = conn.execute(
            "SELECT d.classid::regclass::text, d.deptype, pg_get_userbyid(d.refobjid)"
            " FROM pg_catalog.pg_shdepend d"
            " WHERE d.dbid = (SELECT oid FROM pg_catalog.pg_database"
            "                 WHERE datname = current_database())"
            " AND d.refobjid IN (%s::regrole, %s::regrole)"
            " ORDER BY 1, 2",
            (APP_ROLE, MIGRATION_ROLE),
        ).fetchall()
        # What remains is bootstrap's CREATE on schema public and Alembic's own version table.
        assert dependencies == [
            ("pg_class", "o", MIGRATION_ROLE),
            ("pg_namespace", "a", MIGRATION_ROLE),
        ]
        owned = conn.execute(
            "SELECT n.nspname || '.' || c.relname FROM pg_catalog.pg_class c"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " WHERE c.relowner = %s::regrole ORDER BY 1",
            (MIGRATION_ROLE,),
        ).fetchall()
        assert owned == [("public.alembic_version",), ("public.alembic_version_pkc",)]
        assert conn.execute(
            "SELECT count(*) FROM pg_catalog.pg_proc WHERE proowner = %s::regrole",
            (MIGRATION_ROLE,),
        ).fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM pg_catalog.pg_default_acl").fetchone() == (0,)
        assert conn.execute(
            "SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname = %s", (SCHEMA,)
        ).fetchone() == (0,)


# Drift alembic check must report. It cannot see CHECK constraints, partial-index predicates,
# triggers, functions, or privileges (verified by hand in M1-03 QA); those are covered by the
# catalog comparison and privilege tests in test_identity_schema.py.
DETECTABLE_DRIFT: list[tuple[str, str]] = [
    (
        "ALTER TABLE agentpay.agent_credentials DROP CONSTRAINT agent_credentials_agent_fkey",
        "ALTER TABLE agentpay.agent_credentials ADD CONSTRAINT agent_credentials_agent_fkey"
        " FOREIGN KEY (tenant_id, agent_id) REFERENCES agentpay.agents (tenant_id, id)"
        " ON DELETE RESTRICT",
    ),
    (
        "ALTER TABLE agentpay.agents ALTER COLUMN revoked_at SET NOT NULL",
        "ALTER TABLE agentpay.agents ALTER COLUMN revoked_at DROP NOT NULL",
    ),
    (
        "DROP INDEX agentpay.tenants_name_ci_key",
        "CREATE UNIQUE INDEX tenants_name_ci_key ON agentpay.tenants (lower(name))",
    ),
    (
        "ALTER TABLE agentpay.agent_credentials DROP CONSTRAINT agent_credentials_replaces_key",
        "ALTER TABLE agentpay.agent_credentials ADD CONSTRAINT agent_credentials_replaces_key"
        " UNIQUE (replaces_credential_id)",
    ),
    (
        "ALTER TABLE agentpay.audit_events ALTER COLUMN metadata DROP DEFAULT",
        "ALTER TABLE agentpay.audit_events ALTER COLUMN metadata SET DEFAULT '{}'::jsonb",
    ),
    (
        "ALTER TABLE agentpay.security_events ALTER COLUMN client_address TYPE text",
        "ALTER TABLE agentpay.security_events ALTER COLUMN client_address TYPE inet"
        " USING client_address::inet",
    ),
]


def test_alembic_check_reports_column_key_index_and_default_drift(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    result = postgres.alembic("upgrade", "head", database=fresh_database)
    assert result.returncode == 0, result.stderr
    with postgres.connect_migrator(fresh_database) as conn:
        for drift, undo in DETECTABLE_DRIFT:
            conn.execute(drift)
            try:
                check = postgres.alembic("check", database=fresh_database)
            finally:
                conn.execute(undo)
            assert check.returncode != 0, drift
            assert "New upgrade operations detected" in check.stdout + check.stderr, drift
    clean = postgres.alembic("check", database=fresh_database)
    assert clean.returncode == 0, clean.stdout + clean.stderr
