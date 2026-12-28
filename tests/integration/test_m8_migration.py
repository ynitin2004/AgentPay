"""The M8 revision 054dda388d6a as a migration (DATA_MODEL §22.5, §22.10; ADR-180, ADR-189).

Task M8-06a: upgrade, downgrade and upgrade again on a fresh database change exactly the M8
objects (two tables, their keys and five indexes, two trigger functions owner-only, two
triggers, the §22.8 column grants, the eleven ``whsec_`` backstops and the audit resource type)
and the downgrade restores every M7 definition; the constraints whose definition holds
``whsec_`` are exactly those holding ``grt_``, which are M7's ``grt_`` list plus the two new
ones; the downgrade refuses, changing nothing, while a webhook endpoint or an audit row naming
``webhook_endpoint`` exists; and the upgrade stops, changing nothing, when an existing row
already holds ``whsec_``.

Each test migrates its own empty database (``fresh_database``), so the session database stays
at head for everything else. Rows are written as the migration role, the table owner.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

import psycopg
import pytest
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import PostgresInstance
from .test_m3_schema import _catalog, _constraint_names, _ok, _versions
from .test_m4_migration import NOW, _id, _insert, _unique

pytestmark = pytest.mark.integration

M8_REVISION = "054dda388d6a"
M7_REVISION = "7d3e5a91c2b4"
REFUSAL = f"refusing to downgrade {M8_REVISION}"
M8_TABLES = {"webhook_endpoints", "webhook_deliveries"}
M8_INDEXES = {
    "webhook_endpoints_pkey",
    "webhook_endpoints_tenant_id_key",
    "webhook_endpoints_active_slot_key",
    "webhook_endpoints_active_url_key",
    "webhook_endpoints_tenant_created_idx",
    "webhook_deliveries_pkey",
    "webhook_deliveries_endpoint_event_key",
    "webhook_deliveries_due_idx",
    "webhook_deliveries_endpoint_created_idx",
}
M8_RELATIONS = M8_TABLES | M8_INDEXES
# DATA_MODEL §22.5: every CHECK that refused agp_ and grt_ at 7d3e5a91c2b4.
BACKSTOPS = {
    "tenants_name_no_credential",
    "agents_name_no_credential",
    "purchase_requests_purpose_valid",
    "purchase_requests_description_valid",
    "approvals_note_valid",
    "audit_events_correlation_id_format",
    "security_events_path_no_credential",
    "security_events_correlation_id_format",
    "idempotency_records_key_format",
    "outbox_events_correlation_id_format",
    "outbox_events_payload_valid",
}
NEW_WITH_PREFIXES = {"webhook_endpoints_url_valid", "webhook_deliveries_body_valid"}
ENDPOINT_UPDATE_COLUMNS = {
    "status",
    "updated_at",
    "disabled_at",
    "secret_id",
    "secret_created_at",
    "secret_ciphertext",
    "secret_key_id",
    "previous_secret_id",
    "previous_secret_ciphertext",
    "previous_secret_key_id",
    "previous_secret_expires_at",
}
DELIVERY_UPDATE_COLUMNS = {
    "status",
    "attempt_count",
    "next_attempt_at",
    "last_attempt_at",
    "last_response_status",
    "last_failure",
    "completed_at",
}
OWNER_ONLY = f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}"


def _containing(catalog: dict[str, list[tuple[Any, ...]]], text: str) -> set[str]:
    return {name for name, definition in _constraint_names(catalog).items() if text in definition}


def _tenant(conn: psycopg.Connection, name: str | None = None) -> uuid.UUID:
    tenant_id = _id()
    _insert(conn, "tenants", {"id": tenant_id, "name": name or _unique("tenant"),
                              "status": "ACTIVE", "created_at": NOW})  # fmt: skip
    return tenant_id


def _endpoint(conn: psycopg.Connection, tenant_id: uuid.UUID) -> uuid.UUID:
    endpoint_id = _id()
    _insert(conn, "webhook_endpoints", {
        "id": endpoint_id, "tenant_id": tenant_id, "url": "https://hooks.example.com/in",
        "event_types": ["purchase_request.created"], "status": "ACTIVE", "slot": 1,
        "secret_id": _id(), "secret_created_at": NOW, "secret_ciphertext": b"\x07" * 77,
        "secret_key_id": "local", "created_at": NOW, "updated_at": NOW})  # fmt: skip
    return endpoint_id


def _audit(conn: psycopg.Connection, tenant_id: uuid.UUID, resource_type: str) -> None:
    _insert(conn, "audit_events", {
        "id": _id(), "tenant_id": tenant_id, "created_at": NOW, "actor_type": "operator",
        "actor_id": None, "action": f"{resource_type}.created", "resource_type": resource_type,
        "resource_id": _id(), "correlation_id": "corr-1", "metadata": Jsonb({})})  # fmt: skip


def _rows(conn: psycopg.Connection) -> list[tuple[Any, ...]]:
    return conn.execute(
        "SELECT 'tenant', to_jsonb(t)::text FROM agentpay.tenants t"
        " UNION ALL SELECT 'audit', to_jsonb(a)::text FROM agentpay.audit_events a"
        " UNION ALL SELECT 'endpoint', to_jsonb(e)::text FROM agentpay.webhook_endpoints e"
        " UNION ALL SELECT 'delivery', to_jsonb(d)::text FROM agentpay.webhook_deliveries d"
        " ORDER BY 1, 2"
    ).fetchall()


# ---- upgrade, downgrade, upgrade --------------------------------------------------------------


def test_upgrade_downgrade_upgrade_changes_exactly_the_m8_objects(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M7_REVISION, database=db), "upgrade M7")
    with postgres.connect_migrator(db) as conn:
        before = _catalog(conn)

    _ok(postgres.alembic("upgrade", M8_REVISION, database=db), "upgrade M8")
    with postgres.connect_migrator(db) as conn:
        after = _catalog(conn)
        assert _versions(conn) == [M8_REVISION]

    tables_before = {r[0] for r in before["columns"]}
    assert {r[0] for r in after["columns"]} == tables_before | M8_TABLES
    # No column or table ACL of an earlier table changed.
    assert [r for r in after["columns"] if r[0] not in M8_TABLES] == before["columns"]
    assert [r for r in after["table_acl"] if r[0] not in M8_RELATIONS] == before["table_acl"]
    # Earlier constraints: exactly the backstops and the resource types changed, by name.
    old, new = _constraint_names(before), _constraint_names(after)
    changed = {name for name in old if new[name] != old[name]}
    assert changed == BACKSTOPS | {"audit_events_resource_type_valid"}
    assert old.keys() <= new.keys()
    assert {n for n in new.keys() - old.keys()} == {
        n for table, n, _d in after["constraints"] if table in M8_TABLES
    }
    for name in BACKSTOPS:
        assert "whsec_" not in old[name] and "whsec_" in new[name], name
    assert "'webhook_endpoint'::text" in new["audit_events_resource_type_valid"]
    # Indexes: the nine new ones; every earlier one unchanged.
    assert {r[1] for r in after["indexes"]} - {r[1] for r in before["indexes"]} == M8_INDEXES
    index_after = {r[1]: r[2] for r in after["indexes"]}
    assert all(index_after[name] == d for _t, name, d in before["indexes"])
    # Two functions, executable by their owner only; two triggers.
    assert set(after["functions"]) - set(before["functions"]) == {
        ("agentpay.forbid_webhook_endpoint_reopen()", OWNER_ONLY),
        ("agentpay.forbid_webhook_delivery_reopen()", OWNER_ONLY),
    }
    assert set(before["functions"]) <= set(after["functions"])
    assert set(after["triggers"]) - set(before["triggers"]) == {
        ("webhook_deliveries", "webhook_deliveries_forbid_reopen",
         "CREATE TRIGGER webhook_deliveries_forbid_reopen BEFORE INSERT OR UPDATE"
         " ON agentpay.webhook_deliveries FOR EACH ROW"
         " EXECUTE FUNCTION agentpay.forbid_webhook_delivery_reopen()"),
        ("webhook_endpoints", "webhook_endpoints_forbid_reopen",
         "CREATE TRIGGER webhook_endpoints_forbid_reopen BEFORE INSERT OR UPDATE"
         " ON agentpay.webhook_endpoints FOR EACH ROW"
         " EXECUTE FUNCTION agentpay.forbid_webhook_endpoint_reopen()"),
    }  # fmt: skip
    assert set(before["triggers"]) <= set(after["triggers"])
    # Column grants: exactly DATA_MODEL §22.8, UPDATE only, to the application role.
    granted = set(after["column_acl"]) - set(before["column_acl"])
    assert {(r[0], r[1]) for r in granted} == {
        ("webhook_endpoints", c) for c in ENDPOINT_UPDATE_COLUMNS
    } | {("webhook_deliveries", c) for c in DELIVERY_UPDATE_COLUMNS}
    assert all(str(r[2]) == f"{{{APP_ROLE}=w/{MIGRATION_ROLE}}}" for r in granted)
    assert set(before["column_acl"]) <= set(after["column_acl"])
    # Table grants: SELECT and INSERT (no UPDATE on every column, no DELETE).
    table_acl = {r[0]: str(r[1]) for r in after["table_acl"] if r[0] in M8_TABLES}
    for table in M8_TABLES:
        assert f"{APP_ROLE}=ar/{MIGRATION_ROLE}" in table_acl[table], table

    _ok(postgres.alembic("downgrade", M7_REVISION, database=db), "downgrade M8")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == before
        assert _versions(conn) == [M7_REVISION]

    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade M8 again")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == after
        assert _versions(conn) == [M8_REVISION]


def test_the_whsec_backstops_are_exactly_the_grt_ones_plus_the_new_tables(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M7_REVISION, database=db), "upgrade M7")
    with postgres.connect_migrator(db) as conn:
        grt_at_m7 = _containing(_catalog(conn), "grt_")
        assert _containing(_catalog(conn), "whsec_") == set()
    assert grt_at_m7 == BACKSTOPS

    _ok(postgres.alembic("upgrade", M8_REVISION, database=db), "upgrade M8")
    with postgres.connect_migrator(db) as conn:
        catalog = _catalog(conn)
    whsec, grt, agp = (_containing(catalog, p) for p in ("whsec_", "grt_", "agp_"))
    assert whsec == grt == agp == grt_at_m7 | NEW_WITH_PREFIXES
    # One refusal of each prefix per backstop (the payload rule names payload::text once each).
    for name, definition in _constraint_names(catalog).items():
        assert definition.count("whsec_") == definition.count("grt_"), name


# ---- the downgrade refuses while webhook configuration or its history exists (ADR-189) --------


def _an_endpoint(conn: psycopg.Connection) -> None:
    _endpoint(conn, _tenant(conn))


def _a_disabled_endpoint_with_a_cancelled_delivery(conn: psycopg.Connection) -> None:
    tenant_id = _tenant(conn)
    endpoint_id = _endpoint(conn, tenant_id)
    _insert(conn, "webhook_deliveries", {
        "id": _id(), "tenant_id": tenant_id, "endpoint_id": endpoint_id, "event_id": _id(),
        "event_type": "purchase_request.created", "body": "{}", "status": "PENDING",
        "attempt_count": 0, "next_attempt_at": NOW, "created_at": NOW})  # fmt: skip
    conn.execute(
        "UPDATE agentpay.webhook_deliveries SET status = 'CANCELLED', next_attempt_at = NULL,"
        " completed_at = %s",
        (NOW,),
    )
    conn.execute(
        "UPDATE agentpay.webhook_endpoints SET status = 'DISABLED', disabled_at = %s,"
        " secret_ciphertext = NULL, secret_key_id = NULL",
        (NOW,),
    )


def _an_audit_row_naming_an_endpoint(conn: psycopg.Connection) -> None:
    # Alone, with no endpoint row: the M7 resource-type CHECK would refuse it.
    _audit(conn, _tenant(conn), "webhook_endpoint")


@pytest.mark.parametrize(
    "history",
    [
        _an_endpoint,
        _a_disabled_endpoint_with_a_cancelled_delivery,
        _an_audit_row_naming_an_endpoint,
    ],
    ids=lambda h: h.__name__,
)
def test_the_downgrade_refuses_while_m8_data_exists(
    postgres: PostgresInstance,
    fresh_database: str,
    history: Callable[[psycopg.Connection], None],
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M8_REVISION, database=db), "upgrade M8")
    with postgres.connect_migrator(db) as conn:
        with conn.transaction():
            history(conn)
        catalog = _catalog(conn)
        rows = _rows(conn)

    result = postgres.alembic("downgrade", M7_REVISION, database=db)

    assert result.returncode != 0
    assert REFUSAL in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M8_REVISION]
        assert _catalog(conn) == catalog
        assert _rows(conn) == rows


def test_the_downgrade_keeps_every_row_m7_could_hold(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M8_REVISION, database=db), "upgrade M8")
    with postgres.connect_migrator(db) as conn, conn.transaction():
        tenant_id = _tenant(conn)
        _audit(conn, tenant_id, "tenant")
    with postgres.connect_migrator(db) as conn:
        rows = _rows(conn)

    _ok(postgres.alembic("downgrade", M7_REVISION, database=db), "downgrade M8")

    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M7_REVISION]
        assert (
            conn.execute(
                "SELECT 'tenant', to_jsonb(t)::text FROM agentpay.tenants t"
                " UNION ALL SELECT 'audit', to_jsonb(a)::text FROM agentpay.audit_events a"
                " ORDER BY 1, 2"
            ).fetchall()
            == rows
        )


# ---- the upgrade stops on a stored whsec_ (DATA_MODEL §22.5) ----------------------------------


def test_the_upgrade_stops_without_change_when_a_stored_value_holds_whsec(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M7_REVISION, database=db), "upgrade M7")
    with postgres.connect_migrator(db) as conn:
        with conn.transaction():
            _tenant(conn, name=f"Team whsec_{uuid.uuid4().hex[:6]}")
        catalog = _catalog(conn)

    result = postgres.alembic("upgrade", M8_REVISION, database=db)

    assert result.returncode != 0
    assert "tenants_name_no_credential" in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M7_REVISION]
        assert _catalog(conn) == catalog
