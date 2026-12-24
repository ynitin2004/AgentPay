"""The M5 revision 3ce4f2d51d45 as a migration (DATA_MODEL §19.3; ADR-120, ADR-132, ADR-133).

Task M5-03: the upgrade, downgrade and upgrade again change exactly the M5 objects and restore
every M4 definition, the purchase-request trigger body included; the scope backfill adds
``execution:create`` and ``execution:read`` to exactly the credentials active at upgrade that
hold ``purchase:create``, in code-point order, prints the count and leaves every other row
byte-identical (F-96); a stored ``grt_`` value stops the upgrade with nothing changed (F-93);
the downgrade refuses, changing nothing, while any M5 history exists (a backfilled credential
included), and succeeds over rows M4 could hold.

Each test migrates its own empty database (``fresh_database``), so the session database stays
at head for everything else. Rows are written as the migration role, the table owner.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA, PostgresInstance
from .test_m3_schema import _catalog, _constraint_names, _ok, _versions
from .test_m4_migration import NOW, TTL, Seed, _id, _insert, _seed, _snapshot

pytestmark = pytest.mark.integration

M5_REVISION = "3ce4f2d51d45"
M4_REVISION = "69a91957fb9a"
REFUSAL = f"refusing to downgrade {M5_REVISION}"


def _reopen_body(conn: psycopg.Connection) -> str:
    row = conn.execute(
        "SELECT prosrc FROM pg_catalog.pg_proc"
        " WHERE oid = 'agentpay.forbid_purchase_request_reopen()'::regprocedure"
    ).fetchone()
    assert row is not None
    return str(row[0])


def _without_attnum(catalog: dict[str, list[tuple[Any, ...]]]) -> dict[str, Any]:
    return catalog | {"columns": sorted((r[0], *r[2:]) for r in catalog["columns"])}


# ---- upgrade, downgrade, upgrade --------------------------------------------------------------

M5_TABLES = {"authorization_grants", "execution_attempts"}
ADDED_ON_EARLIER_TABLES = {"purchase_requests_grant_target_key"}
REPLACED = {
    "purchase_requests_status_valid",
    "purchase_requests_decision_status",
    "agent_credentials_scopes_valid",
    "idempotency_records_operation_valid",
    "idempotency_records_principal_shape",
    "idempotency_records_response_status_valid",
    "idempotency_records_key_format",
    # The grt_ backstops (§19.15).
    "tenants_name_no_credential",
    "agents_name_no_credential",
    "purchase_requests_purpose_valid",
    "purchase_requests_description_valid",
    "approvals_note_valid",
    "audit_events_correlation_id_format",
    "security_events_correlation_id_format",
    "security_events_path_no_credential",
    # ADR-137.
    "audit_events_resource_type_valid",
}


def test_upgrade_downgrade_upgrade_changes_exactly_the_m5_objects(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4")
    with postgres.connect_migrator(db) as conn:
        before = _catalog(conn)
        body_before = _reopen_body(conn)

    result = postgres.alembic("upgrade", M5_REVISION, database=db)
    _ok(result, "upgrade M5")
    assert "execution scopes added to 0 active credential(s)" in result.stdout + result.stderr
    with postgres.connect_migrator(db) as conn:
        after = _catalog(conn)
        body_after = _reopen_body(conn)
        assert _versions(conn) == [M5_REVISION]

    tables_before = {r[0] for r in before["columns"]}
    assert {r[0] for r in after["columns"]} == tables_before | M5_TABLES
    # No column of an earlier table was added, dropped or changed.
    assert [r for r in after["columns"] if r[0] not in M5_TABLES] == before["columns"]
    old, new = _constraint_names(before), _constraint_names(after)
    assert old.keys() <= new.keys()
    added = {
        n for n in new.keys() - old.keys() if not any(n.startswith(f"{t}_") for t in M5_TABLES)
    }
    assert added == ADDED_ON_EARLIER_TABLES
    assert {n for n in old if old[n] != new[n]} == REPLACED
    for name in REPLACED - {"agent_credentials_scopes_valid", "purchase_requests_status_valid",
                            "purchase_requests_decision_status",
                            "idempotency_records_operation_valid",
                            "idempotency_records_principal_shape",
                            "idempotency_records_response_status_valid",
                            "audit_events_resource_type_valid"}:  # fmt: skip
        assert "grt_" in new[name] and "grt_" not in old[name], name
    assert "'execution:create'" in new["agent_credentials_scopes_valid"]
    for kind in ("'authorization_grant'", "'execution_attempt'"):
        assert kind in new["audit_events_resource_type_valid"], kind
        assert kind not in old["audit_events_resource_type_valid"], kind
    assert "'CANCELLED'" in new["purchase_requests_status_valid"]
    assert "'execution.create'" in new["idempotency_records_operation_valid"]
    assert {r[1] for r in after["indexes"]} - {r[1] for r in before["indexes"]} == {
        "authorization_grants_pkey",
        "authorization_grants_purchase_key",
        "authorization_grants_grant_hash_key",
        "authorization_grants_binding_key",
        "execution_attempts_pkey",
        "execution_attempts_grant_key",
        "execution_attempts_purchase_key",
        "execution_attempts_dispatch_idx",
        "purchase_requests_grant_target_key",
    }
    index_before = {r[1]: r[2] for r in before["indexes"]}
    index_after = {r[1]: r[2] for r in after["indexes"]}
    assert {n for n in index_before if index_before[n] != index_after[n]} == {
        "purchase_requests_open_expiry_idx"
    }
    assert "'AUTHORIZED'" in index_after["purchase_requests_open_expiry_idx"]
    assert set(after["functions"]) - set(before["functions"]) == {
        ("agentpay.forbid_execution_reopen()", f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}"),
        ("agentpay.forbid_grant_reopen()", f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}"),
    }
    assert body_after != body_before and "('EXECUTING', 'SUCCEEDED')" in body_after
    assert {r[1] for r in set(after["triggers"]) - set(before["triggers"])} == {
        "authorization_grants_forbid_reopen",
        "execution_attempts_forbid_reopen",
    }
    granted = set(after["column_acl"]) - set(before["column_acl"])
    assert {(r[0], r[1]) for r in granted} == {
        ("authorization_grants", c)
        for c in ("grant_hash", "hash_key_id", "status", "claimed_at", "closed_at", "updated_at")
    } | {
        ("execution_attempts", c)
        for c in ("status", "attempt_count", "next_attempt_at", "lease_expires_at",
                  "outcome_uncertain", "last_error_code", "failure_code", "simulator_reference",
                  "result_recorded_at", "updated_at", "completed_at")
    }  # fmt: skip
    assert all(f"{APP_ROLE}=w/" in str(r[2]) for r in granted)

    _ok(postgres.alembic("downgrade", M4_REVISION, database=db), "downgrade M5")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == before
        assert _reopen_body(conn) == body_before
        assert _versions(conn) == [M4_REVISION]

    _ok(postgres.alembic("upgrade", M5_REVISION, database=db), "upgrade M5 again")
    with postgres.connect_migrator(db) as conn:
        assert _without_attnum(_catalog(conn)) == _without_attnum(after)
        assert _reopen_body(conn) == body_after


# ---- the scope backfill (ADR-133, F-96) -------------------------------------------------------


def _credential(seed: Seed, scopes: list[str], *, created: datetime, expires: datetime,
                revoked: bool = False) -> uuid.UUID:  # fmt: skip
    """A credential of a fresh agent of the seed's tenant."""
    agent_id, credential_id = _id(), _id()
    _insert(seed.conn, "agents", {"id": agent_id, "tenant_id": seed.tenant_id,
                                  "name": f"agent-{agent_id.hex[:12]}", "status": "ACTIVE",
                                  "created_at": created, "updated_at": created,
                                  "revoked_at": None})  # fmt: skip
    _insert(seed.conn, "agent_credentials", {
        "id": credential_id, "tenant_id": seed.tenant_id, "agent_id": agent_id,
        "credential_hash": uuid.uuid4().bytes * 2, "hash_key_id": "local", "scopes": scopes,
        "replaces_credential_id": None, "created_at": created, "expires_at": expires,
        "revoked_at": created + timedelta(hours=1) if revoked else None,
        "revocation_reason": "ROTATED" if revoked else None,
        "last_used_at": created + timedelta(minutes=5)})  # fmt: skip
    return credential_id


def _credentials(conn: psycopg.Connection) -> dict[str, Any]:
    return {
        str(r[0]): r[1]
        for r in conn.execute("SELECT c.id, to_jsonb(c) FROM agentpay.agent_credentials c")
    }


def _seed_credentials(seed: Seed) -> dict[str, uuid.UUID]:
    # The backfill compares with the database clock, so these are relative to wall time.
    now = datetime.now(UTC)
    active = {"created": now - timedelta(days=1), "expires": now + timedelta(days=89)}
    return {
        "full": _credential(seed, ["purchase:create", "purchase:read"], **active),
        "create_only": _credential(seed, ["purchase:create"], **active),
        "read_only": _credential(seed, ["purchase:read"], **active),
        "no_scopes": _credential(seed, [], **active),
        "revoked": _credential(seed, ["purchase:create", "purchase:read"], revoked=True,
                               **active),
        "expired": _credential(seed, ["purchase:create"], created=now - timedelta(days=10),
                               expires=now - timedelta(days=1)),
    }  # fmt: skip


def test_the_backfill_adds_execution_scopes_to_exactly_the_active_purchase_create_credentials(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4")
    with postgres.connect_migrator(db) as conn, conn.transaction():
        seed = _seed(conn, at_m4=True)
        seed.purchase("AUTHORIZE")
        ids = _seed_credentials(seed)
    with postgres.connect_migrator(db) as conn:
        credentials_before = _credentials(conn)
        rows_before = _snapshot(conn, seed.tenant_id)

    result = postgres.alembic("upgrade", M5_REVISION, database=db)

    _ok(result, "upgrade M5")
    assert "execution scopes added to 2 active credential(s)" in result.stdout + result.stderr
    with postgres.connect_migrator(db) as conn:
        credentials_after = _credentials(conn)
        assert _snapshot(conn, seed.tenant_id) == rows_before
        audit = conn.execute("SELECT count(*) FROM agentpay.audit_events").fetchone()
    assert audit == (0,)
    changed = {key for key, value in credentials_after.items() if value != credentials_before[key]}
    assert changed == {str(ids["full"]), str(ids["create_only"])}
    # Only scopes changed, in code-point order, as identity.scopes.validate_scopes stores them.
    for name, expected in (
        ("full", ["execution:create", "execution:read", "purchase:create", "purchase:read"]),
        ("create_only", ["execution:create", "execution:read", "purchase:create"]),
    ):
        key = str(ids[name])
        assert credentials_after[key]["scopes"] == expected, name
        assert credentials_after[key] | {"scopes": None} == credentials_before[key] | {
            "scopes": None
        }, name

    # ADR-133: the downgrade does not undo the backfill, so it now refuses, changing nothing.
    with postgres.connect_migrator(db) as conn:
        catalog = _catalog(conn)
    refused = postgres.alembic("downgrade", M4_REVISION, database=db)
    assert refused.returncode != 0
    assert REFUSAL in refused.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M5_REVISION]
        assert _catalog(conn) == catalog
        assert _credentials(conn) == credentials_after


# ---- a stored grt_ value stops the upgrade (F-93) ---------------------------------------------


def _grt_tenant_name(seed: Seed) -> None:
    seed.conn.execute(
        "UPDATE agentpay.tenants SET name = 'acme grt_corp' WHERE id = %s", (seed.tenant_id,)
    )


def _grt_agent_name(seed: Seed) -> None:
    seed.conn.execute("UPDATE agentpay.agents SET name = 'GRT_bot' WHERE id = %s", (seed.agent_id,))


def _grt_purpose(seed: Seed) -> None:
    request_id = seed.purchase("AUTHORIZE")
    # The table owner rewrites the open row; the M4 trigger refuses a same-status write, so it
    # is disabled for this seed only (re-enabled before the upgrade).
    seed.conn.execute(
        "ALTER TABLE agentpay.purchase_requests DISABLE TRIGGER purchase_requests_forbid_reopen"
    )
    seed.conn.execute(
        "UPDATE agentpay.purchase_requests SET description = 'pay grt_abc' WHERE id = %s",
        (request_id,),
    )
    seed.conn.execute(
        "ALTER TABLE agentpay.purchase_requests ENABLE TRIGGER purchase_requests_forbid_reopen"
    )


def _grt_note(seed: Seed) -> None:
    approval_id = seed.approval(seed.purchase("REQUIRE_HUMAN_APPROVAL"))
    seed.conn.execute(
        "UPDATE agentpay.approvals SET note = 'see Grt_x' WHERE id = %s", (approval_id,)
    )


def _grt_request_path(seed: Seed) -> None:
    _insert(seed.conn, "security_events", {
        "id": _id(), "created_at": NOW, "reason": "unknown_credential",
        "request_method": "POST", "request_path": "/v1/executions/grt_abc",
        "correlation_id": "corr-1"})  # fmt: skip


@pytest.mark.parametrize(
    "stored", [_grt_tenant_name, _grt_agent_name, _grt_purpose, _grt_note, _grt_request_path]
)
def test_a_stored_grt_value_stops_the_upgrade_and_changes_nothing(
    postgres: PostgresInstance, fresh_database: str, stored: Any
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4")
    with postgres.connect_migrator(db) as conn:
        with conn.transaction():
            seed = _seed(conn, at_m4=True)
            ids = _seed_credentials(seed)
            stored(seed)
        catalog = _catalog(conn)
        body = _reopen_body(conn)
        credentials = _credentials(conn)

    result = postgres.alembic("upgrade", M5_REVISION, database=db)

    assert result.returncode != 0
    assert "CheckViolation" in result.stderr or "check constraint" in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M4_REVISION]
        assert _catalog(conn) == catalog
        assert _reopen_body(conn) == body
        # The backfill ran before step 6 and was rolled back with it.
        assert _credentials(conn) == credentials
    assert ids


# ---- the downgrade refuses while M5 history exists (§19.3, ADR-132) --------------------------


def _authorized(seed: Seed) -> uuid.UUID:
    request_id = seed.purchase("AUTHORIZE")
    seed.conn.execute(
        "UPDATE agentpay.purchase_requests SET status = 'AUTHORIZED', updated_at = %s"
        " WHERE id = %s",
        (NOW + timedelta(seconds=1), request_id),
    )
    return request_id


def _grant(seed: Seed, request_id: uuid.UUID) -> uuid.UUID:
    grant_id = _id()
    _insert(seed.conn, "authorization_grants", {
        "id": grant_id, "tenant_id": seed.tenant_id, "agent_id": seed.agent_id,
        "purchase_request_id": request_id, "merchant_id": "acme", "amount_minor": 30_000,
        "currency": "INR", "grant_hash": uuid.uuid4().bytes * 2, "hash_key_id": "local",
        "status": "ISSUED", "expires_at": NOW + timedelta(minutes=5), "created_at": NOW,
        "updated_at": NOW, "claimed_at": None, "closed_at": None})  # fmt: skip
    return grant_id


def _a_grant(seed: Seed) -> None:
    _grant(seed, _authorized(seed))


def _an_execution(seed: Seed) -> None:
    request_id = _authorized(seed)
    grant_id = _grant(seed, request_id)
    seed.conn.execute(
        "UPDATE agentpay.authorization_grants SET status = 'CLAIMED', claimed_at = %s"
        " WHERE id = %s",
        (NOW + timedelta(seconds=2), grant_id),
    )
    seed.conn.execute(
        "UPDATE agentpay.purchase_requests SET status = 'EXECUTING', updated_at = %s WHERE id = %s",
        (NOW + timedelta(seconds=2), request_id),
    )
    _insert(seed.conn, "execution_attempts", {
        "id": _id(), "tenant_id": seed.tenant_id, "agent_id": seed.agent_id,
        "purchase_request_id": request_id, "grant_id": grant_id, "merchant_id": "acme",
        "amount_minor": 30_000, "currency": "INR", "status": "PENDING", "attempt_count": 0,
        "next_attempt_at": NOW, "lease_expires_at": None, "outcome_uncertain": False,
        "last_error_code": None, "failure_code": None, "simulator_reference": None,
        "result_recorded_at": None, "created_at": NOW, "updated_at": NOW,
        "completed_at": None})  # fmt: skip


def _an_execution_record(seed: Seed) -> None:
    _insert(seed.conn, "idempotency_records", {
        "id": _id(), "tenant_id": seed.tenant_id, "agent_id": seed.agent_id,
        "operation": "execution.create", "idempotency_key": f"exec-{uuid.uuid4().hex[:8]}",
        "request_hash": b"\x04" * 32, "resource_id": seed.purchase("AUTHORIZE"),
        "response_status": 202, "response_body": b"{}", "created_at": NOW,
        "expires_at": NOW + timedelta(hours=24)})  # fmt: skip


def _an_authorized_request(seed: Seed) -> None:
    _authorized(seed)


def _a_request_moved_by(status: str) -> Any:
    def history(seed: Seed) -> None:
        request_id = seed.purchase("AUTHORIZE")
        seed.conn.execute(
            "UPDATE agentpay.purchase_requests SET status = %s, updated_at = %s WHERE id = %s",
            (status, NOW + timedelta(seconds=1), request_id),
        )

    history.__name__ = f"_an_authorize_request_{status.lower()}"
    return history


def _a_settled_request(status: str) -> Any:
    def history(seed: Seed) -> None:
        request_id = _authorized(seed)
        for step in ("EXECUTING", status):
            seed.conn.execute(
                "UPDATE agentpay.purchase_requests SET status = %s, updated_at = %s WHERE id = %s",
                (step, NOW + timedelta(seconds=2), request_id),
            )

    history.__name__ = f"_a_request_{status.lower()}"
    return history


def _a_credential_with_an_m5_scope(seed: Seed) -> None:
    now = datetime.now(UTC)
    # Revoked, so it is not "active": the refusal covers any credential holding an M5 scope.
    _credential(seed, ["execution:read"], created=now - timedelta(days=1),
                expires=now + timedelta(days=89), revoked=True)  # fmt: skip


def _an_audit_row_naming(resource_type: str) -> Any:
    # An R17 record for an unknown grant or execution: no grant or execution row exists.
    def history(seed: Seed) -> None:
        _insert(seed.conn, "audit_events", {
            "id": _id(), "tenant_id": seed.tenant_id, "created_at": NOW,
            "actor_type": "agent", "actor_id": seed.agent_id, "action": "resource.not_found",
            "resource_type": resource_type, "resource_id": _id(), "correlation_id": "corr-1",
            "metadata": Jsonb({"requested_id_valid": True})})  # fmt: skip

    history.__name__ = f"_an_audit_row_naming_{resource_type}"
    return history


@pytest.mark.parametrize(
    "history",
    [
        _an_audit_row_naming("authorization_grant"),
        _an_audit_row_naming("execution_attempt"),
        _a_grant,
        _an_execution,
        _an_execution_record,
        _an_authorized_request,
        _a_request_moved_by("CANCELLED"),
        _a_request_moved_by("DENIED"),
        _a_settled_request("SUCCEEDED"),
        _a_settled_request("FAILED"),
        _a_credential_with_an_m5_scope,
    ],
    ids=lambda h: h.__name__,
)
def test_the_downgrade_refuses_while_m5_history_exists(
    postgres: PostgresInstance, fresh_database: str, history: Any
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M5_REVISION, database=db), "upgrade M5")
    with postgres.connect_migrator(db) as conn:
        with conn.transaction():
            seed = _seed(conn, at_m4=True)
            seed.purchase("AUTHORIZE")
            history(seed)
        catalog = _catalog(conn)
        rows = _snapshot(conn, seed.tenant_id)
        credentials = _credentials(conn)
        grants = conn.execute(
            "SELECT count(*) FROM agentpay.authorization_grants"
            " UNION ALL SELECT count(*) FROM agentpay.execution_attempts"
        ).fetchall()

    result = postgres.alembic("downgrade", M4_REVISION, database=db)

    assert result.returncode != 0
    assert REFUSAL in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M5_REVISION]
        assert _catalog(conn) == catalog
        assert _snapshot(conn, seed.tenant_id) == rows
        assert _credentials(conn) == credentials
        assert (
            conn.execute(
                "SELECT count(*) FROM agentpay.authorization_grants"
                " UNION ALL SELECT count(*) FROM agentpay.execution_attempts"
            ).fetchall()
            == grants
        )


def test_the_downgrade_keeps_every_row_m4_could_hold(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M5_REVISION, database=db), "upgrade M5")
    with postgres.connect_migrator(db) as conn, conn.transaction():
        seed = _seed(conn, at_m4=True)
        held = seed.purchase("REQUIRE_HUMAN_APPROVAL")
        seed.reservation(held, NOW, expired=False)
        seed.purchase("AUTHORIZE", created_at=NOW - timedelta(days=1))
        expired = seed.purchase("AUTHORIZE", created_at=NOW - 2 * TTL, expires_at=NOW - TTL)
        seed.conn.execute(
            "UPDATE agentpay.purchase_requests SET status = 'EXPIRED', updated_at = %s"
            " WHERE id = %s",
            (NOW, expired),
        )
        seed.purchase("DENY")
        seed.agent_record(held)
        seed.human_record(seed.approval(seed.purchase("REQUIRE_HUMAN_APPROVAL")))
        now = datetime.now(UTC)
        # Credentials M4 could hold that the backfill would not touch.
        _credential(seed, ["purchase:read"], created=now - timedelta(days=1),
                    expires=now + timedelta(days=89))  # fmt: skip
    with postgres.connect_migrator(db) as conn:
        before = _snapshot(conn, seed.tenant_id)
        credentials = _credentials(conn)

    _ok(postgres.alembic("downgrade", M4_REVISION, database=db), "downgrade M5")

    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M4_REVISION]
        assert _snapshot(conn, seed.tenant_id) == before
        assert _credentials(conn) == credentials
        tables = {
            str(r[0])
            for r in conn.execute(
                sql.SQL("SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = %s"),
                (SCHEMA,),
            )
        }
    assert not tables & M5_TABLES
