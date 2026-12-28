"""The M6 revision 083e20abea67 as a migration (DATA_MODEL §20.3; ADR-147; F-114).

Task M6-02a: the upgrade, downgrade and upgrade again change exactly the M6 objects (two
tables, their keys, the outbox partial index, trigger and function, the reconciliation index,
the four column grants and the ``forbid_execution_reopen`` body) and the downgrade restores the
M5 function body byte for byte; the downgrade refuses, changing nothing, while any unpublished
outbox row or any ``execution.reconciliation_resolved`` audit row exists, and succeeds over
published events and inbox rows (delivery bookkeeping), keeping every other row.

Each test migrates its own empty database (``fresh_database``), so the session database stays
at head for everything else. Rows are written as the migration role, the table owner.
"""

from __future__ import annotations

import uuid
from typing import Any

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA, PostgresInstance
from .test_m3_schema import _catalog, _constraint_names, _ok, _versions
from .test_m4_migration import NOW, Seed, _id, _insert, _seed, _snapshot

pytestmark = pytest.mark.integration

M6_REVISION = "083e20abea67"
M5_REVISION = "3ce4f2d51d45"
REFUSAL = f"refusing to downgrade {M6_REVISION}"
M6_TABLES = {"outbox_events", "consumer_inbox"}
M6_INDEXES = {
    "outbox_events_pkey",
    "outbox_events_unpublished_idx",
    "consumer_inbox_pkey",
    "execution_attempts_reconciliation_idx",
}
M6_RELATIONS = M6_TABLES | M6_INDEXES
EXECUTION_REOPEN = "agentpay.forbid_execution_reopen()"


def _function_body(conn: psycopg.Connection, function: str = EXECUTION_REOPEN) -> str:
    row = conn.execute(
        "SELECT prosrc FROM pg_catalog.pg_proc WHERE oid = %s::regprocedure", (function,)
    ).fetchone()
    assert row is not None
    return str(row[0])


def _tables(conn: psycopg.Connection) -> set[str]:
    return {
        str(r[0])
        for r in conn.execute(
            sql.SQL("SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = %s"), (SCHEMA,)
        )
    }


def _audit(seed: Seed, action: str) -> None:
    _insert(seed.conn, "audit_events", {
        "id": _id(), "tenant_id": seed.tenant_id, "created_at": NOW, "actor_type": "operator",
        "actor_id": None, "action": action, "resource_type": "purchase_request",
        "resource_id": _id(), "correlation_id": "corr-1",
        "metadata": Jsonb({"execution_id": str(_id())})})  # fmt: skip


def _event(seed: Seed, *, published: bool) -> uuid.UUID:
    event_id = _id()
    _insert(seed.conn, "outbox_events", {
        "event_id": event_id, "tenant_id": seed.tenant_id, "aggregate_type": "purchase_request",
        "aggregate_id": _id(), "event_type": "purchase_request.created", "schema_version": 1,
        "topic": "agentpay.purchase-requests.v1", "correlation_id": "corr-1",
        "trace_context": None, "payload": Jsonb({"agent_id": str(seed.agent_id)}),
        "created_at": NOW, "next_attempt_at": NOW, "attempt_count": 0,
        "last_error_code": None, "published_at": None})  # fmt: skip
    if published:
        seed.conn.execute(
            "UPDATE agentpay.outbox_events SET attempt_count = 1, published_at = %s"
            " WHERE event_id = %s",
            (NOW, event_id),
        )
    return event_id


def _inbox_row(seed: Seed) -> None:
    _insert(seed.conn, "consumer_inbox", {
        "consumer_name": "execution-dispatch", "event_id": _id(),
        "event_type": "execution.requested", "processed_at": NOW})  # fmt: skip


def _delivery_counts(conn: psycopg.Connection) -> list[tuple[Any, ...]]:
    return conn.execute(
        "SELECT count(*), count(published_at) FROM agentpay.outbox_events"
        " UNION ALL SELECT count(*), 0 FROM agentpay.consumer_inbox"
    ).fetchall()


# ---- upgrade, downgrade, upgrade --------------------------------------------------------------


def test_upgrade_downgrade_upgrade_changes_exactly_the_m6_objects(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M5_REVISION, database=db), "upgrade M5")
    with postgres.connect_migrator(db) as conn:
        before = _catalog(conn)
        body_before = _function_body(conn)

    _ok(postgres.alembic("upgrade", M6_REVISION, database=db), "upgrade M6")
    with postgres.connect_migrator(db) as conn:
        after = _catalog(conn)
        body_after = _function_body(conn)
        outbox_body = _function_body(conn, "agentpay.forbid_outbox_rewrite()")
        assert _versions(conn) == [M6_REVISION]

    tables_before = {r[0] for r in before["columns"]}
    assert {r[0] for r in after["columns"]} == tables_before | M6_TABLES
    # No column, constraint or table ACL of an earlier table was added, dropped or changed.
    assert [r for r in after["columns"] if r[0] not in M6_TABLES] == before["columns"]
    old, new = _constraint_names(before), _constraint_names(after)
    assert {n: d for n, d in new.items() if n in old} == old
    assert {n for n in new.keys() - old.keys()} == {
        n for _t, n, _d in after["constraints"] if _t in M6_TABLES
    }
    assert [r for r in after["table_acl"] if r[0] not in M6_RELATIONS] == before["table_acl"]
    assert {r[1] for r in after["indexes"]} - {r[1] for r in before["indexes"]} == M6_INDEXES
    index_before = {r[1]: r[2] for r in before["indexes"]}
    index_after = {r[1]: r[2] for r in after["indexes"]}
    assert all(index_after[n] == d for n, d in index_before.items())
    # One new function, owner-only; forbid_execution_reopen kept its ACL (CREATE OR REPLACE).
    assert set(after["functions"]) - set(before["functions"]) == {
        ("agentpay.forbid_outbox_rewrite()", f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}"),
    }
    assert set(before["functions"]) <= set(after["functions"])
    assert body_after != body_before
    assert "OLD.status = 'RECONCILIATION_REQUIRED'" in body_after
    assert "RECONCILIATION_REQUIRED" not in body_before
    assert "outbox_events_unpublished_kept" in outbox_body
    assert set(after["triggers"]) - set(before["triggers"]) == {
        ("outbox_events", "outbox_events_forbid_rewrite",
         "CREATE TRIGGER outbox_events_forbid_rewrite BEFORE INSERT OR DELETE OR UPDATE"
         " ON agentpay.outbox_events FOR EACH ROW"
         " EXECUTE FUNCTION agentpay.forbid_outbox_rewrite()"),
    }  # fmt: skip
    assert set(before["triggers"]) <= set(after["triggers"])
    granted = set(after["column_acl"]) - set(before["column_acl"])
    assert {(r[0], r[1]) for r in granted} == {
        ("outbox_events", c)
        for c in ("attempt_count", "next_attempt_at", "last_error_code", "published_at")
    }
    assert all(f"{APP_ROLE}=w/" in str(r[2]) for r in granted)
    assert set(before["column_acl"]) <= set(after["column_acl"])

    _ok(postgres.alembic("downgrade", M5_REVISION, database=db), "downgrade M6")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == before
        # The M5 body exactly as 3ce4f2d51d45 wrote it.
        assert _function_body(conn) == body_before
        assert _versions(conn) == [M5_REVISION]

    _ok(postgres.alembic("upgrade", M6_REVISION, database=db), "upgrade M6 again")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == after
        assert _function_body(conn) == body_after


# ---- the downgrade refuses while undelivered or resolved history exists (ADR-147) -------------


def _an_unpublished_event(seed: Seed) -> None:
    _event(seed, published=False)


def _a_claimed_failed_event(seed: Seed) -> None:
    event_id = _event(seed, published=False)
    seed.conn.execute(
        "UPDATE agentpay.outbox_events SET attempt_count = 1,"
        " last_error_code = 'BROKER_UNAVAILABLE' WHERE event_id = %s",
        (event_id,),
    )


def _an_unpublished_event_among_published_ones(seed: Seed) -> None:
    _event(seed, published=True)
    _event(seed, published=False)
    _inbox_row(seed)


def _a_resolved_execution(seed: Seed) -> None:
    # The audit row is the durable trace of the M6 exit; every event of it already published.
    _audit(seed, "execution.reconciliation_resolved")
    _event(seed, published=True)


@pytest.mark.parametrize(
    "history",
    [
        _an_unpublished_event,
        _a_claimed_failed_event,
        _an_unpublished_event_among_published_ones,
        _a_resolved_execution,
    ],
    ids=lambda h: h.__name__,
)
def test_the_downgrade_refuses_while_m6_history_exists(
    postgres: PostgresInstance, fresh_database: str, history: Any
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M6_REVISION, database=db), "upgrade M6")
    with postgres.connect_migrator(db) as conn:
        with conn.transaction():
            seed = _seed(conn, at_m4=True)
            seed.purchase("AUTHORIZE")
            history(seed)
        catalog = _catalog(conn)
        body = _function_body(conn)
        rows = _snapshot(conn, seed.tenant_id)
        delivery = _delivery_counts(conn)
        audit = conn.execute("SELECT count(*) FROM agentpay.audit_events").fetchall()

    result = postgres.alembic("downgrade", M5_REVISION, database=db)

    assert result.returncode != 0
    assert REFUSAL in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M6_REVISION]
        assert _catalog(conn) == catalog
        assert _function_body(conn) == body
        assert _snapshot(conn, seed.tenant_id) == rows
        assert _delivery_counts(conn) == delivery
        assert conn.execute("SELECT count(*) FROM agentpay.audit_events").fetchall() == audit


def test_the_downgrade_drops_delivery_bookkeeping_and_keeps_every_other_row(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M6_REVISION, database=db), "upgrade M6")
    with postgres.connect_migrator(db) as conn, conn.transaction():
        seed = _seed(conn, at_m4=True)
        seed.purchase("AUTHORIZE")
        seed.purchase("DENY")
        seed.agent_record(seed.purchase("REQUIRE_HUMAN_APPROVAL"))
        _event(seed, published=True)
        _event(seed, published=True)
        _inbox_row(seed)
        # An audit row M5 could hold: only the resolution action blocks.
        _audit(seed, "execution.dispatch_failed")
    with postgres.connect_migrator(db) as conn:
        before = _snapshot(conn, seed.tenant_id)
        audit = conn.execute(
            "SELECT to_jsonb(a) FROM agentpay.audit_events a ORDER BY id"
        ).fetchall()

    _ok(postgres.alembic("downgrade", M5_REVISION, database=db), "downgrade M6")

    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M5_REVISION]
        assert _snapshot(conn, seed.tenant_id) == before
        assert (
            conn.execute("SELECT to_jsonb(a) FROM agentpay.audit_events a ORDER BY id").fetchall()
            == audit
        )
        assert not _tables(conn) & M6_TABLES
