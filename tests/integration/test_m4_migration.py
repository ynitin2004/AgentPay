"""The M4 revision 69a91957fb9a as a migration (DATA_MODEL §18.3; ADR-109, ADR-110).

Task M4-03: on a database holding M2- and M3-era requests the upgrade backfills
``purchase_requests.expires_at`` (the reservation's deadline, else ``created_at``, ``NULL`` for a
DENY) and changes nothing else in any row (F-73 part 1); the upgrade, downgrade and upgrade
again change exactly the M4 objects; the downgrade refuses, changing nothing, while an
``EXPIRED`` request, an approval or a human idempotency record exists; and it succeeds over
rows that M3 could have held.

Each test migrates its own empty database (``fresh_database``), so the session database stays
at head for everything else. Rows are written as the migration role, the table owner.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA, PostgresInstance
from .test_m3_schema import _catalog, _constraint_names, _ok, _versions

pytestmark = pytest.mark.integration

M4_REVISION = "69a91957fb9a"
M3_REVISION = "f86fd9327d90"
NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TTL = timedelta(hours=1)
LIMIT = 1_000_000
REFUSAL = f"refusing to downgrade {M4_REVISION}"

Row = dict[str, Any]


def _id() -> uuid.UUID:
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


@dataclass
class Seed:
    """One tenant, agent, approver and INR policy version, written by the table owner.

    ``at_m4`` says whether the database already has the M4 columns: before the upgrade a
    request is written without ``expires_at``, as M2 and M3 wrote it."""

    conn: psycopg.Connection
    at_m4: bool
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    approver_id: uuid.UUID
    version_id: uuid.UUID

    def purchase(
        self,
        decision: str,
        *,
        created_at: datetime = NOW,
        reasons: list[str] | None = None,
        expires_at: datetime | None = None,
    ) -> uuid.UUID:
        status, default_reasons = {
            "AUTHORIZE": ("APPROVED", ["WITHIN_POLICY"]),
            "REQUIRE_HUMAN_APPROVAL": ("PENDING_APPROVAL", ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
            "DENY": ("DENIED", ["MERCHANT_BLOCKED"]),
        }[decision]
        purchase_id = _id()
        row: Row = {"id": purchase_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "merchant_id": "acme", "amount_minor": 30_000, "currency": "INR",
                    "purpose": "Buy a cloud credit pack", "description": None,
                    "status": status, "decision": decision,
                    "reason_codes": reasons or default_reasons,
                    "policy_version_id": self.version_id,
                    "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x03" * 32,
                    "created_at": created_at, "updated_at": created_at}  # fmt: skip
        if self.at_m4:
            row["expires_at"] = None if decision == "DENY" else (expires_at or created_at + TTL)
        _insert(self.conn, "purchase_requests", row)
        return purchase_id

    def reservation(self, purchase_id: uuid.UUID, created_at: datetime, *, expired: bool) -> None:
        """A HELD reservation for ``purchase_id`` in its day's bucket (created here), moved to
        EXPIRED at its deadline when ``expired``."""
        period = created_at.date()
        reservation_id, expires_at = _id(), created_at + TTL
        _insert(self.conn, "budget_buckets", {
            "id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
            "currency": "INR", "budget_period": period, "limit_minor": LIMIT,
            "reserved_minor": 0 if expired else 30_000, "committed_minor": 0,
            "created_at": created_at, "updated_at": created_at})  # fmt: skip
        _insert(self.conn, "spending_reservations", {
            "id": reservation_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
            "purchase_request_id": purchase_id, "currency": "INR", "budget_period": period,
            "amount_minor": 30_000, "status": "HELD", "expires_at": expires_at,
            "created_at": created_at, "closed_at": None})  # fmt: skip
        if expired:
            self.conn.execute(
                "UPDATE agentpay.spending_reservations SET status = 'EXPIRED', closed_at = %s"
                " WHERE id = %s",
                (expires_at, reservation_id),
            )

    def agent_record(self, purchase_id: uuid.UUID) -> uuid.UUID:
        record_id = _id()
        _insert(self.conn, "idempotency_records", {
            "id": record_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
            "operation": "purchase_request.create", "idempotency_key": _unique("key"),
            "request_hash": b"\x04" * 32, "resource_id": purchase_id, "response_status": 201,
            "response_body": b"{}", "created_at": NOW,
            "expires_at": NOW + timedelta(hours=24)})  # fmt: skip
        return record_id

    def approval(self, purchase_id: uuid.UUID) -> uuid.UUID:
        """A human DENY on a pending request, and the request's move to DENIED."""
        approval_id = _id()
        _insert(self.conn, "approvals", {
            "id": approval_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
            "purchase_request_id": purchase_id, "approver_id": self.approver_id,
            "action": "DENY", "outcome": "DENIED", "note": None, "revalidation_decision": None,
            "revalidation_reason_codes": None, "revalidation_policy_version_id": None,
            "decided_at": NOW + timedelta(minutes=5)})  # fmt: skip
        self.conn.execute(
            "UPDATE agentpay.purchase_requests SET status = 'DENIED', updated_at = %s"
            " WHERE id = %s",
            (NOW + timedelta(minutes=5), purchase_id),
        )
        return approval_id

    def human_record(self, approval_id: uuid.UUID) -> None:
        _insert(self.conn, "idempotency_records", {
            "id": _id(), "tenant_id": self.tenant_id, "agent_id": None,
            "human_principal_id": self.approver_id, "operation": "approval.deny",
            "idempotency_key": _unique("key"), "request_hash": b"\x04" * 32,
            "resource_id": approval_id, "response_status": 200, "response_body": b"{}",
            "created_at": NOW, "expires_at": NOW + timedelta(hours=24)})  # fmt: skip


def _seed(conn: psycopg.Connection, *, at_m4: bool) -> Seed:
    tenant_id, agent_id, approver_id, policy_id, version_id = (_id() for _ in range(5))
    _insert(conn, "tenants", {"id": tenant_id, "name": _unique("tenant"), "status": "ACTIVE",
                              "created_at": NOW - timedelta(days=3)})  # fmt: skip
    _insert(conn, "agents", {"id": agent_id, "tenant_id": tenant_id, "name": _unique("agent"),
                             "status": "ACTIVE", "created_at": NOW - timedelta(days=3),
                             "updated_at": NOW - timedelta(days=3),
                             "revoked_at": None})  # fmt: skip
    _insert(conn, "human_principals", {"id": approver_id,
                                       "issuer": "https://issuer.example.test",
                                       "subject": _unique("approver"), "created_at": NOW,
                                       "updated_at": NOW})  # fmt: skip
    _insert(conn, "tenant_memberships", {"id": _id(), "tenant_id": tenant_id,
                                         "human_principal_id": approver_id,
                                         "tenant_admin": True, "approver": True,
                                         "created_at": NOW, "updated_at": NOW})  # fmt: skip
    _insert(conn, "spending_policies", {"id": policy_id, "tenant_id": tenant_id,
                                        "agent_id": agent_id, "current_version": 1,
                                        "created_at": NOW, "updated_at": NOW})  # fmt: skip
    _insert(conn, "policy_versions", {"id": version_id, "tenant_id": tenant_id,
                                      "agent_id": agent_id, "policy_id": policy_id,
                                      "version": 1, "allowed_merchants": ["acme"],
                                      "blocked_merchants": [], "valid_until": None,
                                      "content_hash": b"\x02" * 32, "created_by": approver_id,
                                      "effective_at": NOW, "created_at": NOW})  # fmt: skip
    _insert(conn, "policy_limits", {"tenant_id": tenant_id, "policy_version_id": version_id,
                                    "currency": "INR", "per_transaction_max_minor": 50_000,
                                    "approval_threshold_minor": 20_000,
                                    "daily_limit_minor": LIMIT})  # fmt: skip
    return Seed(conn=conn, at_m4=at_m4, tenant_id=tenant_id, agent_id=agent_id,
                approver_id=approver_id, version_id=version_id)  # fmt: skip


M4_COLUMNS = {"purchase_requests": "expires_at", "idempotency_records": "human_principal_id"}


def _rows(conn: psycopg.Connection, table: str, tenant_id: uuid.UUID) -> dict[str, Any]:
    """Every row of ``table`` for the tenant as JSON, keyed by ID, without the columns the M4
    revision adds or drops (``purchase_requests.expires_at``,
    ``idempotency_records.human_principal_id``); those are asserted separately."""
    drop = M4_COLUMNS.get(table, "__none__")
    return {
        str(r[0]): r[1]
        for r in conn.execute(
            sql.SQL("SELECT t.id, to_jsonb(t) - %s FROM {} t WHERE t.tenant_id = %s").format(
                sql.Identifier(SCHEMA, table)
            ),
            (drop, tenant_id),
        )
    }


TABLES_WITH_ROWS = ("purchase_requests", "spending_reservations", "budget_buckets",
                    "idempotency_records")  # fmt: skip


def _snapshot(conn: psycopg.Connection, tenant_id: uuid.UUID) -> dict[str, dict[str, Any]]:
    return {table: _rows(conn, table, tenant_id) for table in TABLES_WITH_ROWS}


# ---- the backfill (OQ-M4-8, ADR-109, F-73 part 1) --------------------------------------------


def test_the_upgrade_backfills_deadlines_and_changes_no_status(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M3_REVISION, database=db), "upgrade M3")
    two_days_ago, yesterday = NOW - timedelta(days=2), NOW - timedelta(days=1)
    with postgres.connect_migrator(db) as conn, conn.transaction():
        seed = _seed(conn, at_m4=False)
        # M2: no reservation, so due at creation.
        m2_pending = seed.purchase("REQUIRE_HUMAN_APPROVAL", created_at=two_days_ago)
        m2_approved = seed.purchase("AUTHORIZE", created_at=two_days_ago)
        # M3: the reservation's deadline, whether it is still HELD or already EXPIRED.
        m3_held = seed.purchase("REQUIRE_HUMAN_APPROVAL")
        seed.reservation(m3_held, NOW, expired=False)
        m3_expired = seed.purchase("AUTHORIZE", created_at=yesterday)
        seed.reservation(m3_expired, yesterday, expired=True)
        policy_deny = seed.purchase("DENY")
        budget_deny = seed.purchase("DENY", reasons=["DAILY_LIMIT_EXCEEDED"])
        record_id = seed.agent_record(m3_held)
    with postgres.connect_migrator(db) as conn:
        before = _snapshot(conn, seed.tenant_id)

    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4")

    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M4_REVISION]
        # No status, timestamp or other column changed; the trigger did not exist yet.
        assert _snapshot(conn, seed.tenant_id) == before
        deadlines: dict[uuid.UUID, datetime | None] = dict(
            conn.execute(
                "SELECT id, expires_at FROM agentpay.purchase_requests WHERE tenant_id = %s",
                (seed.tenant_id,),
            ).fetchall()
        )
        record = conn.execute(
            "SELECT agent_id, human_principal_id FROM agentpay.idempotency_records WHERE id = %s",
            (record_id,),
        ).fetchone()
    assert deadlines == {
        m2_pending: two_days_ago,
        m2_approved: two_days_ago,
        m3_held: NOW + TTL,
        m3_expired: yesterday + TTL,
        policy_deny: None,
        budget_deny: None,
    }
    assert record == (seed.agent_id, None)


# ---- upgrade, downgrade, upgrade --------------------------------------------------------------

ADDED_ON_EARLIER_TABLES = {
    "tenant_memberships_tenant_principal_key",
    "purchase_requests_decision_status",
    "purchase_requests_expiry_presence",
    "purchase_requests_expiry_valid",
    "purchase_requests_expiry_not_early",
    "idempotency_records_principal_shape",
    "idempotency_records_human_scope_key",
    "idempotency_records_human_fkey",
    "idempotency_records_approval_fkey",
}
REPLACED = {
    "purchase_requests_status_valid",
    "idempotency_records_operation_valid",
    "idempotency_records_response_status_valid",
}


def _without_attnum(catalog: dict[str, list[tuple[Any, ...]]]) -> dict[str, Any]:
    # A column dropped by the downgrade keeps its attnum, so re-adding it takes the next one;
    # everything else is compared exactly.
    return catalog | {"columns": sorted((r[0], *r[2:]) for r in catalog["columns"])}


def test_upgrade_downgrade_upgrade_changes_exactly_the_m4_objects(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M3_REVISION, database=db), "upgrade M3")
    with postgres.connect_migrator(db) as conn:
        before = _catalog(conn)

    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4")
    with postgres.connect_migrator(db) as conn:
        after = _catalog(conn)
        assert _versions(conn) == [M4_REVISION]

    tables_before = {r[0] for r in before["columns"]}
    assert {r[0] for r in after["columns"]} == tables_before | {"approvals"}
    new_columns = {(r[0], r[2]) for r in after["columns"]} - {
        (r[0], r[2]) for r in before["columns"]
    }
    assert {c for c in new_columns if c[0] != "approvals"} == {
        ("purchase_requests", "expires_at"),
        ("idempotency_records", "human_principal_id"),
    }
    old, new = _constraint_names(before), _constraint_names(after)
    assert old.keys() - new.keys() == {"purchase_requests_decision_status_m2"}
    assert {n for n in new.keys() - old.keys() if not n.startswith("approvals_")} == (
        ADDED_ON_EARLIER_TABLES
    )
    assert {n for n in old.keys() & new.keys() if old[n] != new[n]} == REPLACED
    assert "'EXPIRED'" in new["purchase_requests_status_valid"]
    assert "'approval.approve'" in new["idempotency_records_operation_valid"]
    # agent_id is the only column whose NULL-ness changed.
    notnull_before = {(r[0], r[2]): r[4] for r in before["columns"]}
    assert {
        (r[0], r[2])
        for r in after["columns"]
        if (r[0], r[2]) in notnull_before and notnull_before[(r[0], r[2])] != r[4]
    } == {("idempotency_records", "agent_id")}
    assert {r[1] for r in after["indexes"]} - {r[1] for r in before["indexes"]} == {
        "approvals_pkey",
        "approvals_purchase_key",
        "approvals_tenant_approver_id_key",
        "purchase_requests_pending_queue_idx",
        "purchase_requests_open_expiry_idx",
        "idempotency_records_human_scope_key",
        "tenant_memberships_tenant_principal_key",
    }
    assert set(after["functions"]) - set(before["functions"]) == {
        ("agentpay.forbid_purchase_request_reopen()", f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}")
    }
    assert set(after["triggers"]) - set(before["triggers"]) == {
        (
            "purchase_requests",
            "purchase_requests_forbid_reopen",
            "CREATE TRIGGER purchase_requests_forbid_reopen BEFORE INSERT OR UPDATE"
            " ON agentpay.purchase_requests FOR EACH ROW"
            " EXECUTE FUNCTION agentpay.forbid_purchase_request_reopen()",
        )
    }
    granted = set(after["column_acl"]) - set(before["column_acl"])
    assert {(r[0], r[1]) for r in granted} == {
        ("purchase_requests", "status"),
        ("purchase_requests", "updated_at"),
    }
    assert all(f"{APP_ROLE}=w/" in str(r[2]) for r in granted)

    _ok(postgres.alembic("downgrade", M3_REVISION, database=db), "downgrade M4")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == before
        assert _versions(conn) == [M3_REVISION]

    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4 again")
    with postgres.connect_migrator(db) as conn:
        assert _without_attnum(_catalog(conn)) == _without_attnum(after)


def test_the_downgrade_keeps_every_row_m3_could_hold(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4")
    with postgres.connect_migrator(db) as conn, conn.transaction():
        seed = _seed(conn, at_m4=True)
        held = seed.purchase("REQUIRE_HUMAN_APPROVAL")
        seed.reservation(held, NOW, expired=False)
        seed.purchase("AUTHORIZE", created_at=NOW - timedelta(days=1))
        seed.purchase("DENY")
        seed.agent_record(held)
    with postgres.connect_migrator(db) as conn:
        before = _snapshot(conn, seed.tenant_id)

    _ok(postgres.alembic("downgrade", M3_REVISION, database=db), "downgrade M4")

    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M3_REVISION]
        assert _snapshot(conn, seed.tenant_id) == before
        agent_id_required = conn.execute(
            "SELECT attnotnull FROM pg_catalog.pg_attribute"
            " WHERE attrelid = 'agentpay.idempotency_records'::regclass AND attname = 'agent_id'"
        ).fetchone()
        assert agent_id_required == (True,)


# ---- the downgrade refuses to rewrite history (§18.3) -----------------------------------------


def _expired_request(seed: Seed) -> None:
    request_id = seed.purchase(
        "REQUIRE_HUMAN_APPROVAL", created_at=NOW - 2 * TTL, expires_at=NOW - TTL
    )
    seed.conn.execute(
        "UPDATE agentpay.purchase_requests SET status = 'EXPIRED', updated_at = %s WHERE id = %s",
        (NOW, request_id),
    )


def _approval(seed: Seed) -> None:
    seed.approval(seed.purchase("REQUIRE_HUMAN_APPROVAL"))


def _approval_and_its_record(seed: Seed) -> None:
    seed.human_record(seed.approval(seed.purchase("REQUIRE_HUMAN_APPROVAL")))


def _human_record_alone(seed: Seed) -> None:
    # Unreachable while idempotency_records_approval_fkey exists; the FK is dropped here (and
    # stays dropped in the snapshot) only to prove the guard checks human records on its own.
    seed.conn.execute(
        "ALTER TABLE agentpay.idempotency_records DROP CONSTRAINT idempotency_records_approval_fkey"
    )
    seed.human_record(_id())


@pytest.mark.parametrize(
    "history", [_expired_request, _approval, _approval_and_its_record, _human_record_alone]
)
def test_the_downgrade_refuses_while_m4_history_exists(
    postgres: PostgresInstance, fresh_database: str, history: Any
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M4_REVISION, database=db), "upgrade M4")
    with postgres.connect_migrator(db) as conn:
        with conn.transaction():
            seed = _seed(conn, at_m4=True)
            seed.purchase("AUTHORIZE")
            history(seed)
        catalog = _catalog(conn)
        rows = _snapshot(conn, seed.tenant_id)
        approvals = conn.execute("SELECT count(*) FROM agentpay.approvals").fetchone()

    result = postgres.alembic("downgrade", M3_REVISION, database=db)

    assert result.returncode != 0
    assert REFUSAL in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M4_REVISION]
        assert _catalog(conn) == catalog
        assert _snapshot(conn, seed.tenant_id) == rows
        assert conn.execute("SELECT count(*) FROM agentpay.approvals").fetchone() == approvals
