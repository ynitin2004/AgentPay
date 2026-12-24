"""The M3 schema (DATA_MODEL §17.3, §17.4; revision f86fd9327d90) enforced by PostgreSQL.

Task M3-03: every CHECK, UNIQUE and foreign key of ``budget_buckets`` and
``spending_reservations`` rejects a violating row by its constraint name and accepts a valid one;
the composite foreign keys keep a reservation on its own purchase's tenant, agent, currency and
amount, and on that agent's bucket for the day; ``forbid_reservation_reopen`` refuses a
reservation inserted in any status but ``HELD`` and every update of one that has left ``HELD``
(ADR-097), for the table owner too; ``purchase_requests_daily_limit_alone`` keeps
``DAILY_LIMIT_EXCEEDED`` the only reason (ADR-093); ``audit_events`` accepts the ADR-096 actor
and resource; the application role has exactly the §17.4 privileges; and the revision's upgrade
and downgrade change exactly what they should.

Every test that writes runs inside a transaction that is rolled back. Each expected violation
runs in its own savepoint and is identified by the constraint name PostgreSQL reports. PostgreSQL
tests a row's CHECKs in alphabetical order of name, and foreign keys only after them, so each
violating row breaks only the rule under test, or breaks it first.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TODAY = date(2026, 12, 18)
TTL = timedelta(hours=1)
MAX_MINOR = 9_007_199_254_740_991  # 2^53 - 1 (ADR-081)
M3_REVISION = "f86fd9327d90"
PREVIOUS_REVISION = "f4472ce48603"
M3_TABLES = ("budget_buckets", "spending_reservations")
# Constraints this revision replaces or adds on tables created earlier.
CHANGED_CHECKS = {
    "purchase_requests_reason_codes_valid",
    "audit_events_actor_type_valid",
    "audit_events_actor_id_matches_type",
    "audit_events_resource_type_valid",
}
ADDED_ELSEWHERE = {
    "purchase_requests_reservation_target_key",
    "purchase_requests_daily_limit_alone",
}

Row = dict[str, Any]


# ---- helpers ---------------------------------------------------------------------------------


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


def _rejected(
    conn: psycopg.Connection,
    statement: str | sql.Composed,
    params: Any,
    constraint: str,
    error: type[psycopg.Error],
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


def _denied(conn: psycopg.Connection, statement: str | sql.Composed, params: Any = None) -> None:
    with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
        conn.execute(statement, params)


def _table(name: str) -> sql.Identifier:
    return sql.Identifier(SCHEMA, name)


# ---- valid rows ------------------------------------------------------------------------------


@dataclass
class World:
    """One tenant with two agents, the first with an INR policy, an AUTHORIZE purchase of
    1 000 INR at ``NOW``, today's INR bucket for that agent, and the purchase's HELD
    reservation in it."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    other_agent_id: uuid.UUID
    version_id: uuid.UUID
    purchase_id: uuid.UUID
    bucket_id: uuid.UUID
    reservation_id: uuid.UUID
    at_m3_revision: bool = False
    """True in a database migrated only to f86fd9327d90, before ``expires_at`` exists."""

    def purchase(self, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "merchant_id": "acme", "amount_minor": 1_000, "currency": "INR",
                    "purpose": "Buy a cloud credit pack", "description": None,
                    "status": "APPROVED", "decision": "AUTHORIZE",
                    "reason_codes": ["WITHIN_POLICY"], "policy_version_id": self.version_id,
                    "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x03" * 32,
                    "created_at": NOW, "updated_at": NOW}  # fmt: skip
        row |= overrides
        if "expires_at" not in overrides and not self.at_m3_revision:
            # From 69a91957fb9a: the reservation's deadline, none for DENY (test_m4_schema.py).
            row["expires_at"] = None if row["decision"] == "DENY" else NOW + TTL
        return row

    def denied(self, *reasons: str, **overrides: Any) -> Row:
        return self.purchase(status="DENIED", decision="DENY", reason_codes=list(reasons),
                             **overrides)  # fmt: skip

    def bucket(self, **overrides: Any) -> Row:
        # The second agent has no bucket yet, so this row is insertable as is.
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.other_agent_id,
                    "currency": "INR", "budget_period": TODAY, "limit_minor": 100_000,
                    "reserved_minor": 0, "committed_minor": 0, "created_at": NOW,
                    "updated_at": NOW}  # fmt: skip
        return row | overrides

    def reservation(self, **overrides: Any) -> Row:
        """A reservation for a new 1 000 INR purchase (inserted here), in today's bucket."""
        purchase = self.purchase()
        _insert(self.conn, "purchase_requests", purchase)
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                    "purchase_request_id": purchase["id"], "currency": "INR",
                    "budget_period": TODAY, "amount_minor": 1_000, "status": "HELD",
                    "expires_at": NOW + TTL, "created_at": NOW,
                    "closed_at": None}  # fmt: skip
        return row | overrides

    def row(self, table: str, **overrides: Any) -> Row:
        if table == "budget_buckets":
            return self.bucket(**overrides)
        if table == "spending_reservations":
            return self.reservation(**overrides)
        return self.purchase(**overrides)


def _build_world(conn: psycopg.Connection, *, at_m3_revision: bool = False) -> World:
    tenant_id, agent_id, other_agent_id, principal_id, policy_id = (_id() for _ in range(5))
    w = World(conn=conn, tenant_id=tenant_id, agent_id=agent_id, other_agent_id=other_agent_id,
              version_id=_id(), purchase_id=_id(), bucket_id=_id(),
              reservation_id=_id(), at_m3_revision=at_m3_revision)  # fmt: skip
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
    _insert(conn, "spending_policies", {"id": policy_id, "tenant_id": tenant_id,
                                        "agent_id": agent_id, "current_version": 1,
                                        "created_at": NOW, "updated_at": NOW})  # fmt: skip
    _insert(conn, "policy_versions", {"id": w.version_id, "tenant_id": tenant_id,
                                      "agent_id": agent_id, "policy_id": policy_id,
                                      "version": 1, "allowed_merchants": ["acme"],
                                      "blocked_merchants": [], "valid_until": None,
                                      "content_hash": b"\x02" * 32, "created_by": principal_id,
                                      "effective_at": NOW, "created_at": NOW})  # fmt: skip
    _insert(conn, "policy_limits", {"tenant_id": tenant_id, "policy_version_id": w.version_id,
                                    "currency": "INR", "per_transaction_max_minor": 50_000,
                                    "approval_threshold_minor": 20_000,
                                    "daily_limit_minor": 100_000})  # fmt: skip
    _insert(conn, "purchase_requests", w.purchase(id=w.purchase_id))
    _insert(conn, "budget_buckets", w.bucket(id=w.bucket_id, agent_id=agent_id,
                                             reserved_minor=1_000))  # fmt: skip
    _insert(conn, "spending_reservations",
            {"id": w.reservation_id, "tenant_id": tenant_id, "agent_id": agent_id,
             "purchase_request_id": w.purchase_id, "currency": "INR", "budget_period": TODAY,
             "amount_minor": 1_000, "status": "HELD", "expires_at": NOW + TTL,
             "created_at": NOW, "closed_at": None})  # fmt: skip
    conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
    conn.execute("SET CONSTRAINTS ALL DEFERRED")
    return w


@pytest.fixture
def world(app: psycopg.Connection) -> Iterator[World]:
    """The valid rows, inserted as ``agentpay_app``; rolled back afterwards."""
    with app.transaction(force_rollback=True):
        yield _build_world(app)


# ---- valid rows are accepted -----------------------------------------------------------------


def test_the_application_role_can_insert_and_read_a_valid_row_in_both_m3_tables(
    world: World,
) -> None:
    for table in M3_TABLES:
        found = world.conn.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE tenant_id = %s").format(_table(table)),
            (world.tenant_id,),
        ).fetchone()
        assert found == (1,), table


# 2026-12-18 23:30 at UTC-5 is 2026-12-19 04:30 UTC.
LATE_EVENING_WEST = datetime(2026, 12, 18, 23, 30, tzinfo=timezone(timedelta(hours=-5)))
LAST_INSTANT = datetime(2026, 12, 18, 23, 59, 59, 999_999, tzinfo=UTC)

ACCEPTED_CASES: list[tuple[str, dict[str, Any]]] = [
    ("budget_buckets", {}),
    ("budget_buckets", {"currency": "USD"}),
    # BR-1 boundary: reserved + committed may equal the limit.
    ("budget_buckets", {"reserved_minor": 60_000, "committed_minor": 40_000}),
    ("budget_buckets", {"limit_minor": MAX_MINOR, "reserved_minor": MAX_MINOR}),
    ("budget_buckets", {"limit_minor": 1, "committed_minor": 1}),
    ("budget_buckets", {"created_at": LAST_INSTANT, "updated_at": LAST_INSTANT}),
    (
        "budget_buckets",
        {
            "budget_period": date(2026, 12, 19),
            "created_at": LATE_EVENING_WEST,
            "updated_at": LATE_EVENING_WEST,
        },
    ),
    ("spending_reservations", {}),
    ("spending_reservations", {"expires_at": NOW + timedelta(microseconds=1)}),
    (
        "purchase_requests",
        {"status": "DENIED", "decision": "DENY", "reason_codes": ["DAILY_LIMIT_EXCEEDED"]},
    ),
]


@pytest.mark.parametrize(("table", "overrides"), ACCEPTED_CASES)
def test_a_valid_row_is_accepted(world: World, table: str, overrides: dict[str, Any]) -> None:
    _insert(world.conn, table, world.row(table, **overrides))
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


# ---- CHECK constraints -----------------------------------------------------------------------

CHECK_CASES: list[tuple[str, str, dict[str, Any]]] = [
    ("budget_buckets", "budget_buckets_currency_supported", {"currency": "EUR"}),
    ("budget_buckets", "budget_buckets_currency_supported", {"currency": "inr"}),
    ("budget_buckets", "budget_buckets_period_is_utc_day", {"budget_period": date(2026, 12, 17)}),
    # The day in the writer's zone is not the UTC day.
    (
        "budget_buckets",
        "budget_buckets_period_is_utc_day",
        {"created_at": LATE_EVENING_WEST, "updated_at": LATE_EVENING_WEST},
    ),
    (
        "budget_buckets",
        "budget_buckets_period_is_utc_day",
        {"created_at": "infinity", "updated_at": "infinity"},
    ),
    ("budget_buckets", "budget_buckets_limit_range", {"limit_minor": 0}),
    ("budget_buckets", "budget_buckets_limit_range", {"limit_minor": MAX_MINOR + 1}),
    ("budget_buckets", "budget_buckets_reserved_nonnegative", {"reserved_minor": -1}),
    ("budget_buckets", "budget_buckets_committed_nonnegative", {"committed_minor": -1}),
    (
        "budget_buckets",
        "budget_buckets_within_limit",
        {"reserved_minor": 60_000, "committed_minor": 40_001},
    ),
    ("budget_buckets", "budget_buckets_within_limit", {"reserved_minor": 100_001}),
    (
        "budget_buckets",
        "budget_buckets_timestamps",
        {"updated_at": NOW - timedelta(microseconds=1)},
    ),
    ("spending_reservations", "spending_reservations_amount_range", {"amount_minor": 0}),
    (
        "spending_reservations",
        "spending_reservations_amount_range",
        {"amount_minor": MAX_MINOR + 1},
    ),
    (
        "spending_reservations",
        "spending_reservations_period_is_utc_day",
        {"budget_period": date(2026, 12, 19)},
    ),
    (
        "spending_reservations",
        "spending_reservations_period_is_utc_day",
        {"created_at": LATE_EVENING_WEST, "expires_at": LATE_EVENING_WEST + TTL},
    ),
    (
        "spending_reservations",
        "spending_reservations_expiry_after_creation",
        {"expires_at": NOW},
    ),
    (
        "spending_reservations",
        "spending_reservations_expiry_after_creation",
        {"expires_at": "infinity"},
    ),
    (
        "spending_reservations",
        "spending_reservations_closed_iff_not_held",
        {"closed_at": NOW},
    ),
    # BR-10 (ADR-093): DAILY_LIMIT_EXCEEDED is the only reason when present.
    (
        "purchase_requests",
        "purchase_requests_daily_limit_alone",
        {
            "status": "DENIED",
            "decision": "DENY",
            "reason_codes": ["DAILY_LIMIT_EXCEEDED", "MERCHANT_BLOCKED"],
        },
    ),
    (
        "purchase_requests",
        "purchase_requests_daily_limit_alone",
        {
            "status": "DENIED",
            "decision": "DENY",
            "reason_codes": ["MERCHANT_NOT_ALLOWED", "DAILY_LIMIT_EXCEEDED"],
        },
    ),
    (
        "purchase_requests",
        "purchase_requests_daily_limit_alone",
        {"reason_codes": ["WITHIN_POLICY", "DAILY_LIMIT_EXCEEDED"]},
    ),
    # The widened catalogue still refuses an unknown code.
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        {"status": "DENIED", "decision": "DENY", "reason_codes": ["DAILY_LIMIT"]},
    ),
]


@pytest.mark.parametrize(
    ("table", "constraint", "overrides"),
    CHECK_CASES,
    ids=[f"{c}-{i}" for i, (_, c, _o) in enumerate(CHECK_CASES)],
)
def test_check_constraint_rejects_a_violating_row(
    world: World, table: str, constraint: str, overrides: dict[str, Any]
) -> None:
    _insert_rejected(world.conn, table, world.row(table, **overrides), constraint)


# A reservation is born HELD (ADR-097), and the trigger runs before CHECKs, so the status and
# closing-time CHECKs are reached through an UPDATE of the world's HELD reservation (created at
# NOW, expiring at NOW + TTL).
UPDATE_CHECK_CASES: list[tuple[str, str, tuple[Any, ...]]] = [
    ("spending_reservations_status_valid", "status = 'CANCELLED', closed_at = %s", (NOW,)),
    ("spending_reservations_status_valid", "status = 'held', closed_at = %s", (NOW,)),
    ("spending_reservations_closed_iff_not_held", "status = 'COMMITTED'", ()),
    (
        "spending_reservations_closed_after_creation",
        "status = 'RELEASED', closed_at = %s",
        (NOW - timedelta(microseconds=1),),
    ),
    # BR-8: never expired before expires_at.
    (
        "spending_reservations_expiry_not_early",
        "status = 'EXPIRED', closed_at = %s",
        (NOW + TTL - timedelta(microseconds=1),),
    ),
]


@pytest.mark.parametrize(
    ("constraint", "assignment", "params"),
    UPDATE_CHECK_CASES,
    ids=[f"{c}-{i}" for i, (c, _a, _p) in enumerate(UPDATE_CHECK_CASES)],
)
def test_check_constraint_rejects_a_violating_update_out_of_held(
    world: World, constraint: str, assignment: str, params: tuple[Any, ...]
) -> None:
    _rejected(
        world.conn,
        # Only test-authored literals are interpolated; values travel as parameters.
        "UPDATE agentpay.spending_reservations SET " + assignment + " WHERE id = %s",  # noqa: S608
        (*params, world.reservation_id),
        constraint,
        errors.CheckViolation,
    )


# Rows every CHECK would accept: only the trigger refuses them.
TERMINAL_ROWS: list[dict[str, Any]] = [
    {"status": "COMMITTED", "closed_at": NOW},
    {"status": "RELEASED", "closed_at": NOW + timedelta(minutes=1)},
    {"status": "EXPIRED", "closed_at": NOW + TTL},
]


def _born_held_only(w: World) -> None:
    for overrides in [*TERMINAL_ROWS, {"status": "COMMITTED", "closed_at": None}]:
        _insert_rejected(w.conn, "spending_reservations", w.reservation(**overrides),
                         "spending_reservations_created_held")  # fmt: skip
    # The refusals above are the trigger's, not a broken fixture: HELD goes in.
    _insert(w.conn, "spending_reservations", w.reservation())
    w.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_a_reservation_can_only_be_created_held(world: World) -> None:
    _born_held_only(world)


def test_a_reservation_can_only_be_created_held_by_the_table_owner_too(
    migrator: psycopg.Connection,
) -> None:
    with migrator.transaction(force_rollback=True):
        _born_held_only(_build_world(migrator))


def test_every_m3_check_constraint_has_a_rejection_case(migrator: psycopg.Connection) -> None:
    declared = {
        str(r[0])
        for r in migrator.execute(
            "SELECT k.conname FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_class c ON c.oid = k.conrelid"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = %s AND k.contype = 'c' AND c.relname = ANY(%s)",
            (SCHEMA, list(M3_TABLES)),
        )
    }
    assert declared | {"purchase_requests_daily_limit_alone"} == (
        {constraint for _, constraint, _ in CHECK_CASES}
        | {constraint for constraint, _, _ in UPDATE_CHECK_CASES}
    ) - {"purchase_requests_reason_codes_valid"}


def test_exactly_closed_at_is_nullable(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT c.relname, a.attname FROM pg_catalog.pg_attribute a"
        " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND c.relname = ANY(%s) AND a.attnum > 0"
        " AND NOT a.attisdropped AND NOT a.attnotnull",
        (SCHEMA, list(M3_TABLES)),
    ).fetchall()
    assert rows == [("spending_reservations", "closed_at")]


def test_every_required_m3_column_rejects_an_explicit_null(
    world: World, migrator: psycopg.Connection
) -> None:
    required = migrator.execute(
        "SELECT c.relname, a.attname FROM pg_catalog.pg_attribute a"
        " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND c.relname = ANY(%s) AND a.attnum > 0"
        " AND NOT a.attisdropped AND a.attnotnull ORDER BY 1, a.attnum",
        (SCHEMA, list(M3_TABLES)),
    ).fetchall()
    for table, column in required:
        row = world.row(str(table), **{str(column): None})
        with pytest.raises(errors.NotNullViolation) as caught, world.conn.transaction():
            _insert(world.conn, str(table), row)
        assert caught.value.diag.column_name == column, (table, column)
    # 10 + 11 columns in DATA_MODEL §17.3, closed_at nullable.
    assert len(required) == 21 - 1


# ---- unique constraints ----------------------------------------------------------------------


def test_primary_keys_reject_a_duplicate_id(world: World) -> None:
    _insert_rejected(world.conn, "budget_buckets", world.bucket(id=world.bucket_id),
                     "budget_buckets_pkey", errors.UniqueViolation)  # fmt: skip
    _insert_rejected(world.conn, "spending_reservations",
                     world.reservation(id=world.reservation_id),
                     "spending_reservations_pkey", errors.UniqueViolation)  # fmt: skip


def test_one_bucket_per_agent_currency_and_utc_day(world: World) -> None:
    _insert_rejected(world.conn, "budget_buckets", world.bucket(agent_id=world.agent_id),
                     "budget_buckets_key", errors.UniqueViolation)  # fmt: skip
    # Another currency, another day or another agent is another bucket.
    _insert(world.conn, "budget_buckets", world.bucket(agent_id=world.agent_id, currency="USD"))
    tomorrow = NOW + timedelta(days=1)
    _insert(world.conn, "budget_buckets",
            world.bucket(agent_id=world.agent_id, budget_period=TODAY + timedelta(days=1),
                         created_at=tomorrow, updated_at=tomorrow))  # fmt: skip
    _insert(world.conn, "budget_buckets", world.bucket())


def test_one_reservation_per_purchase(world: World) -> None:
    # BR-4 / INV-2.
    _insert_rejected(world.conn, "spending_reservations",
                     world.reservation(purchase_request_id=world.purchase_id),
                     "spending_reservations_purchase_key", errors.UniqueViolation)  # fmt: skip


def test_the_reservation_fk_target_key_exists(migrator: psycopg.Connection) -> None:
    definition = migrator.execute(
        "SELECT pg_get_constraintdef(k.oid) FROM pg_catalog.pg_constraint k"
        " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace"
        " WHERE n.nspname = %s AND k.conname = 'purchase_requests_reservation_target_key'",
        (SCHEMA,),
    ).fetchone()
    assert definition == ("UNIQUE (tenant_id, agent_id, id, currency, amount_minor)",)


# ---- foreign keys: tenant, agent, currency, amount and day must agree (BR-5) ------------------


def test_a_bucket_needs_an_agent_of_its_tenant(world: World) -> None:
    other_tenant = _id()
    _insert(world.conn, "tenants", {"id": other_tenant, "name": _unique("t2"),
                                    "status": "ACTIVE", "created_at": NOW})  # fmt: skip
    _insert_rejected(world.conn, "budget_buckets", world.bucket(agent_id=_id()),
                     "budget_buckets_agent_fkey", errors.ForeignKeyViolation)  # fmt: skip
    _insert_rejected(world.conn, "budget_buckets", world.bucket(tenant_id=other_tenant),
                     "budget_buckets_agent_fkey", errors.ForeignKeyViolation)  # fmt: skip


def test_a_reservation_matches_its_purchase(world: World) -> None:
    fk = "spending_reservations_purchase_fkey"
    # Another amount than the purchase's.
    _insert_rejected(world.conn, "spending_reservations", world.reservation(amount_minor=999),
                     fk, errors.ForeignKeyViolation)  # fmt: skip
    # Another currency than the purchase's, with a USD bucket in place.
    _insert(world.conn, "budget_buckets", world.bucket(agent_id=world.agent_id, currency="USD"))
    _insert_rejected(world.conn, "spending_reservations", world.reservation(currency="USD"),
                     fk, errors.ForeignKeyViolation)  # fmt: skip
    # Another agent of the same tenant, with that agent's bucket in place.
    _insert(world.conn, "budget_buckets", world.bucket())
    _insert_rejected(world.conn, "spending_reservations",
                     world.reservation(agent_id=world.other_agent_id),
                     fk, errors.ForeignKeyViolation)  # fmt: skip
    # A purchase that does not exist.
    _insert_rejected(world.conn, "spending_reservations",
                     world.reservation(purchase_request_id=_id()),
                     fk, errors.ForeignKeyViolation)  # fmt: skip


def test_a_reservation_cannot_cross_tenants(world: World) -> None:
    # The other tenant's agent and bucket exist; only the purchase belongs to the first tenant.
    other_tenant, other_agent = _id(), _id()
    _insert(world.conn, "tenants", {"id": other_tenant, "name": _unique("t2"),
                                    "status": "ACTIVE", "created_at": NOW})  # fmt: skip
    _insert(world.conn, "agents", {"id": other_agent, "tenant_id": other_tenant,
                                   "name": _unique("agent"), "status": "ACTIVE",
                                   "created_at": NOW, "updated_at": NOW})  # fmt: skip
    _insert(world.conn, "budget_buckets",
            world.bucket(tenant_id=other_tenant, agent_id=other_agent))  # fmt: skip
    _insert_rejected(world.conn, "spending_reservations",
                     world.reservation(tenant_id=other_tenant, agent_id=other_agent),
                     "spending_reservations_purchase_fkey",
                     errors.ForeignKeyViolation)  # fmt: skip


def test_a_reservation_needs_its_agents_bucket_for_that_currency_and_day(world: World) -> None:
    fk = "spending_reservations_bucket_fkey"
    # USD purchase, no USD bucket.
    usd = world.purchase(currency="USD")
    _insert(world.conn, "purchase_requests", usd)
    row = world.reservation(purchase_request_id=usd["id"], currency="USD")
    _insert_rejected(world.conn, "spending_reservations", row, fk, errors.ForeignKeyViolation)
    # A purchase made tomorrow, before tomorrow's bucket exists.
    tomorrow = NOW + timedelta(days=1)
    _insert_rejected(world.conn, "spending_reservations",
                     world.reservation(budget_period=TODAY + timedelta(days=1),
                                       created_at=tomorrow, expires_at=tomorrow + TTL),
                     fk, errors.ForeignKeyViolation)  # fmt: skip


def test_foreign_keys_on_the_m3_tables_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT k.conname, pg_get_constraintdef(k.oid) FROM pg_catalog.pg_constraint k"
        " JOIN pg_catalog.pg_class c ON c.oid = k.conrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND k.contype = 'f' AND c.relname = ANY(%s) ORDER BY 1",
        (SCHEMA, list(M3_TABLES)),
    ).fetchall()
    assert rows == [
        (
            "budget_buckets_agent_fkey",
            "FOREIGN KEY (tenant_id, agent_id) REFERENCES agentpay.agents(tenant_id, id)"
            " ON DELETE RESTRICT",
        ),
        (
            "spending_reservations_bucket_fkey",
            "FOREIGN KEY (tenant_id, agent_id, currency, budget_period)"
            " REFERENCES agentpay.budget_buckets(tenant_id, agent_id, currency, budget_period)"
            " ON DELETE RESTRICT",
        ),
        (
            "spending_reservations_purchase_fkey",
            "FOREIGN KEY (tenant_id, agent_id, purchase_request_id, currency, amount_minor)"
            " REFERENCES agentpay.purchase_requests(tenant_id, agent_id, id, currency,"
            " amount_minor) ON DELETE RESTRICT",
        ),
    ]


# ---- the terminal-state trigger (BR-6) --------------------------------------------------------


def _set(world: World, assignment: str, params: tuple[Any, ...] = ()) -> int:
    return world.conn.execute(
        # Only test-authored literals are interpolated; values travel as parameters.
        "UPDATE agentpay.spending_reservations SET " + assignment + " WHERE id = %s",  # noqa: S608
        (*params, world.reservation_id),
    ).rowcount


def _refused(world: World, assignment: str, params: tuple[Any, ...] = ()) -> None:
    _rejected(
        world.conn,
        "UPDATE agentpay.spending_reservations SET " + assignment + " WHERE id = %s",  # noqa: S608
        (*params, world.reservation_id),
        "spending_reservations_terminal",
        errors.CheckViolation,
    )


@pytest.mark.parametrize(
    ("status", "closed_at"),
    [("COMMITTED", NOW), ("RELEASED", NOW), ("EXPIRED", NOW + TTL)],
)
def test_a_finished_reservation_never_reopens_or_changes(
    world: World, status: str, closed_at: datetime
) -> None:
    assert _set(world, "status = %s, closed_at = %s", (status, closed_at)) == 1
    _refused(world, "status = 'HELD', closed_at = NULL")
    for other in {"COMMITTED", "RELEASED", "EXPIRED"} - {status}:
        _refused(world, "status = %s", (other,))
    _refused(world, "closed_at = %s", (closed_at + timedelta(seconds=1),))
    # ADR-097: a terminal row refuses every UPDATE, even one that writes the same values.
    _refused(world, "status = %s, closed_at = %s", (status, closed_at))
    _refused(world, "status = status")


@pytest.mark.parametrize(
    ("status", "closed_at"),
    [("COMMITTED", NOW), ("RELEASED", NOW), ("EXPIRED", NOW + TTL)],
)
def test_the_trigger_binds_the_table_owner_too(
    migrator: psycopg.Connection, status: str, closed_at: datetime
) -> None:
    with migrator.transaction(force_rollback=True):
        w = _build_world(migrator)
        assert _set(w, "status = %s, closed_at = %s", (status, closed_at)) == 1
        _refused(w, "status = 'HELD', closed_at = NULL")
        # Columns the application cannot write at all (§17.4) are frozen for the owner too.
        _refused(w, "expires_at = %s", (NOW + 2 * TTL,))
        _refused(w, "amount_minor = 999")
        _refused(w, "expires_at = expires_at")
        _refused(w, "status = %s, closed_at = %s", (status, closed_at))


def test_a_held_reservation_leaves_only_with_a_closing_time(world: World) -> None:
    _rejected(
        world.conn,
        "UPDATE agentpay.spending_reservations SET status = 'COMMITTED' WHERE id = %s",
        (world.reservation_id,),
        "spending_reservations_closed_iff_not_held",
        errors.CheckViolation,
    )
    _rejected(
        world.conn,
        "UPDATE agentpay.spending_reservations SET status = 'EXPIRED', closed_at = %s"
        " WHERE id = %s",
        (NOW + TTL - timedelta(microseconds=1), world.reservation_id),
        "spending_reservations_expiry_not_early",
        errors.CheckViolation,
    )


def test_bucket_counters_stay_within_limit_and_non_negative_on_update(world: World) -> None:
    statement = "UPDATE agentpay.budget_buckets SET {} WHERE id = %s"
    for assignment, constraint in (
        ("reserved_minor = reserved_minor - 1001", "budget_buckets_reserved_nonnegative"),
        ("committed_minor = -1", "budget_buckets_committed_nonnegative"),
        ("reserved_minor = 100001", "budget_buckets_within_limit"),
        ("committed_minor = 99001", "budget_buckets_within_limit"),
        # ADR-092: a lowered limit cannot be written below what is already held.
        ("limit_minor = 999", "budget_buckets_within_limit"),
    ):
        _rejected(world.conn, statement.format(assignment), (world.bucket_id,), constraint,
                  errors.CheckViolation)  # fmt: skip
    # Commit: HELD -> COMMITTED moves the amount between counters within the limit.
    updated = world.conn.execute(
        "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - 1000,"
        " committed_minor = committed_minor + 1000, updated_at = GREATEST(updated_at, %s)"
        " WHERE id = %s",
        (NOW, world.bucket_id),
    ).rowcount
    assert updated == 1


# ---- privileges (DATA_MODEL §17.4) ------------------------------------------------------------

# (SELECT, INSERT, UPDATE on the whole table, DELETE, TRUNCATE, REFERENCES, TRIGGER)
TABLE_PRIVILEGES = (True, True, False, False, False, False, False)
UPDATABLE_COLUMNS: dict[str, set[str]] = {
    "budget_buckets": {"limit_minor", "reserved_minor", "committed_minor", "updated_at"},
    "spending_reservations": {"status", "closed_at"},
}


def test_application_role_privileges_are_exactly_data_model_section_17_4(
    migrator: psycopg.Connection,
) -> None:
    for table in M3_TABLES:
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
        assert privileges == TABLE_PRIVILEGES, table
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


def test_nobody_but_the_owner_can_execute_the_trigger_function(
    migrator: psycopg.Connection,
) -> None:
    # EXECUTE is checked at CREATE TRIGGER only, so the application's updates still run it.
    row = migrator.execute(
        "SELECT p.proacl::text, pg_get_userbyid(p.proowner), p.prosecdef,"
        " has_function_privilege('public', p.oid, 'EXECUTE'),"
        " has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_catalog.pg_proc p"
        " WHERE p.oid = 'agentpay.forbid_reservation_reopen()'::regprocedure",
        (APP_ROLE,),
    ).fetchone()
    assert row == (
        f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}",
        MIGRATION_ROLE,
        False,  # SECURITY INVOKER
        False,
        False,
    )


@pytest.mark.parametrize(
    ("table", "assignment"),
    [
        ("budget_buckets", "currency = currency"),
        ("budget_buckets", "budget_period = budget_period"),
        ("budget_buckets", "agent_id = agent_id"),
        ("budget_buckets", "created_at = created_at"),
        ("spending_reservations", "expires_at = expires_at"),
        ("spending_reservations", "amount_minor = amount_minor"),
        ("spending_reservations", "budget_period = budget_period"),
        ("spending_reservations", "purchase_request_id = purchase_request_id"),
        ("spending_reservations", "created_at = created_at"),
    ],
)
def test_application_role_cannot_update_outside_its_grant(
    world: World, table: str, assignment: str
) -> None:
    _denied(
        world.conn,
        # Only test-authored literals are interpolated; values travel as parameters.
        sql.SQL("UPDATE {} SET " + assignment + " WHERE tenant_id = %s").format(_table(table)),  # noqa: S608
        (world.tenant_id,),
    )


def test_application_role_can_update_its_granted_columns(world: World) -> None:
    updated = world.conn.execute(
        "UPDATE agentpay.budget_buckets SET limit_minor = 50000, reserved_minor = 0,"
        " committed_minor = 1000, updated_at = %s WHERE id = %s",
        (NOW + timedelta(seconds=1), world.bucket_id),
    ).rowcount
    assert updated == 1
    assert _set(world, "status = 'COMMITTED', closed_at = %s", (NOW,)) == 1


@pytest.mark.parametrize("table", M3_TABLES)
def test_application_role_cannot_delete_or_truncate(world: World, table: str) -> None:
    _denied(
        world.conn,
        sql.SQL("DELETE FROM {} WHERE tenant_id = %s").format(_table(table)),
        (world.tenant_id,),
    )
    _denied(world.conn, sql.SQL("TRUNCATE {}").format(_table(table)))


@pytest.mark.parametrize(
    ("table", "key"),
    [("budget_buckets", "bucket_id"), ("spending_reservations", "reservation_id")],
)
def test_application_role_can_lock_rows(world: World, table: str, key: str) -> None:
    statement = sql.SQL("SELECT id FROM {} WHERE id = %s FOR UPDATE NOWAIT").format(_table(table))
    assert world.conn.execute(statement, (getattr(world, key),)).fetchone() is not None


# ---- audit actor and resource (ADR-096) -------------------------------------------------------


def _audit(world: World, **overrides: Any) -> Row:
    row: Row = {"id": _id(), "tenant_id": world.tenant_id, "created_at": NOW,
                "actor_type": "system", "actor_id": None, "action": "reservation.expired",
                "resource_type": "spending_reservation", "resource_id": world.reservation_id,
                "correlation_id": _unique("job")}  # fmt: skip
    return row | overrides


def test_audit_events_accept_the_janitor_as_system_actor(world: World) -> None:
    _insert(world.conn, "audit_events", _audit(world))
    _insert(world.conn, "audit_events", _audit(world, actor_type="operator"))
    _insert_rejected(world.conn, "audit_events", _audit(world, actor_id=_id()),
                     "audit_events_actor_id_matches_type")  # fmt: skip
    _insert_rejected(world.conn, "audit_events", _audit(world, actor_type="agent"),
                     "audit_events_actor_id_matches_type")  # fmt: skip
    _insert_rejected(world.conn, "audit_events",
                     _audit(world, actor_type="janitor", actor_id=_id()),
                     "audit_events_actor_type_valid")  # fmt: skip
    _insert_rejected(world.conn, "audit_events", _audit(world, resource_type="reservation"),
                     "audit_events_resource_type_valid")  # fmt: skip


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
SELECT p.oid::regprocedure::text, p.proacl::text FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = %(s)s ORDER BY 1""",
    "triggers": """
SELECT c.relname, t.tgname, pg_get_triggerdef(t.oid) FROM pg_catalog.pg_trigger t
JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = %(s)s AND NOT t.tgisinternal ORDER BY 1, 2""",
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


def test_upgrade_downgrade_upgrade_changes_exactly_the_m3_objects(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", PREVIOUS_REVISION, database=db), "upgrade previous")
    with postgres.connect_migrator(db) as conn:
        before = _catalog(conn)

    _ok(postgres.alembic("upgrade", M3_REVISION, database=db), "upgrade M3")
    with postgres.connect_migrator(db) as conn:
        after = _catalog(conn)
        assert _versions(conn) == [M3_REVISION]

    tables_before = {r[0] for r in before["columns"]}
    assert {r[0] for r in after["columns"]} == tables_before | set(M3_TABLES)
    old, new = _constraint_names(before), _constraint_names(after)
    assert old.keys() <= new.keys()
    added_elsewhere = {
        name for name in new.keys() - old.keys()
        if not any(name.startswith(f"{t}_") for t in M3_TABLES)
    }  # fmt: skip
    assert added_elsewhere == ADDED_ELSEWHERE
    assert {name for name in old if old[name] != new[name]} == CHANGED_CHECKS
    assert "'DAILY_LIMIT_EXCEEDED'" in new["purchase_requests_reason_codes_valid"]
    assert "'system'" in new["audit_events_actor_type_valid"]
    assert "'spending_reservation'" in new["audit_events_resource_type_valid"]
    m3_indexes = {r[1] for r in after["indexes"] if r[0] in M3_TABLES} - {
        r[1] for r in after["constraints"] if r[0] in M3_TABLES
    }
    assert m3_indexes == {
        "spending_reservations_held_expiry_idx",
        "spending_reservations_bucket_idx",
    }
    assert {r[1] for r in after["indexes"]} - {r[1] for r in before["indexes"]} == m3_indexes | {
        "budget_buckets_pkey",
        "budget_buckets_key",
        "spending_reservations_pkey",
        "spending_reservations_purchase_key",
        "purchase_requests_reservation_target_key",
    }
    assert set(before["functions"]) <= set(after["functions"])
    assert {r[0] for r in after["functions"]} - {r[0] for r in before["functions"]} == {
        "agentpay.forbid_reservation_reopen()"
    }
    assert set(after["triggers"]) - set(before["triggers"]) == {
        (
            "spending_reservations",
            "spending_reservations_forbid_reopen",
            "CREATE TRIGGER spending_reservations_forbid_reopen BEFORE INSERT OR UPDATE"
            " ON agentpay.spending_reservations FOR EACH ROW"
            " EXECUTE FUNCTION agentpay.forbid_reservation_reopen()",
        )
    }

    _ok(postgres.alembic("downgrade", PREVIOUS_REVISION, database=db), "downgrade M3")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == before
        assert _versions(conn) == [PREVIOUS_REVISION]

    _ok(postgres.alembic("upgrade", M3_REVISION, database=db), "upgrade M3 again")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == after


def _daily_limit_purchase(conn: psycopg.Connection) -> str:
    with conn.transaction():
        w = _build_world(conn, at_m3_revision=True)
        _insert(conn, "purchase_requests", w.denied("DAILY_LIMIT_EXCEEDED"))
    return "purchase_requests_reason_codes_valid"


def _system_audit_row(conn: psycopg.Connection) -> str:
    with conn.transaction():
        w = _build_world(conn, at_m3_revision=True)
        _insert(conn, "audit_events", _audit(w, resource_type="tenant"))
    return "audit_events_actor_id_matches_type"


def _reservation_audit_row(conn: psycopg.Connection) -> str:
    with conn.transaction():
        w = _build_world(conn, at_m3_revision=True)
        _insert(conn, "audit_events", _audit(w, actor_type="operator"))
    return "audit_events_resource_type_valid"


@pytest.mark.parametrize(
    "stored", [_daily_limit_purchase, _system_audit_row, _reservation_audit_row]
)
def test_downgrade_stops_on_a_row_that_only_m3_allows(
    postgres: PostgresInstance, fresh_database: str, stored: Any
) -> None:
    # No rewrite of history: the downgrade fails and rolls back as a whole.
    db = fresh_database
    _ok(postgres.alembic("upgrade", M3_REVISION, database=db), "upgrade M3")
    with postgres.connect_migrator(db) as conn:
        constraint = stored(conn)
        before = _catalog(conn)

    result = postgres.alembic("downgrade", PREVIOUS_REVISION, database=db)

    assert result.returncode != 0
    assert constraint in result.stderr
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == [M3_REVISION]
        assert _catalog(conn) == before


def test_alembic_check_sees_drift_in_an_m3_index_and_foreign_key(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")
    _ok(postgres.alembic("check", database=db), "alembic check")
    # Committed (autocommit), because alembic check reads from another connection; undone after.
    drifts = (
        (
            "DROP INDEX agentpay.spending_reservations_held_expiry_idx",
            "CREATE INDEX spending_reservations_held_expiry_idx"
            " ON agentpay.spending_reservations (expires_at, id) WHERE status = 'HELD'",
        ),
        (
            "ALTER TABLE agentpay.spending_reservations"
            " DROP CONSTRAINT spending_reservations_bucket_fkey",
            "ALTER TABLE agentpay.spending_reservations ADD CONSTRAINT"
            " spending_reservations_bucket_fkey"
            " FOREIGN KEY (tenant_id, agent_id, currency, budget_period)"
            " REFERENCES agentpay.budget_buckets (tenant_id, agent_id, currency, budget_period)"
            " ON DELETE RESTRICT",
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
