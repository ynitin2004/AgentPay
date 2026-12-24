"""Reconciliation queries (DATA_MODEL §17.9, task M3-12) against real PostgreSQL. Queries (c)
and (d) (§18.10, M4-12) are tested in ``test_reconciliation_m4.py``; (c'), (d'), (e) and (f)
(§19.13, M5-12) in ``test_reconciliation_m5.py``.

``assert_reconciled`` is the helper later concurrency and property tests call once their
threads have joined: the queries, run as ``agentpay_app`` in one read-only snapshot, must
return no rows.

Each test commits a fresh tenant's ledger as ``agentpay_app`` (the queries read from their own
connection, so rolled-back rows would be invisible to them), corrupts it out of band as the
migration role, and removes every row of that tenant as the migration role afterwards, so a
deliberate corruption never reaches another module's unscoped reconciliation.

Reachable corruptions only: ``budget_buckets_within_limit`` binds the table owner too, so an
over-limit bucket (INV-1) is produced by dropping that constraint inside a transaction that is
rolled back. Nothing in the schema ties a reservation to its purchase's decision, so a ``DENY``
with a reservation is an ordinary insert.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reconciliation import (
    BucketDiscrepancy,
    DecisionDiscrepancy,
    approval_discrepancies_m5,
    bucket_discrepancies,
    decision_discrepancies,
    execution_discrepancies,
    request_reservation_discrepancies_m5,
)

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TODAY = NOW.date()
TTL = timedelta(hours=1)
LIMIT = 100_000
HELD = 1_000
COMMITTED = 2_000
RELEASED = 500

Row = dict[str, Any]


def assert_reconciled(
    engine: sa.Engine,
    *,
    since: datetime,
    tenant_id: uuid.UUID | None = None,
    now: datetime | None = None,
) -> None:
    """Fail if query (a), (b), (c'), (d') or (e) (§17.9, §19.13) returns a row. ``since`` is
    when the code under test started creating purchases; ``tenant_id`` narrows every check to
    one tenant.

    (c') and (d') replace the M4 forms (c) and (d) (§18.10): on a database with no M5 state they
    accept every state an M4 path leaves, and they also accept the M5 states. (d') no longer
    reports an approved request that ended ``DENIED``, a legal M5 outcome (ADR-127); the M4 form
    stays tested on its own in ``test_reconciliation_m4.py``.

    Queries (a), (b), (d') and (e) always run. Query (c') runs when ``now`` (the test's clock) is
    given: M3 tests settle reservations with ``commit_reservation``/``release_reservation``,
    which leave an ``APPROVED`` request with a settled reservation, a state no M4 or M5 path
    reaches (M5 settles only an ``EXECUTING`` request), so they cannot be held to AP-9. Every M4
    and M5 test passes ``now``."""
    with engine.connect().execution_options(
        isolation_level="REPEATABLE READ", postgresql_readonly=True
    ) as connection:
        buckets = bucket_discrepancies(connection, tenant_id=tenant_id)
        decisions = decision_discrepancies(connection, since=since, tenant_id=tenant_id)
        requests = (
            []
            if now is None
            else request_reservation_discrepancies_m5(connection, now=now, tenant_id=tenant_id)
        )
        outcomes = approval_discrepancies_m5(connection, tenant_id=tenant_id)
        executions = execution_discrepancies(connection, tenant_id=tenant_id)
    assert buckets == [], buckets
    assert decisions == [], decisions
    assert requests == [], requests
    assert outcomes == [], outcomes
    assert executions == [], executions


# ---- fixtures --------------------------------------------------------------------------------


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


@dataclass(frozen=True)
class Ledger:
    """One tenant and agent with an INR policy and today's INR bucket holding a HELD, a
    COMMITTED and a RELEASED reservation, plus a budget-denied purchase with none. The bucket's
    counters equal the sums, so the ledger is consistent."""

    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    version_id: uuid.UUID
    principal_id: uuid.UUID

    def purchase(self, decision: str = "AUTHORIZE", **overrides: Any) -> Row:
        status, reasons = {
            "AUTHORIZE": ("APPROVED", ["WITHIN_POLICY"]),
            "REQUIRE_HUMAN_APPROVAL": ("PENDING_APPROVAL", ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
            "DENY": ("DENIED", ["DAILY_LIMIT_EXCEEDED"]),
        }[decision]
        row: Row = {"id": uuid.uuid4(), "tenant_id": self.tenant_id,
                    "agent_id": self.agent_id, "merchant_id": "acme", "amount_minor": HELD,
                    "currency": "INR", "purpose": "Buy a cloud credit pack",
                    "description": None, "status": status, "decision": decision,
                    "reason_codes": reasons, "policy_version_id": self.version_id,
                    "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x03" * 32,
                    "created_at": NOW, "updated_at": NOW}  # fmt: skip
        row |= overrides
        if "expires_at" not in overrides:
            # From 69a91957fb9a: the reservation's deadline (creation + TTL), none for DENY.
            row["expires_at"] = None if decision == "DENY" else row["created_at"] + TTL
        return row

    def reservation(self, purchase: Row) -> Row:
        """A HELD reservation row: every reservation is born HELD (ADR-097)."""
        return {"id": uuid.uuid4(), "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                "purchase_request_id": purchase["id"], "currency": "INR",
                "budget_period": TODAY, "amount_minor": purchase["amount_minor"],
                "status": "HELD", "expires_at": NOW + TTL, "created_at": NOW,
                "closed_at": None}  # fmt: skip

    def bucket(self, **overrides: Any) -> BucketDiscrepancy:
        """The bucket as query (a) reports it, consistent unless overridden."""
        values: Row = {"tenant_id": self.tenant_id, "agent_id": self.agent_id,
                       "currency": "INR", "budget_period": TODAY, "limit_minor": LIMIT,
                       "reserved_minor": HELD, "committed_minor": COMMITTED,
                       "held_sum": HELD, "committed_sum": COMMITTED}  # fmt: skip
        return BucketDiscrepancy(**(values | overrides))


def _build_ledger(conn: psycopg.Connection) -> Ledger:
    ledger = Ledger(uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4())
    policy_id = uuid.uuid4()
    tag = ledger.tenant_id.hex[:12]
    _insert(conn, "tenants", {"id": ledger.tenant_id, "name": f"recon-tenant-{tag}",
                              "status": "ACTIVE", "created_at": NOW})  # fmt: skip
    _insert(conn, "agents", {"id": ledger.agent_id, "tenant_id": ledger.tenant_id,
                             "name": f"recon-agent-{tag}", "status": "ACTIVE",
                             "created_at": NOW, "updated_at": NOW,
                             "revoked_at": None})  # fmt: skip
    _insert(conn, "human_principals", {"id": ledger.principal_id,
                                       "issuer": "https://issuer.example.test",
                                       "subject": f"recon-admin-{tag}", "created_at": NOW,
                                       "updated_at": NOW})  # fmt: skip
    _insert(conn, "spending_policies", {"id": policy_id, "tenant_id": ledger.tenant_id,
                                        "agent_id": ledger.agent_id, "current_version": 1,
                                        "created_at": NOW, "updated_at": NOW})  # fmt: skip
    _insert(conn, "policy_versions", {"id": ledger.version_id, "tenant_id": ledger.tenant_id,
                                      "agent_id": ledger.agent_id, "policy_id": policy_id,
                                      "version": 1, "allowed_merchants": ["acme"],
                                      "blocked_merchants": [], "valid_until": None,
                                      "content_hash": b"\x02" * 32,
                                      "created_by": ledger.principal_id, "effective_at": NOW,
                                      "created_at": NOW})  # fmt: skip
    _insert(conn, "policy_limits", {"tenant_id": ledger.tenant_id,
                                    "policy_version_id": ledger.version_id, "currency": "INR",
                                    "per_transaction_max_minor": 50_000,
                                    "approval_threshold_minor": 20_000,
                                    "daily_limit_minor": LIMIT})  # fmt: skip
    _insert(conn, "budget_buckets", {"id": uuid.uuid4(), "tenant_id": ledger.tenant_id,
                                     "agent_id": ledger.agent_id, "currency": "INR",
                                     "budget_period": TODAY, "limit_minor": LIMIT,
                                     "reserved_minor": HELD, "committed_minor": COMMITTED,
                                     "created_at": NOW, "updated_at": NOW})  # fmt: skip
    for amount, status in ((HELD, "HELD"), (COMMITTED, "COMMITTED"), (RELEASED, "RELEASED")):
        purchase = ledger.purchase(amount_minor=amount)
        _insert(conn, "purchase_requests", purchase)
        reservation = ledger.reservation(purchase)
        _insert(conn, "spending_reservations", reservation)
        if status != "HELD":
            conn.execute(
                "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
                " WHERE id = %s",
                (status, NOW + timedelta(minutes=1), reservation["id"]),
            )
    _insert(conn, "purchase_requests", ledger.purchase("DENY", amount_minor=90_000))
    return ledger


def _remove_tenant(conn: psycopg.Connection, ledger: Ledger) -> None:
    with conn.transaction():
        for table in ("spending_reservations", "budget_buckets", "purchase_requests",
                      "policy_limits", "policy_versions", "spending_policies",
                      "agents"):  # fmt: skip
            conn.execute(
                sql.SQL("DELETE FROM {} WHERE tenant_id = %s").format(
                    sql.Identifier(SCHEMA, table)
                ),
                (ledger.tenant_id,),
            )
        conn.execute("DELETE FROM agentpay.tenants WHERE id = %s", (ledger.tenant_id,))
        conn.execute("DELETE FROM agentpay.human_principals WHERE id = %s", (ledger.principal_id,))


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    """The application role's engine: the queries need nothing more."""
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def ledger(app: psycopg.Connection, migrator: psycopg.Connection) -> Iterator[Ledger]:
    with app.transaction():
        built = _build_ledger(app)
    try:
        yield built
    finally:
        _remove_tenant(migrator, built)


def _buckets(engine: sa.Engine, **filters: Any) -> list[BucketDiscrepancy]:
    with engine.connect() as connection:
        return bucket_discrepancies(connection, **filters)


def _decisions(
    engine: sa.Engine, since: datetime, tenant_id: uuid.UUID
) -> list[DecisionDiscrepancy]:
    with engine.connect() as connection:
        return decision_discrepancies(connection, since=since, tenant_id=tenant_id)


# ---- clean data reports nothing --------------------------------------------------------------


def test_a_freshly_migrated_database_reports_nothing(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    result = postgres.alembic("upgrade", "head", database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr
    engine = create_app_engine(postgres.settings({"postgres_db": fresh_database}))
    try:
        assert_reconciled(
            engine, since=datetime(1970, 1, 1, tzinfo=UTC), now=datetime(1970, 1, 1, tzinfo=UTC)
        )
    finally:
        engine.dispose()


def test_a_consistent_ledger_reports_nothing(engine: sa.Engine, ledger: Ledger) -> None:
    # since before every row: each non-DENY purchase is checked, and each has its reservation.
    assert_reconciled(engine, since=NOW - timedelta(days=1), tenant_id=ledger.tenant_id)


# ---- query (a): counters vs reservation sums, and INV-1 --------------------------------------


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("reserved_minor", HELD + 1),  # counts more than is held
        ("reserved_minor", 0),  # forgot a hold
        ("committed_minor", COMMITTED - 1),  # counts less than is committed
        ("committed_minor", COMMITTED + RELEASED),  # counted a released reservation
    ],
)
def test_a_hand_corrupted_counter_is_reported(
    engine: sa.Engine,
    ledger: Ledger,
    migrator: psycopg.Connection,
    column: str,
    value: int,
) -> None:
    updated = migrator.execute(
        sql.SQL("UPDATE agentpay.budget_buckets SET {} = %s WHERE tenant_id = %s").format(
            sql.Identifier(column)
        ),
        (value, ledger.tenant_id),
    ).rowcount
    assert updated == 1

    expected = ledger.bucket(**{column: value})
    assert _buckets(engine, tenant_id=ledger.tenant_id) == [expected]
    assert expected in _buckets(engine)  # unscoped: other modules' tenants may share the database
    # Every scope that includes the bucket reports it; one that excludes it does not.
    assert _buckets(
        engine,
        tenant_id=ledger.tenant_id,
        agent_id=ledger.agent_id,
        currency="INR",
        budget_period=TODAY,
    ) == [expected]
    assert _buckets(engine, tenant_id=ledger.tenant_id, agent_id=uuid.uuid4()) == []
    assert _buckets(engine, tenant_id=ledger.tenant_id, currency="USD") == []
    assert _buckets(engine, tenant_id=ledger.tenant_id, budget_period=TODAY + timedelta(1)) == []
    # The purchases themselves are still consistent.
    assert _decisions(engine, NOW - timedelta(days=1), ledger.tenant_id) == []


def test_a_bucket_over_its_limit_is_reported_even_when_counters_match_the_sums(
    postgres: PostgresInstance, ledger: Ledger
) -> None:
    # The CHECK binds the owner too, so the corruption needs the constraint gone; the whole
    # transaction, DDL included, is rolled back.
    owner = sa.create_engine(postgres.settings().migration_database_url())
    try:
        with owner.connect() as connection, connection.begin() as transaction:
            connection.execute(
                sa.text(
                    "ALTER TABLE agentpay.budget_buckets"
                    " DROP CONSTRAINT budget_buckets_within_limit"
                )
            )
            connection.execute(
                sa.text(
                    "UPDATE agentpay.budget_buckets SET limit_minor = :limit"
                    " WHERE tenant_id = :tenant"
                ),
                {"limit": HELD + COMMITTED - 1, "tenant": ledger.tenant_id},
            )
            reported = bucket_discrepancies(connection, tenant_id=ledger.tenant_id)
            transaction.rollback()
    finally:
        owner.dispose()

    assert reported == [ledger.bucket(limit_minor=HELD + COMMITTED - 1)]


# ---- query (b): decision vs reservation ------------------------------------------------------


def test_a_deny_with_a_reservation_is_reported_whatever_the_cutoff(
    engine: sa.Engine, ledger: Ledger, migrator: psycopg.Connection
) -> None:
    denied = ledger.purchase("DENY", amount_minor=700)
    reservation = ledger.reservation(denied)
    with migrator.transaction():
        _insert(migrator, "purchase_requests", denied)
        _insert(migrator, "spending_reservations", reservation)
        # Counted in the bucket too, so only query (b) has something to say.
        migrator.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor + 700"
            " WHERE tenant_id = %s",
            (ledger.tenant_id,),
        )

    expected = [DecisionDiscrepancy(ledger.tenant_id, denied["id"], "DENY", reservation["id"])]
    for since in (NOW - timedelta(days=1), NOW + timedelta(days=1)):
        assert _decisions(engine, since, ledger.tenant_id) == expected, since
    assert _buckets(engine, tenant_id=ledger.tenant_id) == []


@pytest.mark.parametrize("decision", ["AUTHORIZE", "REQUIRE_HUMAN_APPROVAL"])
def test_a_non_deny_without_a_reservation_is_reported_only_from_the_cutoff(
    engine: sa.Engine, ledger: Ledger, migrator: psycopg.Connection, decision: str
) -> None:
    created_at = NOW + timedelta(minutes=10)
    orphan = ledger.purchase(decision, created_at=created_at, updated_at=created_at)
    _insert(migrator, "purchase_requests", orphan)

    expected = [DecisionDiscrepancy(ledger.tenant_id, orphan["id"], decision, None)]
    assert _decisions(engine, created_at - timedelta(days=1), ledger.tenant_id) == expected
    assert _decisions(engine, created_at, ledger.tenant_id) == expected  # inclusive
    # A purchase created before the cutoff (pre-M3) has no reservation by design.
    assert _decisions(engine, created_at + timedelta(microseconds=1), ledger.tenant_id) == []
    # The ledger's own reserved purchases (created at NOW) are never reported.
    assert _decisions(engine, NOW, ledger.tenant_id) == expected


def test_the_cutoff_must_be_timezone_aware(engine: sa.Engine) -> None:
    with engine.connect() as connection, pytest.raises(ValueError, match="timezone-aware"):
        decision_discrepancies(connection, since=datetime(2026, 12, 18, 9, 0))
