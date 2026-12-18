"""QA: the §17.9 reconciliation queries (M3-12; DATA_MODEL §17.9; BR-1, BR-7, BR-9).

Independent of the developer's suite. Each test builds committed tenants as ``agentpay_app``,
corrupts them out of band as the migration role, and removes them as the migration role
afterwards, so no corruption outlives its test. Queries run as ``agentpay_app`` in a
``READ ONLY`` transaction: a write would fail there.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql

from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reconciliation import (
    BucketDiscrepancy,
    DecisionDiscrepancy,
    bucket_discrepancies,
    decision_discrepancies,
)

from .conftest import SCHEMA, PostgresInstance
from .m3_qa_support import LIMIT, QaAgent, make_agent

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TODAY = NOW.date()
EARLIEST = NOW - timedelta(days=1)
EXPIRES = NOW + timedelta(hours=1)
SINCE = EARLIEST


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


def _remove(migrator: psycopg.Connection, agent: QaAgent) -> None:
    with migrator.transaction():
        for table in ("spending_reservations", "budget_buckets", "purchase_requests",
                      "policy_limits", "policy_versions", "spending_policies",
                      "agents"):  # fmt: skip
            migrator.execute(
                sql.SQL("DELETE FROM {} WHERE tenant_id = %s").format(
                    sql.Identifier(SCHEMA, table)
                ),
                (agent.tenant_id,),
            )
        migrator.execute("DELETE FROM agentpay.tenants WHERE id = %s", (agent.tenant_id,))
        migrator.execute(
            "DELETE FROM agentpay.human_principals WHERE id = %s", (agent.principal_id,)
        )


@pytest.fixture
def tenants(app: psycopg.Connection, migrator: psycopg.Connection) -> Iterator[list[QaAgent]]:
    """Two consistent tenants: a bucket with HELD 300, COMMITTED 200, RELEASED 50, EXPIRED 25,
    plus a DENY purchase with no reservation."""
    built: list[QaAgent] = []
    try:
        for _ in range(2):
            agent = make_agent(app, EARLIEST)
            built.append(agent)
            agent.bucket(created_at=NOW, reserved=300, committed=200)
            for amount, status in ((300, "HELD"), (200, "COMMITTED"), (50, "RELEASED"),
                                   (25, "EXPIRED")):  # fmt: skip
                agent.reservation(amount, created_at=NOW, expires_at=EXPIRES, status=status)
            with app.transaction():
                agent.purchase(90_000, created_at=NOW, decision="DENY")
        yield built
    finally:
        for agent in built:
            _remove(migrator, agent)


def _read(
    engine: sa.Engine, *, since: datetime = SINCE, **scope: Any
) -> tuple[list[BucketDiscrepancy], list[DecisionDiscrepancy]]:
    with engine.connect().execution_options(postgresql_readonly=True) as connection:
        buckets = bucket_discrepancies(connection, **scope)
        decisions = decision_discrepancies(
            connection, since=since, tenant_id=scope.get("tenant_id")
        )
    return buckets, decisions


def _mine(rows: list[Any], tenant: QaAgent) -> list[Any]:
    return [row for row in rows if row.tenant_id == tenant.tenant_id]


# ---- clean data -------------------------------------------------------------------------


def test_consistent_tenants_report_nothing_scoped_or_unscoped(
    engine: sa.Engine, tenants: list[QaAgent]
) -> None:
    for agent in tenants:
        assert _read(engine, tenant_id=agent.tenant_id) == ([], [])
    buckets, decisions = _read(engine)
    for agent in tenants:
        assert _mine(buckets, agent) == [] and _mine(decisions, agent) == []


# ---- query (a): each kind of corruption ------------------------------------------------


@pytest.mark.parametrize(
    ("statement", "reserved", "committed", "held_sum", "committed_sum"),
    [
        # A HELD reservation flipped to RELEASED without its counter: reserved over-counts.
        ("UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %(now)s"
         " WHERE tenant_id = %(t)s AND status = 'HELD'", 300, 200, 0, 200),
        # HELD flipped to COMMITTED without moving the amount between counters.
        ("UPDATE agentpay.spending_reservations SET status = 'COMMITTED', closed_at = %(now)s"
         " WHERE tenant_id = %(t)s AND status = 'HELD'", 300, 200, 0, 500),
        # Expired by hand, counter forgotten.
        ("UPDATE agentpay.spending_reservations SET status = 'EXPIRED', closed_at = %(exp)s"
         " WHERE tenant_id = %(t)s AND status = 'HELD'", 300, 200, 0, 200),
        # The reserved counter decremented twice for one release.
        ("UPDATE agentpay.budget_buckets SET reserved_minor = 0 WHERE tenant_id = %(t)s",
         0, 200, 300, 200),
        # A committed amount counted twice.
        ("UPDATE agentpay.budget_buckets SET committed_minor = 400 WHERE tenant_id = %(t)s",
         300, 400, 300, 200),
        # A released amount counted as committed: totals still within the limit.
        ("UPDATE agentpay.budget_buckets SET committed_minor = 250 WHERE tenant_id = %(t)s",
         300, 250, 300, 200),
    ],
)  # fmt: skip
def test_each_counter_corruption_is_reported_for_its_tenant_only(
    engine: sa.Engine,
    tenants: list[QaAgent],
    migrator: psycopg.Connection,
    statement: str,
    reserved: int,
    committed: int,
    held_sum: int,
    committed_sum: int,
) -> None:
    corrupt, clean = tenants
    parameters = {"t": corrupt.tenant_id, "now": NOW, "exp": EXPIRES}
    assert migrator.execute(statement, parameters).rowcount == 1

    expected = BucketDiscrepancy(
        corrupt.tenant_id, corrupt.agent_id, "INR", TODAY, LIMIT, reserved, committed,
        held_sum, committed_sum,
    )  # fmt: skip
    assert _read(engine, tenant_id=corrupt.tenant_id) == ([expected], [])
    assert _read(engine, tenant_id=corrupt.tenant_id, agent_id=corrupt.agent_id,
                 currency="INR", budget_period=TODAY) == ([expected], [])  # fmt: skip
    # Another tenant's scope never sees it, even with the corrupted tenant's agent.
    assert _read(engine, tenant_id=clean.tenant_id) == ([], [])
    assert _read(engine, tenant_id=clean.tenant_id, agent_id=corrupt.agent_id) == ([], [])
    buckets, _ = _read(engine)
    assert _mine(buckets, corrupt) == [expected]
    assert _mine(buckets, clean) == []


def test_a_bucket_with_counters_but_no_reservations_is_reported(
    engine: sa.Engine, tenants: list[QaAgent]
) -> None:
    agent = tenants[0]
    agent.bucket(currency="USD", created_at=NOW, reserved=70, committed=5)

    buckets, _ = _read(engine, tenant_id=agent.tenant_id)
    assert buckets == [
        BucketDiscrepancy(agent.tenant_id, agent.agent_id, "USD", TODAY, LIMIT, 70, 5, 0, 0)
    ]


def test_the_limit_check_is_exactly_reserved_plus_committed(
    postgres: PostgresInstance, tenants: list[QaAgent]
) -> None:
    agent = tenants[0]
    owner = sa.create_engine(postgres.settings().migration_database_url())
    try:
        with owner.connect() as connection, connection.begin() as transaction:
            connection.execute(
                sa.text(
                    "ALTER TABLE agentpay.budget_buckets"
                    " DROP CONSTRAINT budget_buckets_within_limit"
                )
            )
            update = sa.text(
                "UPDATE agentpay.budget_buckets SET limit_minor = :limit WHERE tenant_id = :t"
            )
            connection.execute(update, {"limit": 500, "t": agent.tenant_id})
            at_limit = bucket_discrepancies(connection, tenant_id=agent.tenant_id)
            connection.execute(update, {"limit": 499, "t": agent.tenant_id})
            over = bucket_discrepancies(connection, tenant_id=agent.tenant_id)
            transaction.rollback()
    finally:
        owner.dispose()

    assert at_limit == []
    assert over == [
        BucketDiscrepancy(agent.tenant_id, agent.agent_id, "INR", TODAY, 499, 300, 200, 300, 200)
    ]


# ---- query (b): decision vs reservation, and the :since cutoff --------------------------


def test_a_deny_with_a_reservation_is_reported_before_and_after_the_cutoff(
    engine: sa.Engine, tenants: list[QaAgent], migrator: psycopg.Connection
) -> None:
    corrupt, clean = tenants
    with migrator.transaction():
        deny_id = corrupt.purchase(40, created_at=NOW, decision="DENY")
        reservation_id = uuid.uuid4()
        migrator.execute(
            "INSERT INTO agentpay.spending_reservations (id, tenant_id, agent_id,"
            " purchase_request_id, currency, budget_period, amount_minor, status, expires_at,"
            " created_at, closed_at) VALUES (%s, %s, %s, %s, 'INR', %s, 40, 'HELD', %s, %s,"
            " NULL)",
            (reservation_id, corrupt.tenant_id, corrupt.agent_id, deny_id, TODAY, EXPIRES, NOW),
        )  # fmt: skip
        # Born HELD (ADR-097), then released, so the bucket's counters stay untouched.
        migrator.execute(
            "UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
            " WHERE id = %s",
            (NOW, reservation_id),
        )

    expected = DecisionDiscrepancy(corrupt.tenant_id, deny_id, "DENY", reservation_id)
    for since in (NOW - timedelta(days=30), NOW, NOW + timedelta(days=30)):
        assert _read(engine, since=since, tenant_id=corrupt.tenant_id) == ([], [expected])
    assert _read(engine, tenant_id=clean.tenant_id) == ([], [])


@pytest.mark.parametrize("decision", ["AUTHORIZE", "REQUIRE_HUMAN_APPROVAL"])
def test_a_non_deny_without_a_reservation_counts_only_from_the_cutoff_inclusive(
    engine: sa.Engine, tenants: list[QaAgent], decision: str
) -> None:
    corrupt, clean = tenants
    created = NOW + timedelta(minutes=5, microseconds=7)
    with corrupt.conn.transaction():
        orphan = corrupt.purchase(60, created_at=created, decision=decision)

    expected = DecisionDiscrepancy(corrupt.tenant_id, orphan, decision, None)
    assert _read(engine, since=created, tenant_id=corrupt.tenant_id) == ([], [expected])
    assert _read(engine, since=created - timedelta(microseconds=1),
                 tenant_id=corrupt.tenant_id) == ([], [expected])  # fmt: skip
    # Created a microsecond before the cutoff: a pre-M3 row, no reservation by design.
    assert _read(engine, since=created + timedelta(microseconds=1),
                 tenant_id=corrupt.tenant_id) == ([], [])  # fmt: skip
    assert _read(engine, since=SINCE, tenant_id=clean.tenant_id) == ([], [])
    _, unscoped = _read(engine, since=created)
    assert _mine(unscoped, corrupt) == [expected]


def test_a_deny_without_a_reservation_is_never_reported(
    engine: sa.Engine, tenants: list[QaAgent]
) -> None:
    agent = tenants[0]
    with agent.conn.transaction():
        agent.purchase(10, created_at=NOW + timedelta(minutes=1), decision="DENY")
    assert _read(engine, since=NOW, tenant_id=agent.tenant_id) == ([], [])


# ---- read-only and lock-free --------------------------------------------------------------


def test_the_queries_run_as_the_app_role_read_only_and_take_no_row_locks(
    engine: sa.Engine, tenants: list[QaAgent], migrator: psycopg.Connection
) -> None:
    agent = tenants[0]
    # EXCLUSIVE mode admits only plain reads: a query taking FOR SHARE/FOR UPDATE row locks, or
    # writing, would wait on it and hit the 1 s lock timeout.
    with migrator.transaction():
        migrator.execute(
            "LOCK TABLE agentpay.budget_buckets, agentpay.spending_reservations,"
            " agentpay.purchase_requests IN EXCLUSIVE MODE"
        )
        with engine.connect().execution_options(postgresql_readonly=True) as connection:
            connection.execute(sa.text("SELECT set_config('lock_timeout', '1s', true)"))
            assert connection.execute(sa.text("SELECT current_user")).scalar() == "agentpay_app"
            assert connection.execute(sa.text("SHOW transaction_read_only")).scalar() == "on"
            buckets = bucket_discrepancies(connection, tenant_id=agent.tenant_id)
            decisions = decision_discrepancies(connection, since=SINCE, tenant_id=agent.tenant_id)
            # Nothing was written in this transaction: no transaction ID was ever assigned.
            xid = connection.execute(sa.text("SELECT pg_current_xact_id_if_assigned()"))
            assert xid.scalar() is None
    assert (buckets, decisions) == ([], [])
