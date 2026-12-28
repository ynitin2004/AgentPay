"""The idempotency janitor against real PostgreSQL as ``agentpay_app`` (DATA_MODEL §16.11).

Rows are committed, because the janitor opens its own connection and transaction per batch.
Every test uses the same fixed ``NOW`` and gives live rows ``expires_at > NOW``, so a pass in
one test never removes another test's live rows; assertions look only at the test's own IDs.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import errors

from agentpay.application.purge_idempotency_records import (
    PurgeResult,
    purge_idempotency_records,
)
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.idempotency_janitor import SqlExpiredIdempotencyRecords
from tests.integration.conftest import PostgresInstance

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
EXPIRED = NOW - timedelta(minutes=1)


class FixedClock:
    def now(self) -> datetime:
        return NOW


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def purchase(app: psycopg.Connection) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """A committed tenant, agent and purchase request for records to point at."""
    tenant_id, agent_id, purchase_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    with app.transaction():
        app.execute(
            "INSERT INTO agentpay.tenants (id, name, status, created_at)"
            " VALUES (%s, %s, 'ACTIVE', %s)",
            (tenant_id, f"janitor-tenant-{tenant_id.hex[:12]}", NOW),
        )
        app.execute(
            "INSERT INTO agentpay.agents (id, tenant_id, name, status, created_at, updated_at)"
            " VALUES (%s, %s, %s, 'ACTIVE', %s, %s)",
            (agent_id, tenant_id, f"janitor-agent-{agent_id.hex[:12]}", NOW, NOW),
        )
        app.execute(
            "INSERT INTO agentpay.purchase_requests (id, tenant_id, agent_id, merchant_id,"
            " amount_minor, currency, purpose, status, decision, reason_codes,"
            " policy_version_id, policy_snapshot, request_hash, created_at, updated_at)"
            " VALUES (%s, %s, %s, 'acme', 1000, 'INR', 'janitor test', 'DENIED', 'DENY',"
            " ARRAY['POLICY_NOT_CONFIGURED'], NULL, NULL, %s, %s, %s)",
            (purchase_id, tenant_id, agent_id, b"\x03" * 32, NOW, NOW),
        )
    return tenant_id, agent_id, purchase_id


def _insert_records(
    app: psycopg.Connection,
    purchase: tuple[uuid.UUID, uuid.UUID, uuid.UUID],
    expiries: Iterable[datetime],
) -> list[uuid.UUID]:
    tenant_id, agent_id, purchase_id = purchase
    rows = [
        (uuid.uuid4(), tenant_id, agent_id, f"key-{uuid.uuid4().hex}", purchase_id, expires_at)
        for expires_at in expiries
    ]
    with app.transaction(), app.cursor() as cur:
        cur.executemany(
            "INSERT INTO agentpay.idempotency_records (id, tenant_id, agent_id, operation,"
            " idempotency_key, request_hash, resource_id, response_status, response_body,"
            " created_at, expires_at) VALUES (%s, %s, %s, 'purchase_request.create', %s,"
            " %s, %s, 201, '\\x7b7d'::bytea, %s - interval '24 hours', %s)",
            [(i, t, a, k, b"\x03" * 32, p, e, e) for i, t, a, k, p, e in rows],
        )
    return [row[0] for row in rows]


def _remaining(app: psycopg.Connection, ids: list[uuid.UUID]) -> set[uuid.UUID]:
    with app.transaction():
        found = app.execute(
            "SELECT id FROM agentpay.idempotency_records WHERE id = ANY(%s)", (ids,)
        ).fetchall()
    return {row[0] for row in found}


def _purge(engine: sa.Engine, batch_size: int = 500) -> PurgeResult:
    return purge_idempotency_records(
        SqlExpiredIdempotencyRecords(engine), FixedClock(), batch_size=batch_size
    )


def test_only_expired_records_are_deleted(
    engine: sa.Engine, app: psycopg.Connection, purchase: tuple[uuid.UUID, uuid.UUID, uuid.UUID]
) -> None:
    expired = _insert_records(app, purchase, [NOW - timedelta(days=2), EXPIRED, NOW])
    live = _insert_records(
        app, purchase, [NOW + timedelta(microseconds=1), NOW + timedelta(hours=24)]
    )

    _purge(engine)

    assert _remaining(app, expired + live) == set(live)


def test_more_than_one_batch_is_purged_in_one_pass(
    engine: sa.Engine, app: psycopg.Connection, purchase: tuple[uuid.UUID, uuid.UUID, uuid.UUID]
) -> None:
    _purge(engine)  # clear anything expired left by an earlier test
    expired = _insert_records(app, purchase, [EXPIRED] * 1_050)
    live = _insert_records(app, purchase, [NOW + timedelta(hours=1)])

    result = _purge(engine)

    assert result == PurgeResult(deleted=1_050, batches=3, stopped_early=False)
    assert _remaining(app, expired + live) == set(live)


def test_a_record_locked_by_a_create_transaction_is_skipped_not_waited_for(
    engine: sa.Engine,
    app: psycopg.Connection,
    postgres: PostgresInstance,
    purchase: tuple[uuid.UUID, uuid.UUID, uuid.UUID],
) -> None:
    locked, *others = _insert_records(app, purchase, [EXPIRED] * 3)
    holder = postgres.connect_app()
    holder.autocommit = False  # keep the row lock until the rollback below
    try:
        holder.execute(
            "SELECT id FROM agentpay.idempotency_records WHERE id = %s FOR UPDATE", (locked,)
        )
        finished = threading.Event()

        def purge_then_signal() -> None:
            _purge(engine)
            finished.set()

        worker = threading.Thread(target=purge_then_signal)
        worker.start()
        worker.join(timeout=10)
        assert finished.is_set(), "the janitor waited on a locked record"
        assert _remaining(app, [locked, *others]) == {locked}
    finally:
        holder.rollback()
        holder.close()

    _purge(engine)
    assert _remaining(app, [locked]) == set()


def test_two_concurrent_janitors_delete_every_expired_record_exactly_once(
    postgres: PostgresInstance,
    app: psycopg.Connection,
    purchase: tuple[uuid.UUID, uuid.UUID, uuid.UUID],
) -> None:
    engines = [create_app_engine(postgres.settings()) for _ in range(2)]
    try:
        _purge(engines[0])
        expired = _insert_records(app, purchase, [EXPIRED] * 2_000)
        start = threading.Barrier(2)
        results: list[PurgeResult] = []
        failures: list[BaseException] = []

        def run(engine: sa.Engine) -> None:
            try:
                start.wait(timeout=10)
                results.append(_purge(engine, batch_size=50))
            except BaseException as exc:  # reported on the main thread below
                failures.append(exc)

        threads = [threading.Thread(target=run, args=(e,)) for e in engines]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)

        assert not any(t.is_alive() for t in threads), "a janitor blocked"
        assert failures == []
        assert sum(r.deleted for r in results) == len(expired)
        assert _remaining(app, expired) == set()
    finally:
        for engine in engines:
            engine.dispose()


def test_the_application_role_can_delete_from_no_other_table(app: psycopg.Connection) -> None:
    with app.transaction():
        deletable = app.execute(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname IN ('agentpay', 'public') AND c.relkind IN ('r', 'p')"
            " AND has_table_privilege('agentpay_app', c.oid, 'DELETE') ORDER BY 1"
        ).fetchall()
    # M6 (ADR-140, DATA_MODEL §20.10) adds the two delivery tables, purged by the janitor.
    assert [row[0] for row in deletable] == [
        "consumer_inbox",
        "idempotency_records",
        "outbox_events",
    ]

    with pytest.raises(errors.InsufficientPrivilege), app.transaction():
        app.execute("DELETE FROM agentpay.purchase_requests WHERE id = %s", (uuid.uuid4(),))
