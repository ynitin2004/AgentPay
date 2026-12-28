"""QA M6-08: failure rows of FAILURE_MATRIX §1 and §9 that the developer suites leave open or
cover only in part, over real PostgreSQL, Redpanda and Redis.

- F-02 (rest): with Redis stopped, the four ``authority_grant`` routes the developer test does not
  call (execute, create tenant, ``PUT`` policy, ``PATCH`` agent) are refused with nothing changed;
  the WARNING is written at most once a minute; a purchase created meanwhile reserves its budget
  and reconciliation (a)-(e) stays empty.
- F-03: the API keeps accepting purchases and approvals while the broker is paused (the same
  long-lived publisher and producer as before the outage); the publisher keeps every row
  unpublished with a §20.6 code and the backlog gauges rise; once the broker answers again the
  same publisher drains every row, per aggregate in due order; (a)-(e) and (g) empty.
- F-15: a restarted publisher (``run_publisher``) drains rows in every pre-restart state (never
  claimed, claimed under a dead publisher's lease, rescheduled after a failure) exactly once each,
  never republishes a published row, and claims nothing afterwards (mutation target: P1's
  ``published_at IS NULL``).
- Resolution fence (F-112, mutation target): ``resolve_reconciliation`` matches only a
  ``RECONCILIATION_REQUIRED`` row.

The broker tests use a database of their own (``outbox_support.own_database``): the publisher
reads ``outbox_events`` across tenants, so in the shared database it would publish other modules'
rows. The Redis and fence tests use the shared database, scoped to their own tenant, and the fence
test rolls back whatever its statement did.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from agentpay.application.publish_outbox import (
    OutboxErrorCode,
    OutboxPublisher,
    RetrySchedule,
    run_publisher,
)
from agentpay.domain.execution import ExecutionStatus, FailureCode
from agentpay.events.catalogue import EVENT_TOPICS, TOPIC_PARTITIONS
from agentpay.infrastructure.broker.producer import BrokerProducer
from agentpay.infrastructure.broker.topics import build_admin_client, ensure_topics, topic_specs
from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore
from agentpay.infrastructure.db.outbox_store import SqlOutboxStore
from agentpay.infrastructure.db.reconciliation import undelivered_events
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import OutboxPublisherMetrics
from apps.worker.publisher import BrokerEventProducer
from tests.failure.test_redis_unavailable import (
    Outage,
    _with_cid,
    assert_refused,
    disposable_redis,
    engine,
    outage,
    settings,
)
from tests.integration.broker_support import RedpandaInstance, start_redpanda
from tests.integration.conftest import PostgresInstance
from tests.integration.consumer_support import read_topic
from tests.integration.m5_qa_support import assert_m5_reconciled
from tests.integration.outbox_support import (
    MovableClock,
    OutboxDatabase,
    UpperBound,
    add_event,
    add_tenant,
    event_row,
    execution_requested,
    own_database,
)
from tests.integration.test_admin_endpoints_http import seed_human
from tests.integration.test_approvals_api import SettableClock, World, build_approvals_app
from tests.integration.test_create_purchase_request import policy_document, purchase
from tests.integration.test_execution_worker import Purchase

__all__ = ["disposable_redis", "engine", "outage", "settings"]  # fixtures, re-exported

pytestmark = pytest.mark.integration

LEASE = 30
DRAIN_SECONDS = 90.0


# ---- shared helpers ------------------------------------------------------------------------------


def _publisher(
    engine: sa.Engine,
    clock: MovableClock,
    redpanda: RedpandaInstance,
    metrics: OutboxPublisherMetrics | None = None,
) -> OutboxPublisher:
    return OutboxPublisher(
        store=SqlOutboxStore(engine),
        producer_factory=lambda: BrokerEventProducer(
            BrokerProducer.from_settings(redpanda.settings())
        ),
        clock=clock,
        rng=UpperBound(),
        metrics=metrics or OutboxPublisherMetrics(CollectorRegistry()),
        lease_seconds=LEASE,
    )


def _copies_on_the_broker(
    redpanda: RedpandaInstance,
) -> dict[uuid.UUID, list[tuple[str, int, int]]]:
    """Every event-topic record by its ``event_id`` header: ``(topic, partition, offset)``."""
    found: dict[uuid.UUID, list[tuple[str, int, int]]] = {}
    for topic in sorted(EVENT_TOPICS):
        for partition in range(TOPIC_PARTITIONS[topic]):
            for record in read_topic(redpanda, topic.value, partition):
                marker = record.headers.get("event_id")
                if marker:
                    found.setdefault(uuid.UUID(marker.decode("ascii")), []).append(
                        (topic.value, partition, record.offset)
                    )
    return found


def _unpublished(database: OutboxDatabase) -> list[uuid.UUID]:
    with database.app() as conn:
        return [
            row[0]
            for row in conn.execute(
                "SELECT event_id FROM agentpay.outbox_events WHERE published_at IS NULL"
                " ORDER BY next_attempt_at, event_id"
            ).fetchall()
        ]


# ---- F-02: the authority_grant routes the developer test does not call ---------------------------


def test_redis_down_refuses_every_other_authority_grant_route_and_correctness_holds(
    outage: Outage, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="agentpay.api.rate_limit")
    world = outage.world
    grant = world.issued(world.approved())
    _, platform = seed_human(world.app, platform_admin=True)

    def snapshot() -> tuple[Any, ...]:
        t = world.tenant_id
        return (
            world.state(),
            world.rows("SELECT id, name, status, updated_at FROM agentpay.agents"
                       " WHERE tenant_id = %s ORDER BY id", t),
            world.rows("SELECT id, version FROM agentpay.policy_versions"
                       " WHERE tenant_id = %s ORDER BY id", t),
            world.rows("SELECT id, status, updated_at FROM agentpay.authorization_grants"
                       " WHERE tenant_id = %s ORDER BY id", t),
            world.rows("SELECT id FROM agentpay.execution_attempts WHERE tenant_id = %s", t),
            world.rows("SELECT count(*) AS n FROM agentpay.tenants"),
            world.rows("SELECT count(*) AS n FROM agentpay.outbox_events WHERE tenant_id = %s", t),
        )  # fmt: skip

    outage.redis.stop()
    before = snapshot()

    execute = world.execute(grant, key="exec-outage", headers=_with_cid(world.bearer()))
    assert_refused(execute, world.app)
    tenant = world.client.post(
        "/v1/tenants",
        json={"name": f"Outage {uuid.uuid4().hex[:10]}"},
        headers=_with_cid(world.human(platform)),
    )
    assert_refused(tenant, world.app)
    policy = world.client.put(
        f"/v1/agents/{world.agent_id}/policies",
        json=policy_document(1, 7_000_000),
        headers=_with_cid(world.human(world.admin)),
    )
    assert_refused(policy, world.app)
    patch = world.client.patch(
        f"/v1/agents/{world.agent_id}",
        json={"status": "SUSPENDED"},
        headers=_with_cid(world.human(world.admin)),
    )
    assert_refused(patch, world.app)

    assert snapshot() == before
    assert outage.unavailable("authority_grant", "refused") == 4.0
    # Correctness never depends on Redis: a purchase still reserves its budget exactly once.
    created = world.post(purchase(), key=f"k-{uuid.uuid4().hex}")
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["status"] == "APPROVED", body
    assert world.hold(body["request_id"])["status"] == "HELD"
    warnings = [r for r in caplog.records if r.getMessage() == "rate_limit.unavailable"]
    assert len(warnings) == 1, [r.__dict__ for r in warnings]
    assert_m5_reconciled(
        world.engine,
        tenant_ids=[world.tenant_id],
        since=world.started - timedelta(days=1),
        now=datetime.now(UTC),
    )


# ---- broker fixtures (own database) --------------------------------------------------------------


@pytest.fixture(scope="module")
def database(postgres: PostgresInstance) -> Iterator[OutboxDatabase]:
    with own_database(postgres, "qa_m6_failure") as created:
        yield created


@pytest.fixture(scope="module")
def own_engine(database: OutboxDatabase) -> Iterator[sa.Engine]:
    built = database.engine()
    yield built
    built.dispose()


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        ensure_topics(build_admin_client(instance.settings()), topic_specs(instance.settings()))
        yield instance


@pytest.fixture(autouse=False)
def drained(database: OutboxDatabase) -> Iterator[None]:
    """A broker test starts with nothing unpublished in the module database and leaves it so."""
    assert _unpublished(database) == []
    yield
    with database.migrator() as migrator:
        migrator.execute(
            "UPDATE agentpay.outbox_events SET published_at = GREATEST(created_at, now())"
            " WHERE published_at IS NULL"
        )


# ---- F-03: Redpanda unavailable while the API keeps persisting outbox rows ----------------------


def test_purchases_continue_while_the_broker_is_paused_and_the_backlog_drains(
    database: OutboxDatabase,
    own_engine: sa.Engine,
    redpanda: RedpandaInstance,
    settings: Settings,
    drained: None,
) -> None:
    own_settings = settings.model_copy(update={"postgres_db": database.name})
    # The world's policy PUT runs on the API's SystemClock, so its outbox row is stamped with
    # wall time, while purchases, approvals and the publisher run on the test clocks. Starting
    # those at "now" left the policy row in the future of the publisher's clock whenever the
    # setup took over a second (machine load), and the first batch claimed nothing (M8-00).
    # Five minutes ahead, as test_approvals_api does, keeps every wall-clock row due and the
    # policy in effect; the guard below fails loudly if the setup ever outran that margin.
    world_clock = SettableClock(datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=5))
    with (
        database.app() as conn,
        TestClient(
            build_approvals_app(own_settings, own_engine, world_clock),
            raise_server_exceptions=False,
        ) as client,
    ):
        world = World(client, conn, world_clock, own_engine)
        registry = CollectorRegistry()
        metrics = OutboxPublisherMetrics(registry)
        clock = MovableClock(world_clock.current + timedelta(seconds=1))
        with database.app() as check:
            setup_rows = check.execute(
                "SELECT count(*), max(created_at) FROM agentpay.outbox_events WHERE tenant_id = %s",
                (world.tenant_id,),
            ).fetchone()
        assert setup_rows is not None
        assert setup_rows[0] == 1, setup_rows  # the policy event
        assert setup_rows[1] < clock.now(), (setup_rows, clock.now())
        publisher = _publisher(own_engine, clock, redpanda, metrics)
        # Before the outage the same producer delivers (the policy event of the world's setup).
        # Counted exactly: a batch that claims nothing must not pass as "no failure".
        before = publisher.publish_batch()
        assert (before.claimed, before.published, before.failed) == (1, 1, 0), before
        assert _unpublished(database) == []

        broker = redpanda.container.get_wrapped_container()
        broker.pause()
        try:
            world_clock.advance(seconds=1)
            first = world.pending()
            world_clock.advance(seconds=1)
            second = world.pending()
            world_clock.advance(seconds=1)
            approved = world.act("approve", first["request_id"], key="approve-during-outage")
            assert approved.status_code == 200, approved.text
            assert approved.json()["status"] == "APPROVED"
            for request in (first, second):
                assert world.hold(request["request_id"])["status"] == "HELD"
            outage_rows = _unpublished(database)
            assert len(outage_rows) == 3, outage_rows  # created, created, approved

            clock.current = world_clock.current + timedelta(seconds=1)
            down = publisher.publish_batch()
            assert (down.claimed, down.published, down.failed) == (3, 0, 3)
            with database.app() as check:
                for event_id in outage_rows:
                    row = event_row(check, event_id)
                    assert row["published_at"] is None
                    assert row["last_error_code"] in {
                        OutboxErrorCode.DELIVERY_TIMEOUT.value,
                        OutboxErrorCode.BROKER_UNAVAILABLE.value,
                    }
            clock.advance(5)
            publisher.refresh_backlog()
            assert registry.get_sample_value("agentpay_outbox_unpublished_events") == 3
            age = registry.get_sample_value("agentpay_outbox_oldest_unpublished_age_seconds")
            assert age is not None and age >= 5
        finally:
            broker.unpause()

        # The broker is back: the same publisher drains everything (re-claims after the P4 delay).
        for _ in range(20):
            clock.advance(61)
            if publisher.publish_batch().claimed == 0:
                break
        else:
            raise AssertionError("the publisher never drained after the broker returned")
        publisher.close()
        assert _unpublished(database) == []
        publisher.refresh_backlog()
        assert registry.get_sample_value("agentpay_outbox_unpublished_events") == 0

        copies = _copies_on_the_broker(redpanda)
        missing = [event_id for event_id in outage_rows if event_id not in copies]
        assert missing == [], missing
        # Due order per aggregate: the request's created event precedes its approved event on
        # their shared partition (same key).
        with database.app() as check:
            ordered = check.execute(
                "SELECT event_id FROM agentpay.outbox_events WHERE aggregate_id = %s"
                " ORDER BY created_at, event_id",
                (uuid.UUID(first["request_id"]),),
            ).fetchall()
        firsts = [min(copies[row[0]]) for row in ordered]
        assert len(firsts) == 2
        assert firsts[0][:2] == firsts[1][:2], firsts
        assert firsts[0][2] < firsts[1][2], firsts

        assert_m5_reconciled(
            own_engine,
            tenant_ids=[world.tenant_id],
            since=world.started - timedelta(days=1),
            now=world_clock.current,
        )
        with own_engine.connect() as connection:
            assert undelivered_events(connection, now=clock.now(), stale=timedelta(0)) == []


# ---- F-15: app restart with pending outbox messages ----------------------------------------------


def test_a_restarted_publisher_drains_every_row_once_and_never_republishes(
    database: OutboxDatabase, own_engine: sa.Engine, redpanda: RedpandaInstance, drained: None
) -> None:
    t0 = datetime.now(UTC).replace(microsecond=0)
    store = SqlOutboxStore(own_engine)
    with database.app() as conn:
        tenant = add_tenant(conn)

        def add(offset_seconds: int) -> uuid.UUID:
            return add_event(
                conn, execution_requested(tenant), created_at=t0 + timedelta(seconds=offset_seconds)
            )

        # D: published by the previous process.
        published = add(-120)
        previous = _publisher(own_engine, MovableClock(t0 - timedelta(seconds=100)), redpanda)
        assert previous.publish_batch().published == 1
        previous.close()
        # B: claimed by a publisher that died before producing (lease ends at t0 - 50 s).
        leased = [add(-90), add(-90)]
        claimed = store.claim_due(now=t0 - timedelta(seconds=80), lease_seconds=LEASE, limit=100)
        assert sorted(row.event_id for row in claimed) == sorted(leased)
        # C: failed once and rescheduled (due at t0 - 60 s).
        retried = add(-70)
        [row_c] = store.claim_due(now=t0 - timedelta(seconds=65), lease_seconds=LEASE, limit=100)
        assert row_c.event_id == retried
        store.settle(
            now=t0 - timedelta(seconds=65),
            acked=[],
            retries=[RetrySchedule(retried, row_c.attempt_count, 5.0,
                                   OutboxErrorCode.BROKER_UNAVAILABLE)],
        )  # fmt: skip
        # A: written while no publisher ran.
        fresh = [add(-45), add(-45), add(-45)]
    pending = set(leased) | {retried} | set(fresh)
    assert set(_unpublished(database)) == pending

    clock = MovableClock(t0)
    restarted = _publisher(own_engine, clock, redpanda)
    stop = threading.Event()
    errors: list[BaseException] = []

    def run() -> None:
        try:
            run_publisher(
                restarted,
                poll_interval_seconds=0.1,
                stop=stop,
                rng=UpperBound(),
                monotonic=time.monotonic,
            )
        except BaseException as error:
            errors.append(error)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + DRAIN_SECONDS
        while _unpublished(database) and time.monotonic() < deadline:
            time.sleep(0.2)
    finally:
        stop.set()
        thread.join(timeout=60)
    assert not thread.is_alive()
    assert errors == [], errors
    assert _unpublished(database) == [], "the restarted publisher left rows unpublished"

    with database.app() as conn:
        counts = {event_id: event_row(conn, event_id)["attempt_count"] for event_id in pending}
        assert event_row(conn, published)["attempt_count"] == 1
    assert counts == {**dict.fromkeys(fresh, 1), **dict.fromkeys(leased, 2), retried: 2}

    copies = Counter(
        {event_id: len(found) for event_id, found in _copies_on_the_broker(redpanda).items()}
    )
    assert {event_id: copies[event_id] for event_id in pending | {published}} == dict.fromkeys(
        pending | {published}, 1
    )

    # Long after every lease and backoff: nothing is due, published rows are never re-claimed.
    clock.advance(3600)
    assert restarted.publish_batch().claimed == 0
    restarted.close()
    with own_engine.connect() as connection:
        assert undelivered_events(connection, now=clock.now(), stale=timedelta(0)) == []


# ---- the resolution fence (F-112; mutation target) -----------------------------------------------


class _RollBack(Exception):
    pass


@pytest.mark.parametrize("to_status", [ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED])
def test_the_resolution_update_matches_only_a_reconciliation_required_row(
    migrator: psycopg.Connection, engine: sa.Engine, to_status: ExecutionStatus
) -> None:
    """``resolve_reconciliation`` is fenced on ``status = 'RECONCILIATION_REQUIRED'``: on a
    ``PENDING`` execution (still dispatching) it matches no row and returns ``None``. Whatever
    the statement did is rolled back, so the shared database keeps a consistent purchase
    whichever way the code behaves."""
    seeded = Purchase(migrator, datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1))
    # Out of every worker's way (other modules' dispatchers scan all tenants); the trigger
    # allows it: the row stays PENDING and its dispatch state does not move.
    migrator.execute(
        "UPDATE agentpay.execution_attempts SET next_attempt_at = now() + interval '100 years'"
        " WHERE id = %s",
        (seeded.execution_id,),
    )
    before = seeded.execution()
    results: list[object] = []
    succeeded = to_status is ExecutionStatus.SUCCEEDED
    with pytest.raises(_RollBack), SqlExecutionDispatchStore(engine).transaction() as uow:
        results.append(
            uow.execution_attempts.resolve_reconciliation(
                seeded.tenant_id,
                seeded.execution_id,
                now=datetime.now(UTC),
                to_status=to_status,
                failure_code=None if succeeded else FailureCode.MERCHANT_DECLINED,
                simulator_reference="sim-qa-fence" if succeeded else None,
                result_recorded_at=datetime.now(UTC) if succeeded else None,
            )
        )
        raise _RollBack
    assert results == [None]
    assert seeded.execution() == before
    assert seeded.status() == ("EXECUTING", "CLAIMED", "HELD")
