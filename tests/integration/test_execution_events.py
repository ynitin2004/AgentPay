"""Execution dispatch on the event path against real Redpanda, PostgreSQL and the merchant
simulator process (task M6-05; ADR-143; DATA_MODEL §20.8; FAILURE_MATRIX F-107, F-108).

Each test seeds one purchase in ``EXECUTING`` with its ``PENDING`` execution exactly as the M5
worker suite does (``test_execution_worker.Purchase``, with other modules' executions parked),
then runs ``apps.worker.main.ExecutionEventLoop`` with the real ``execution-dispatch`` consumer
pieces: ``BrokerConsumer``, ``SqlExecutionInboxStore`` and ``ExecutionRequestedHandler``. The
``execution.requested`` record is produced straight to the topic (the outbox publisher is not
under test here). Each test's consumer has a group of its own, started at the topic's end.

``RecordingDispatcher`` records which path dispatched; with ``poll_enabled = False`` its queue
head dispatch claims nothing, so a settlement can only have come from the event.
"""

from __future__ import annotations

import random
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from prometheus_client import CollectorRegistry

from agentpay.application.consume_event import EventConsumer, MessageSource
from agentpay.application.dispatch_executions import (
    DispatchOutcome,
    DispatchPolicy,
    ExecutionDispatcher,
)
from agentpay.application.handle_execution_requested import ExecutionRequestedHandler
from agentpay.application.repositories import DispatchedExecution
from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.catalogue import Topic
from agentpay.events.envelope import Envelope
from agentpay.execution.backoff import RetryPolicy
from agentpay.execution.outcome import Answer, SentExecution
from agentpay.infrastructure.broker.consumer import BrokerConsumer
from agentpay.infrastructure.broker.dlq import DlqWriter
from agentpay.infrastructure.db.execution_dispatch import (
    SqlExecutionClaimTransaction,
    SqlExecutionDispatchStore,
    SqlExecutionInboxStore,
)
from agentpay.infrastructure.simulator_client import HttpMerchantSimulator
from agentpay.observability.metrics import ConsumerMetrics
from apps.worker.main import (
    BackgroundOpener,
    ExecutionDispatchEvents,
    ExecutionEventLoop,
    open_execution_events,
)

from .broker_support import RedpandaInstance, start_redpanda
from .conftest import PostgresInstance
from .consumer_support import committed_offsets, new_consumer_name, produce_envelope
from .simulator_support import RunningSimulator, free_port, migrate, running_simulator
from .test_execution_worker import (
    AMOUNT,
    LEASE,
    TIMEOUT_SECONDS,
    Counter,
    FakeClock,
    Ids,
    Purchase,
    _park_other_executions,
    assert_m5_reconciled,
    simulator_record,
)

pytestmark = pytest.mark.integration

EXECUTIONS = Topic.EXECUTIONS.value
POLL_SECONDS = 0.5
DEADLINE_SECONDS = 60.0
CONSUMER_EVENTS = "agentpay_consumer_events_total"


# --- shared rig (also used by tests/failure/test_execution_event_crash_points.py) --------------


class RecordingDispatcher(ExecutionDispatcher):
    """The real dispatcher, recording which path dispatched what."""

    poll_enabled: bool = True

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.poll_outcomes: list[DispatchOutcome | None] = []
        self.event_outcomes: list[DispatchOutcome] = []
        self._polling = False

    def dispatch_one(self) -> DispatchOutcome | None:
        # dispatch_one hands its own claim to dispatch_claimed; that call is the poll's.
        self._polling = True
        try:
            outcome = super().dispatch_one() if self.poll_enabled else None
        finally:
            self._polling = False
        self.poll_outcomes.append(outcome)
        return outcome

    def dispatch_claimed(self, claimed: DispatchedExecution) -> DispatchOutcome:
        outcome = super().dispatch_claimed(claimed)
        if not self._polling:
            self.event_outcomes.append(outcome)
        return outcome


class ObservedSimulator:
    """The real simulator client; runs ``before_call`` just before each execution call."""

    def __init__(self, inner: HttpMerchantSimulator, before_call: Callable[[], None]) -> None:
        self._inner = inner
        self._before_call = before_call

    def execute(self, sent: SentExecution) -> Answer:
        self._before_call()
        return self._inner.execute(sent)

    def probe(self) -> Any:
        return self._inner.probe()


@dataclass
class EventRig:
    purchase: Purchase
    clock: FakeClock
    dispatcher: RecordingDispatcher
    handler: ExecutionRequestedHandler
    client: HttpMerchantSimulator
    consumer_name: str
    registry: CollectorRegistry = field(default_factory=CollectorRegistry)
    events: ExecutionDispatchEvents | None = None
    stop: threading.Event = field(default_factory=threading.Event)

    def open_events(
        self,
        redpanda: RedpandaInstance,
        engine: sa.Engine,
        source: Callable[[BrokerConsumer], MessageSource] | None = None,
    ) -> ExecutionDispatchEvents:
        settings = redpanda.settings()
        broker = BrokerConsumer.open(settings, self.consumer_name, [Topic.EXECUTIONS])
        dead_letters = DlqWriter.from_settings(settings)
        consumer: EventConsumer[SqlExecutionClaimTransaction] = EventConsumer(
            consumer_name=self.consumer_name,
            handler=self.handler,
            store=SqlExecutionInboxStore(engine),
            source=source(broker) if source is not None else broker,
            dead_letters=dead_letters,
            metrics=ConsumerMetrics(self.registry, {self.consumer_name: [EXECUTIONS]}),
            clock=self.clock,
            rng=random.Random(7),  # noqa: S311 - backoff jitter, protects nothing
            sleep=lambda _: None,
            max_attempts=3,
        )
        self.events = ExecutionDispatchEvents(
            consumer=consumer, handler=self.handler, broker=broker, dead_letters=dead_letters
        )
        return self.events

    def loop(
        self, events: Callable[[], ExecutionDispatchEvents | None] | None = None
    ) -> ExecutionEventLoop:
        return ExecutionEventLoop(
            self.dispatcher,
            events if events is not None else (lambda: self.events),
            self.stop,
            poll_interval_seconds=POLL_SECONDS,
        )

    def consumed(self, outcome: str) -> float:
        value = self.registry.get_sample_value(
            CONSUMER_EVENTS, {"consumer": self.consumer_name, "outcome": outcome}
        )
        return 0.0 if value is None else value

    def close(self) -> None:
        if self.events is not None:
            self.events.close()
        self.client.close()


def build_rig(
    engine: sa.Engine,
    purchase: Purchase,
    simulator: RunningSimulator,
    consumer_name: str,
    *,
    before_call: Callable[[], None] | None = None,
) -> EventRig:
    clock = FakeClock(purchase.created + timedelta(minutes=1))
    client = HttpMerchantSimulator(simulator.base_url, simulator.service_token, TIMEOUT_SECONDS)
    policy = DispatchPolicy(
        max_attempts=5, lease_seconds=LEASE, retry=RetryPolicy(base_seconds=1.0, max_seconds=60.0)
    )
    dispatcher = RecordingDispatcher(
        store=SqlExecutionDispatchStore(engine),
        simulator=client if before_call is None else ObservedSimulator(client, before_call),
        clock=clock,
        ids=Ids(),
        rng=random.Random(20261224),  # noqa: S311 - seeded jitter source, protects nothing
        policy=policy,
        reconciliation_counter=Counter(),
        new_correlation_id=lambda: f"event-test-{uuid.uuid4()}",
        sleep=lambda _: None,
    )
    # The startup probe, as the loop's first iteration would make it: accepted from here on.
    assert dispatcher.simulator_ready() is True
    handler = ExecutionRequestedHandler(clock=clock, policy=policy)
    return EventRig(purchase, clock, dispatcher, handler, client, consumer_name)


def requested_for(purchase: Purchase, *, event_id: uuid.UUID | None = None) -> Envelope:
    draft = payloads.execution_requested(
        tenant_id=purchase.tenant_id,
        purchase_request_id=purchase.request_id,
        agent_id=purchase.agent_id,
        execution_id=purchase.execution_id,
        grant_id=purchase.grant_id,
        merchant_id=purchase.merchant_id,
        amount=PurchaseAmount(AMOUNT, "INR"),
    )
    return Envelope.from_draft(
        draft,
        event_id=event_id or uuid.uuid4(),
        occurred_at=datetime.now(UTC),
        correlation_id="execution-event-test",
    )


def step_until(loop: ExecutionEventLoop, done: Callable[[], bool], what: str) -> None:
    deadline = time.monotonic() + DEADLINE_SECONDS
    while time.monotonic() < deadline:
        loop.step()
        if done():
            return
    raise AssertionError(f"timed out waiting for {what}")


def inbox_rows(conn: psycopg.Connection, consumer_name: str) -> list[uuid.UUID]:
    rows = conn.execute(
        "SELECT event_id FROM agentpay.consumer_inbox WHERE consumer_name = %s ORDER BY event_id",
        (consumer_name,),
    ).fetchall()
    return [row[0] for row in rows]


def total_committed(redpanda: RedpandaInstance, group: str) -> int:
    return sum(committed_offsets(redpanda, group, EXECUTIONS).values())


# --- fixtures ------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        yield instance


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    from agentpay.infrastructure.db.engine import create_app_engine

    built = create_app_engine(postgres.settings())
    try:
        yield built
    finally:
        built.dispose()


@pytest.fixture(scope="module")
def simulator(
    postgres: PostgresInstance, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[RunningSimulator]:
    migrate(postgres)
    with running_simulator(postgres, tmp_path_factory.mktemp("simulator")) as running:
        yield running


@pytest.fixture
def purchase(migrator: psycopg.Connection) -> Purchase:
    _park_other_executions(migrator)
    return Purchase(migrator, datetime.now(UTC).replace(microsecond=0))


@pytest.fixture
def rig(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator, redpanda: RedpandaInstance
) -> Iterator[EventRig]:
    built = build_rig(engine, purchase, simulator, new_consumer_name(redpanda))
    yield built
    built.close()


# --- tests ---------------------------------------------------------------------------------------


def test_an_event_wakes_the_worker_and_the_execution_settles_once(
    rig: EventRig,
    engine: sa.Engine,
    redpanda: RedpandaInstance,
    simulator: RunningSimulator,
    migrator: psycopg.Connection,
) -> None:
    purchase = rig.purchase
    rig.open_events(redpanda, engine)
    rig.dispatcher.poll_enabled = False  # only the event can dispatch
    committed_before = total_committed(redpanda, rig.consumer_name)
    envelope = requested_for(purchase)
    produce_envelope(redpanda.settings(), envelope)

    step_until(rig.loop(), lambda: purchase.execution()["status"] != "PENDING", "settlement")

    assert rig.dispatcher.event_outcomes == [DispatchOutcome.SETTLED]
    assert set(rig.dispatcher.poll_outcomes) <= {None}
    row = purchase.execution()
    assert (row["status"], row["attempt_count"], row["outcome_uncertain"]) == (
        "SUCCEEDED",
        1,
        False,
    )
    assert row["lease_expires_at"] is None
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    assert purchase.counters() == (0, AMOUNT)
    assert purchase.audit_actions() == ["execution.succeeded"]
    record = simulator_record(simulator, purchase)
    assert record is not None
    assert (record["outcome"], record["effect_count"], record["request_count"]) == (
        "SUCCEEDED",
        1,
        1,
    )
    assert inbox_rows(migrator, rig.consumer_name) == [envelope.event_id]
    assert total_committed(redpanda, rig.consumer_name) == committed_before + 1
    assert rig.consumed("processed") == 1
    assert_m5_reconciled(engine, purchase)


def test_a_duplicate_event_has_one_simulator_effect(
    rig: EventRig,
    engine: sa.Engine,
    redpanda: RedpandaInstance,
    simulator: RunningSimulator,
    migrator: psycopg.Connection,
) -> None:
    purchase = rig.purchase
    rig.open_events(redpanda, engine)
    rig.dispatcher.poll_enabled = False
    envelope = requested_for(purchase)
    produce_envelope(redpanda.settings(), envelope)
    produce_envelope(redpanda.settings(), envelope)

    step_until(rig.loop(), lambda: rig.consumed("duplicate") == 1, "the duplicate")

    assert rig.consumed("processed") == 1
    assert rig.dispatcher.event_outcomes == [DispatchOutcome.SETTLED]
    record = simulator_record(simulator, purchase)
    assert record is not None
    assert (record["effect_count"], record["request_count"]) == (1, 1)
    assert purchase.execution()["attempt_count"] == 1
    assert inbox_rows(migrator, rig.consumer_name) == [envelope.event_id]
    assert_m5_reconciled(engine, purchase)


def test_a_late_or_duplicate_event_claims_nothing(
    rig: EventRig,
    engine: sa.Engine,
    redpanda: RedpandaInstance,
    simulator: RunningSimulator,
    migrator: psycopg.Connection,
) -> None:
    """F-107: the poll settled the execution before its event arrived; the event (and a second
    copy of it) commits an inbox row and changes nothing else."""
    purchase = rig.purchase
    assert rig.dispatcher.dispatch_one() == DispatchOutcome.SETTLED
    settled = purchase.execution()
    rig.open_events(redpanda, engine)
    late = requested_for(purchase)
    produce_envelope(redpanda.settings(), late)
    produce_envelope(redpanda.settings(), late)

    rig.dispatcher.poll_enabled = False
    step_until(rig.loop(), lambda: rig.consumed("duplicate") == 1, "both copies")

    assert rig.consumed("processed") == 1
    assert rig.dispatcher.event_outcomes == []
    assert purchase.execution() == settled
    record = simulator_record(simulator, purchase)
    assert record is not None
    assert (record["effect_count"], record["request_count"]) == (1, 1)
    assert purchase.audit_actions() == ["execution.succeeded"]
    assert inbox_rows(migrator, rig.consumer_name) == [late.event_id]
    assert rig.consumed("dead_lettered") == 0
    assert_m5_reconciled(engine, purchase)


def test_an_event_for_a_leased_or_unknown_execution_claims_nothing(
    rig: EventRig,
    engine: sa.Engine,
    redpanda: RedpandaInstance,
    simulator: RunningSimulator,
    migrator: psycopg.Connection,
) -> None:
    """The poll's TX-A leased the row (its call still to come); events for it, for an execution
    no tenant has, and for this execution under another tenant are all no-ops, never DLQ."""
    purchase = rig.purchase
    store = SqlExecutionDispatchStore(engine)
    with store.transaction() as uow:
        leased = uow.execution_attempts.claim_due(
            rig.clock.now(), lease_seconds=LEASE, max_attempts=5
        )
        uow.commit()
    assert leased is not None and leased.id == purchase.execution_id
    before = purchase.execution()

    rig.open_events(redpanda, engine)
    rig.dispatcher.poll_enabled = False
    for_leased = requested_for(purchase)
    unknown = Envelope.from_draft(
        payloads.execution_requested(
            tenant_id=purchase.tenant_id,
            purchase_request_id=purchase.request_id,
            agent_id=purchase.agent_id,
            execution_id=uuid.uuid4(),
            grant_id=purchase.grant_id,
            merchant_id=purchase.merchant_id,
            amount=PurchaseAmount(AMOUNT, "INR"),
        ),
        event_id=uuid.uuid4(),
        occurred_at=datetime.now(UTC),
        correlation_id="execution-event-test",
    )
    other_tenant = Envelope.from_draft(
        payloads.execution_requested(
            tenant_id=uuid.uuid4(),
            purchase_request_id=purchase.request_id,
            agent_id=purchase.agent_id,
            execution_id=purchase.execution_id,
            grant_id=purchase.grant_id,
            merchant_id=purchase.merchant_id,
            amount=PurchaseAmount(AMOUNT, "INR"),
        ),
        event_id=uuid.uuid4(),
        occurred_at=datetime.now(UTC),
        correlation_id="execution-event-test",
    )
    for envelope in (for_leased, unknown):
        produce_envelope(redpanda.settings(), envelope)
    step_until(rig.loop(), lambda: rig.consumed("processed") == 2, "two events")
    assert purchase.execution() == before

    # Past the lease the row is due again: only the claim's tenant predicate stops this copy.
    rig.clock.advance(LEASE + 1)
    produce_envelope(redpanda.settings(), other_tenant)
    step_until(rig.loop(), lambda: rig.consumed("processed") == 3, "the cross-tenant event")

    assert rig.dispatcher.event_outcomes == []
    assert purchase.execution() == before
    assert simulator_record(simulator, purchase) is None
    assert rig.consumed("dead_lettered") == 0
    assert sorted(inbox_rows(migrator, rig.consumer_name)) == sorted(
        [for_leased.event_id, unknown.event_id, other_tenant.event_id]
    )


def test_dispatch_continues_with_the_broker_down(
    engine: sa.Engine,
    purchase: Purchase,
    simulator: RunningSimulator,
) -> None:
    """F-108, mid-run: the broker stops after the consumer joined; the poll settles the row."""
    with start_redpanda() as own:
        built = build_rig(engine, purchase, simulator, new_consumer_name(own))
        try:
            built.open_events(own, engine)
            loop = built.loop()
            loop.step()  # joined and idle: nothing produced
            own.stop()

            step_until(loop, lambda: purchase.execution()["status"] != "PENDING", "settlement")

            assert built.dispatcher.event_outcomes == []
            assert DispatchOutcome.SETTLED in built.dispatcher.poll_outcomes
            assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
            record = simulator_record(simulator, purchase)
            assert record is not None
            assert (record["effect_count"], record["request_count"]) == (1, 1)
            assert_m5_reconciled(engine, purchase)
        finally:
            built.client.close()
            # The broker is gone: leaving the group would wait for it. The events are dropped.
            built.events = None


def test_dispatch_continues_with_the_broker_down_at_start(
    engine: sa.Engine,
    purchase: Purchase,
    simulator: RunningSimulator,
) -> None:
    """F-108, at start: the consumer cannot open; the loop is the M5 loop meanwhile."""
    nowhere = RedpandaInstance(container=None, bootstrap_servers=f"127.0.0.1:{free_port()}")
    built = build_rig(engine, purchase, simulator, "execution-dispatch-test")
    stop = threading.Event()
    opener = BackgroundOpener(
        lambda: open_execution_events(
            nowhere.settings(),
            DispatchPolicy(
                max_attempts=5,
                lease_seconds=LEASE,
                retry=RetryPolicy(base_seconds=1.0, max_seconds=60.0),
            ),
            engine,
            ConsumerMetrics(CollectorRegistry(), {"execution-dispatch-test": [EXECUTIONS]}),
            stop,
        ),
        stop,
        retry_seconds=30,
        close=lambda events: events.close(),
        failure_log="execution_worker.consumer_unavailable",
    )
    opener.start()
    try:
        step_until(
            built.loop(opener.get),
            lambda: purchase.execution()["status"] != "PENDING",
            "settlement",
        )
        assert opener.get() is None
        assert built.dispatcher.poll_outcomes[-1] == DispatchOutcome.SETTLED
        assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
        assert_m5_reconciled(engine, purchase)
    finally:
        stop.set()
        opener.join(timeout=30)
        opener.close()
        built.close()
