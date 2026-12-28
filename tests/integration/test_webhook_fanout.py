"""The ``webhook-fanout`` consumer on real PostgreSQL, and once through real Redpanda (task
M8-06c; ADR-182; DATA_MODEL §22.7 F; API_SPEC §21.8.1; FAILURE_MATRIX F-124, F-126 (a)).

The consumer base's ``process`` runs the inbox insert and the handler in one transaction, as in
production; the broker test publishes the same envelope twice and drains the real consumer.
"""

from __future__ import annotations

import random
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import timedelta

import psycopg
import pytest
from prometheus_client import CollectorRegistry

from agentpay.application.consume_event import ConsumeOutcome, EventConsumer, process
from agentpay.application.handle_webhook_fanout import (
    WEBHOOK_FANOUT_CONSUMER,
    WEBHOOK_FANOUT_TOPICS,
    WebhookFanoutHandler,
)
from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.catalogue import Topic
from agentpay.events.envelope import Envelope
from agentpay.events.webhooks import build_body
from agentpay.infrastructure.broker.consumer import BrokerConsumer
from agentpay.infrastructure.broker.dlq import DlqWriter
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.webhook_delivery_store import SqlWebhookFanoutStore
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.observability.metrics import ConsumerMetrics

from .broker_support import RedpandaInstance, start_redpanda
from .consumer_support import produce_envelope, start_group_at_end
from .webhook_support import (
    WebhookWorld,
    world,
)

__all__ = ["world"]

pytestmark = pytest.mark.integration

URL = "https://hooks.example.com/in/"


def _envelope(world: WebhookWorld, *, tenant_id: uuid.UUID | None = None) -> Envelope:
    draft = payloads.execution_requested(
        tenant_id=tenant_id or world.tenant_id,
        purchase_request_id=uuid.uuid4(),
        agent_id=uuid.uuid4(),
        execution_id=uuid.uuid4(),
        grant_id=uuid.uuid4(),
        merchant_id="merchant-flipkart-demo",
        amount=PurchaseAmount(6_499_900, "INR"),
    )
    return Envelope.from_draft(
        draft,
        event_id=uuid.uuid4(),
        occurred_at=world.clock.now() + timedelta(seconds=1),
        correlation_id="webhook-fanout-test",
    )


def _handler(world: WebhookWorld) -> WebhookFanoutHandler:
    return WebhookFanoutHandler(clock=world.clock, ids=UuidV7Generator())


def _deliveries(world: WebhookWorld, event_id: uuid.UUID) -> list[tuple[uuid.UUID, str, str]]:
    rows = world.app.execute(
        "SELECT endpoint_id, status, body FROM agentpay.webhook_deliveries WHERE event_id = %s"
        " ORDER BY endpoint_id",
        (event_id,),
    ).fetchall()
    return [(row[0], row[1], row[2]) for row in rows]


def _inbox(world: WebhookWorld, event_id: uuid.UUID) -> int:
    row = world.owner.execute(
        "SELECT count(*) FROM agentpay.consumer_inbox WHERE consumer_name = %s AND event_id = %s",
        (WEBHOOK_FANOUT_CONSUMER, event_id),
    ).fetchone()
    assert row is not None
    return int(row[0])


def test_one_delivery_per_subscribed_active_endpoint_of_the_events_tenant(
    world: WebhookWorld,
) -> None:
    subscribed = sorted(world.add_endpoint(f"{URL}{i}") for i in range(2))
    world.add_endpoint(f"{URL}other-type", event_types=["purchase_request.created"])
    disabled = world.add_endpoint(f"{URL}disabled")
    world.disable(disabled)
    later = world.add_endpoint(f"{URL}later", created_at=world.clock.now() + timedelta(seconds=30))
    foreign_tenant = world.add_tenant()
    world.add_endpoint(f"{URL}foreign", tenant_id=foreign_tenant)
    envelope = _envelope(world)
    handler = _handler(world)

    outcome = process(
        envelope,
        WEBHOOK_FANOUT_CONSUMER,
        handler,
        SqlWebhookFanoutStore(world.engine),
        now=world.clock.now(),
    )
    assert outcome is ConsumeOutcome.PROCESSED
    assert handler.take_created() == 2
    rows = _deliveries(world, envelope.event_id)
    assert [row[0] for row in rows] == subscribed
    assert later not in {row[0] for row in rows}
    body = build_body(envelope)
    assert all(row[1] == "PENDING" and row[2] == body for row in rows)
    tenants = world.app.execute(
        "SELECT DISTINCT tenant_id FROM agentpay.webhook_deliveries WHERE event_id = %s",
        (envelope.event_id,),
    ).fetchall()
    assert tenants == [(world.tenant_id,)]


def test_duplicate_event_one_delivery(world: WebhookWorld) -> None:
    endpoint = world.add_endpoint(f"{URL}dup")
    envelope = _envelope(world)
    store = SqlWebhookFanoutStore(world.engine)
    handler = _handler(world)
    first = process(envelope, WEBHOOK_FANOUT_CONSUMER, handler, store, now=world.clock.now())
    assert handler.take_created() == 1
    second = process(envelope, WEBHOOK_FANOUT_CONSUMER, handler, store, now=world.clock.now())
    assert (first, second) == (ConsumeOutcome.PROCESSED, ConsumeOutcome.DUPLICATE)
    assert handler.take_created() == 0
    assert [row[0] for row in _deliveries(world, envelope.event_id)] == [endpoint]


def test_redelivery_after_lost_inbox_row_still_creates_no_second_delivery(
    world: WebhookWorld,
) -> None:
    # A second consumer name (e.g. a DLQ replay under another group) passes the inbox; the
    # unique (endpoint_id, event_id) still holds (WH-5).
    endpoint = world.add_endpoint(f"{URL}unique")
    envelope = _envelope(world)
    store = SqlWebhookFanoutStore(world.engine)
    handler = _handler(world)
    process(envelope, WEBHOOK_FANOUT_CONSUMER, handler, store, now=world.clock.now())
    handler.take_created()
    outcome = process(envelope, "webhook-fanout-replay", handler, store, now=world.clock.now())
    assert outcome is ConsumeOutcome.PROCESSED
    assert handler.take_created() == 0
    assert [row[0] for row in _deliveries(world, envelope.event_id)] == [endpoint]


def test_no_endpoints_still_commits_the_inbox_row(world: WebhookWorld) -> None:
    envelope = _envelope(world)
    handler = _handler(world)
    outcome = process(
        envelope,
        WEBHOOK_FANOUT_CONSUMER,
        handler,
        SqlWebhookFanoutStore(world.engine),
        now=world.clock.now(),
    )
    assert outcome is ConsumeOutcome.PROCESSED
    assert handler.take_created() == 0
    assert _inbox(world, envelope.event_id) == 1
    assert _deliveries(world, envelope.event_id) == []


def test_disable_committing_first_prevents_the_delivery(world: WebhookWorld) -> None:
    """F-126 (a): the disable holds the endpoint ``FOR UPDATE``; the fan-out's ``FOR SHARE`` waits
    for it and then re-checks ``status = 'ACTIVE'``, so no row is created for a disabled
    endpoint. Without ``FOR SHARE`` the fan-out would read the old row and insert one."""
    endpoint = world.add_endpoint(f"{URL}race")
    envelope = _envelope(world)
    results: list[ConsumeOutcome] = []
    started = threading.Event()

    with psycopg.connect(
        host=world.postgres.host,
        port=world.postgres.port,
        dbname="agentpay",
        user="agentpay_app",
        password=world.postgres.app_password,
    ) as disabling:
        now = world.clock.now()
        disabling.execute(
            "SELECT id FROM agentpay.webhook_endpoints WHERE id = %s FOR UPDATE", (endpoint,)
        )
        disabling.execute(
            "UPDATE agentpay.webhook_endpoints SET status = 'DISABLED', disabled_at = %s,"
            " updated_at = %s, secret_ciphertext = NULL, secret_key_id = NULL WHERE id = %s",
            (now, now, endpoint),
        )

        def fan_out() -> None:
            started.set()
            results.append(
                process(
                    envelope,
                    WEBHOOK_FANOUT_CONSUMER,
                    _handler(world),
                    SqlWebhookFanoutStore(world.engine),
                    now=world.clock.now(),
                )
            )

        worker = threading.Thread(target=fan_out)
        worker.start()
        started.wait(5)
        time.sleep(0.5)
        assert worker.is_alive(), "the fan-out did not wait for the endpoint lock"
        disabling.commit()
    worker.join(10)
    assert results == [ConsumeOutcome.PROCESSED]
    assert _deliveries(world, envelope.event_id) == []


def test_fan_out_committing_first_leaves_a_row_the_disable_cancels(world: WebhookWorld) -> None:
    endpoint = world.add_endpoint(f"{URL}race-2")
    envelope = _envelope(world)
    process(
        envelope,
        WEBHOOK_FANOUT_CONSUMER,
        _handler(world),
        SqlWebhookFanoutStore(world.engine),
        now=world.clock.now(),
    )
    assert world.disable(endpoint) == 1
    assert [row[1] for row in _deliveries(world, envelope.event_id)] == ["CANCELLED"]


# ---- through the broker (F-124) ----


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        yield instance


def test_same_event_twice_through_the_broker_makes_one_delivery(
    world: WebhookWorld, redpanda: RedpandaInstance
) -> None:
    endpoint = world.add_endpoint(f"{URL}broker")
    settings = redpanda.settings()
    group = f"{WEBHOOK_FANOUT_CONSUMER}-{uuid.uuid4().hex[:8]}"
    for topic in WEBHOOK_FANOUT_TOPICS:
        start_group_at_end(redpanda, group, topic.value)
    envelope = _envelope(world)
    assert envelope.event_type.value == "execution.requested"
    produce_envelope(settings, envelope)
    produce_envelope(settings, envelope)

    broker = BrokerConsumer.open(settings, group, WEBHOOK_FANOUT_TOPICS)
    registry = CollectorRegistry()
    handler = _handler(world)
    consumer = EventConsumer(
        consumer_name=WEBHOOK_FANOUT_CONSUMER,
        handler=handler,
        store=SqlWebhookFanoutStore(world.engine),
        source=broker,
        dead_letters=DlqWriter.from_settings(settings),
        metrics=ConsumerMetrics(registry, {WEBHOOK_FANOUT_CONSUMER: [Topic.EXECUTIONS.value]}),
        clock=SystemClock(),
        rng=random.Random(7),  # noqa: S311 -- backoff jitter, not a secret
        sleep=time.sleep,
        max_attempts=3,
    )
    outcomes: list[ConsumeOutcome] = []
    deadline = time.monotonic() + 60
    try:
        while len(outcomes) < 2 and time.monotonic() < deadline:
            outcome = consumer.poll_once(0.5)
            if outcome is not None:
                outcomes.append(outcome)
    finally:
        broker.close()
    assert sorted(outcomes) == sorted([ConsumeOutcome.PROCESSED, ConsumeOutcome.DUPLICATE])
    assert [row[0] for row in _deliveries(world, envelope.event_id)] == [endpoint]
