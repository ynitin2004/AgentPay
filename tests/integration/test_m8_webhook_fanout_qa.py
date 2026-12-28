"""Fan-out from committed events to deliveries (task M8-06e; API_SPEC §21.8.1, DATA_MODEL
§22.7 F, ADR-182; W8, W10, W14; FAILURE_MATRIX F-124, F-126(a)).

Black box: a real Redpanda, the topics made by the production ``ensure_topics``, envelopes
produced exactly as the outbox publisher produces them, and the ``webhook-sender`` process
(``python -m apps.worker webhooks``) consuming them. Endpoints are rows written as the app role.
No receiver is needed: fan-out makes each delivery due at once, so endpoint URLs point at a
closed local port (the attempts fail harmlessly as ``connection_failed``) and only the delivery
rows are asserted. The consumer name ``webhook-fanout`` is DATA_MODEL §22.7's.

ASSUMPTION (M8-06c): the sender's fan-out consumer runs whenever the process runs (no
``*_CONSUME_EVENTS`` switch, unlike the execution worker). If a switch is added, set it in
``_sender_with_broker``.
"""

from __future__ import annotations

import json
import socket
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest

pytest.importorskip("apps.worker.webhooks")
pytest.importorskip("agentpay.application.handle_webhook_fanout")

from agentpay.events.catalogue import EventType
from agentpay.events.envelope import Envelope
from agentpay.infrastructure.broker.topics import (
    build_admin_client,
    ensure_topics,
    topic_specs,
)
from tests.integration.broker_support import RedpandaInstance, start_redpanda
from tests.integration.conftest import (
    PostgresInstance,
    _isolated_from_local_configuration,
    app,
    postgres,
)
from tests.integration.consumer_support import produce_envelope
from tests.integration.m8_webhook_qa_support import (
    DATA_MEMBERS,
    EVENT_TYPES,
    WorkerProcess,
    add_endpoint,
    add_tenant,
    cancel_own_leftovers,
    invariant_violations,
    rows,
    running_sender,
    wait_for,
    webhook_schema_present,
)
from tests.unit.test_events import BUILDERS, EXAMPLE_ARGUMENTS

__all__ = ["_isolated_from_local_configuration", "app", "postgres"]

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        settings = instance.settings()
        ensure_topics(build_admin_client(settings), topic_specs(settings))
        yield instance


@pytest.fixture(autouse=True)
def _prepared(app: psycopg.Connection) -> Iterator[None]:
    if not webhook_schema_present(app):
        pytest.skip("M8 webhook revision (M8-06a) is not at head yet")
    app.execute(
        "UPDATE agentpay.webhook_deliveries SET next_attempt_at = now() + interval '1000 days'"
        " WHERE status = 'PENDING' AND next_attempt_at < now() + interval '900 days'"
    )
    yield
    assert invariant_violations(app) == []
    cancel_own_leftovers(app)


@pytest.fixture
def sender(
    postgres: PostgresInstance, redpanda: RedpandaInstance, tmp_path: Path
) -> Iterator[WorkerProcess]:
    with running_sender(
        postgres, tmp_path, AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS=redpanda.bootstrap_servers
    ) as worker:
        yield worker
        assert worker.process.poll() is None, worker.output()


def closed_url() -> str:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{probe.getsockname()[1]}/closed"


def envelope(
    tenant_id: uuid.UUID, event_type: str, occurred_at: datetime | None = None
) -> Envelope:
    kind = EventType(event_type)
    arguments: dict[str, Any] = {
        **EXAMPLE_ARGUMENTS[kind],
        "tenant_id": tenant_id,
        **(
            {"purchase_request_id": uuid.uuid4()}
            if kind is not EventType.POLICY_VERSION_CREATED
            else {}
        ),
    }
    return Envelope.from_draft(
        BUILDERS[kind](**arguments),
        event_id=uuid.uuid4(),
        occurred_at=occurred_at or datetime.now(UTC),
        correlation_id=f"qa-m8-fanout-{uuid.uuid4().hex[:8]}",
    )


def deliveries_of(app: psycopg.Connection, event_id: uuid.UUID) -> list[dict[str, Any]]:
    return rows(app, "SELECT * FROM agentpay.webhook_deliveries WHERE event_id = %s", event_id)


def consumed(app: psycopg.Connection, event_id: uuid.UUID) -> bool:
    found = rows(
        app,
        "SELECT 1 FROM agentpay.consumer_inbox WHERE event_id = %s AND consumer_name = %s",
        event_id,
        "webhook-fanout",
    )
    return bool(found)


def test_w8_an_event_reaches_only_its_own_tenants_subscribed_active_endpoints(
    sender: WorkerProcess, redpanda: RedpandaInstance, app: psycopg.Connection
) -> None:
    tenant_a, tenant_b = add_tenant(app), add_tenant(app)
    a_all = add_endpoint(app, tenant_a, closed_url())
    a_other_type = add_endpoint(app, tenant_a, closed_url(), event_types=["execution.failed"])
    a_late = add_endpoint(
        app, tenant_a, closed_url(), created_at=datetime.now(UTC) + timedelta(minutes=10)
    )
    b_all = add_endpoint(app, tenant_b, closed_url())
    event = envelope(tenant_a, "purchase_request.approved")
    produce_envelope(redpanda.settings(), event)
    wait_for(lambda: consumed(app, event.event_id), 60, "the fan-out to consume the event")
    found = deliveries_of(app, event.event_id)
    assert {d["endpoint_id"] for d in found} == {a_all.endpoint_id}
    assert all(d["tenant_id"] == tenant_a for d in found)
    for unwanted in (a_other_type, a_late, b_all):
        assert unwanted.endpoint_id not in {d["endpoint_id"] for d in found}


def test_w8_an_event_of_another_tenant_creates_nothing_for_mine(
    sender: WorkerProcess, redpanda: RedpandaInstance, app: psycopg.Connection
) -> None:
    mine = add_endpoint(app, add_tenant(app), closed_url())
    event = envelope(add_tenant(app), "execution.succeeded")
    produce_envelope(redpanda.settings(), event)
    wait_for(lambda: consumed(app, event.event_id), 60, "the fan-out to consume the event")
    assert deliveries_of(app, event.event_id) == []
    assert (
        rows(
            app,
            "SELECT 1 FROM agentpay.webhook_deliveries WHERE endpoint_id = %s",
            mine.endpoint_id,
        )
        == []
    )


def test_f124_the_same_event_twice_gives_one_delivery_per_endpoint(
    sender: WorkerProcess, redpanda: RedpandaInstance, app: psycopg.Connection
) -> None:
    tenant = add_tenant(app)
    first, second = add_endpoint(app, tenant, closed_url()), add_endpoint(app, tenant, closed_url())
    event = envelope(tenant, "grant.issued")
    for _ in range(3):
        produce_envelope(redpanda.settings(), event)
    wait_for(lambda: consumed(app, event.event_id), 60, "the fan-out to consume the event")
    time.sleep(2)
    found = deliveries_of(app, event.event_id)
    assert sorted(d["endpoint_id"] for d in found) == sorted(
        [first.endpoint_id, second.endpoint_id]
    )


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_w10_the_stored_body_is_the_whitelist_projection(
    sender: WorkerProcess, redpanda: RedpandaInstance, app: psycopg.Connection, event_type: str
) -> None:
    tenant = add_tenant(app)
    add_endpoint(app, tenant, closed_url())
    event = envelope(tenant, event_type)
    produce_envelope(redpanda.settings(), event)
    (found,) = wait_for(lambda: deliveries_of(app, event.event_id), 60, "the delivery row")
    assert found["event_type"] == event_type
    body = json.loads(found["body"])
    assert body["event_id"] == str(event.event_id)
    assert set(body["data"]) == DATA_MEMBERS[event_type]
    assert str(tenant) not in found["body"]
    assert event.correlation_id not in found["body"]


def test_a_type_outside_the_catalogue_creates_no_delivery(
    sender: WorkerProcess, redpanda: RedpandaInstance, app: psycopg.Connection
) -> None:
    tenant = add_tenant(app)
    add_endpoint(app, tenant, closed_url())
    event = envelope(tenant, "policy.version_created")
    marker = envelope(tenant, "purchase_request.created")
    produce_envelope(redpanda.settings(), event)
    produce_envelope(redpanda.settings(), marker)
    wait_for(lambda: deliveries_of(app, marker.event_id), 60, "the marker event's delivery")
    assert deliveries_of(app, event.event_id) == []


def test_w14_no_delivery_for_a_disabled_endpoint(
    sender: WorkerProcess, redpanda: RedpandaInstance, app: psycopg.Connection
) -> None:
    from tests.integration.m8_webhook_qa_support import disable_like_w_d

    tenant = add_tenant(app)
    disabled = add_endpoint(app, tenant, closed_url())
    disable_like_w_d(app, disabled)
    marker_endpoint = add_endpoint(app, tenant, closed_url())
    event = envelope(tenant, "purchase_request.created")
    produce_envelope(redpanda.settings(), event)
    found = wait_for(lambda: deliveries_of(app, event.event_id), 60, "the delivery row")
    assert [d["endpoint_id"] for d in found] == [marker_endpoint.endpoint_id]


def test_f126a_fan_out_waits_for_a_disable_in_progress_and_then_creates_nothing(
    sender: WorkerProcess, redpanda: RedpandaInstance, postgres: PostgresInstance,
    app: psycopg.Connection,
) -> None:  # fmt: skip
    """W-D holds the endpoint ``FOR UPDATE`` while the event arrives. With ``FOR SHARE`` in
    fan-out step 2 the fan-out waits, re-checks ``status = 'ACTIVE'`` after the disable commits,
    and inserts nothing. Without it, the fan-out reads the old ``ACTIVE`` row and its insert
    lands after the disable: a ``PENDING`` delivery on a ``DISABLED`` endpoint."""
    tenant = add_tenant(app)
    target = add_endpoint(app, tenant, closed_url())
    event = envelope(tenant, "purchase_request.created")
    with postgres.connect_app() as holder, holder.transaction():
        holder.execute(
            "SELECT 1 FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND id = %s FOR UPDATE",
            (tenant, target.endpoint_id),
        )
        produce_envelope(redpanda.settings(), event)
        time.sleep(4)
        assert deliveries_of(app, event.event_id) == []
        holder.execute(
            "UPDATE agentpay.webhook_endpoints SET status = 'DISABLED', disabled_at = now(),"
            " updated_at = now(), secret_ciphertext = NULL, secret_key_id = NULL WHERE id = %s",
            (target.endpoint_id,),
        )
        holder.execute(
            "UPDATE agentpay.webhook_deliveries SET status = 'CANCELLED', next_attempt_at = NULL,"
            " completed_at = now() WHERE tenant_id = %s AND endpoint_id = %s"
            " AND status = 'PENDING'",
            (tenant, target.endpoint_id),
        )
    wait_for(lambda: consumed(app, event.event_id), 60, "the fan-out to finish")
    assert [d for d in deliveries_of(app, event.event_id) if d["status"] == "PENDING"] == []


def test_f125_events_published_while_the_sender_is_down_are_fanned_out_after_restart(
    postgres: PostgresInstance, redpanda: RedpandaInstance, app: psycopg.Connection,
    tmp_path: Path,
) -> None:  # fmt: skip
    """Nothing is lost while the fan-out consumer is away: its committed offset (or, for a
    new group, the start of the topic) still covers the events produced meanwhile."""
    tenant = add_tenant(app)
    target = add_endpoint(app, tenant, closed_url())
    with running_sender(
        postgres, tmp_path, AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS=redpanda.bootstrap_servers
    ) as first:
        warmup = envelope(tenant, "purchase_request.created")
        produce_envelope(redpanda.settings(), warmup)
        wait_for(lambda: deliveries_of(app, warmup.event_id), 60, "the warm-up delivery")
        first.kill()
    missed = [envelope(tenant, t) for t in ("grant.issued", "execution.requested")]
    for event in missed:
        produce_envelope(redpanda.settings(), event)
    time.sleep(2)
    assert all(deliveries_of(app, e.event_id) == [] for e in missed)
    with running_sender(
        postgres, tmp_path, AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS=redpanda.bootstrap_servers
    ):
        for event in missed:
            found = wait_for(lambda e=event: deliveries_of(app, e.event_id), 90, "a delivery")
            assert [d["endpoint_id"] for d in found] == [target.endpoint_id]


def test_f125_a_broker_outage_delays_fan_out_but_loses_nothing(
    sender: WorkerProcess, redpanda: RedpandaInstance, app: psycopg.Connection
) -> None:
    """The broker is paused (same address afterwards) while the sender runs; once it is back,
    events produced after recovery are still fanned out and the process survived."""
    tenant = add_tenant(app)
    target = add_endpoint(app, tenant, closed_url())
    container = redpanda.container.get_wrapped_container()
    container.pause()
    try:
        time.sleep(8)
        assert sender.process.poll() is None, sender.output()
    finally:
        container.unpause()
    event = envelope(tenant, "execution.failed")
    produce_envelope(redpanda.settings(), event)
    found = wait_for(lambda: deliveries_of(app, event.event_id), 120, "fan-out after recovery")
    assert [d["endpoint_id"] for d in found] == [target.endpoint_id]
