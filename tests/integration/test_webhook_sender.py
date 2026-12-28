"""The webhook attempt loop on real PostgreSQL with the reference receiver (task M8-06c;
DATA_MODEL §22.7 S1 to S3, §22.4 fences; API_SPEC §21.8.2, §21.9.4; FAILURE_MATRIX F-117 to F-123,
F-126 (b), F-130, F-131, F-132).

Real sockets on 127.0.0.1: the receiver is M8-06d's ``apps.webhook_receiver`` (its own signature
check and dedupe), reached through the listed local host ``hooks.test``. Time is the world's test
clock, shared with the receiver, so schedules and leases are moved, not slept through. Crashes
are modelled by stopping between the stages: claim without send, send without record.
"""

from __future__ import annotations

import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from prometheus_client import CollectorRegistry

from agentpay.application.deliver_webhooks import (
    AttemptRecord,
    RecordResult,
    WebhookAttemptLoop,
)
from agentpay.events.webhook_delivery import RETRY_DELAYS_SECONDS, DeliveryStatus
from agentpay.infrastructure.db.webhook_delivery_store import SqlWebhookDeliveryStore
from agentpay.observability.metrics import WebhookSenderMetrics

from .webhook_support import (
    LOCAL_HOST,
    StubResolver,
    WebhookWorld,
    receiver_url,
    world,
)

__all__ = ["world"]

pytestmark = pytest.mark.integration

LEASE = 30


def _closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _claim_one(world: WebhookWorld, deliverer: Any, delivery_id: uuid.UUID) -> Any:
    claimed = [row for row in deliverer.claim(20) if row.delivery_id == delivery_id]
    assert len(claimed) == 1, "the due delivery was not claimed"
    return claimed[0]


def test_delivery_succeeds_and_verifies_with_reference_receiver(
    world: WebhookWorld, postgres: Any
) -> None:
    probe = world.receiver()
    endpoint = world.add_endpoint(receiver_url(probe))
    raw = world.secrets_by_endpoint[endpoint].reveal()
    assert isinstance(raw, str)
    probe.state.install_secrets([raw])
    delivery_id = world.add_delivery(endpoint)
    row = world.delivery(delivery_id)

    open_transactions: list[int] = []
    deliverer = world.deliverer()
    inner = deliverer._sender

    class Watching:
        def send(self, url: str, body: bytes, headers: Any) -> Any:
            # No application-role session may be inside a transaction while the request is out.
            with postgres.connect_superuser() as su:
                found = su.execute(
                    "SELECT count(*) FROM pg_stat_activity WHERE usename = 'agentpay_app'"
                    " AND (state LIKE 'idle in transaction%' OR state = 'active')"
                ).fetchone()
            assert found is not None
            open_transactions.append(int(found[0]))
            return inner.send(url, body, headers)

    deliverer._sender = Watching()
    claimed = _claim_one(world, deliverer, delivery_id)
    assert claimed.attempt_count == 1
    assert deliverer.attempt(claimed) is RecordResult.RECORDED
    assert open_transactions == [0]

    after = world.delivery(delivery_id)
    assert after["status"] == "SUCCEEDED"
    assert after["attempt_count"] == 1
    assert after["last_response_status"] == 200
    assert after["last_failure"] is None
    assert after["next_attempt_at"] is None
    assert after["completed_at"] is not None
    snapshot = probe.state.snapshot()
    assert snapshot["accepted"] == [
        {"event_id": str(row["event_id"]), "event_type": "purchase_request.created"}
    ]
    assert snapshot["rejected_count"] == 0
    # Terminal: never claimed again.
    world.clock.advance(3600)
    assert all(r.delivery_id != delivery_id for r in deliverer.claim(20))


def test_rejected_then_accepted_retries_on_schedule_with_identical_body(
    world: WebhookWorld,
) -> None:
    probe = world.receiver()  # no secret installed yet: every delivery is rejected (400)
    endpoint = world.add_endpoint(receiver_url(probe))
    delivery_id = world.add_delivery(endpoint)
    body = world.delivery(delivery_id)["body"]
    deliverer = world.deliverer()

    first = _claim_one(world, deliverer, delivery_id)
    claimed_at = world.clock.now()
    assert deliverer.attempt(first) is RecordResult.RECORDED
    row = world.delivery(delivery_id)
    assert row["status"] == "PENDING"
    assert row["last_failure"] == "non_2xx_response"
    assert row["last_response_status"] == 400
    assert row["next_attempt_at"] == claimed_at + timedelta(seconds=RETRY_DELAYS_SECONDS[0])
    assert probe.state.snapshot()["rejected_count"] == 1

    world.clock.advance(RETRY_DELAYS_SECONDS[0] - 1)
    assert all(r.delivery_id != delivery_id for r in deliverer.claim(20))  # not due yet
    raw = world.secrets_by_endpoint[endpoint].reveal()
    assert isinstance(raw, str)
    probe.state.install_secrets([raw])
    world.clock.advance(1)
    second = _claim_one(world, deliverer, delivery_id)
    assert second.attempt_count == 2
    assert second.body == body
    assert deliverer.attempt(second) is RecordResult.RECORDED
    row = world.delivery(delivery_id)
    assert row["status"] == "SUCCEEDED"
    assert row["attempt_count"] == 2
    assert row["last_failure"] is None


def test_receiver_down_goes_dead_after_eight_attempts(world: WebhookWorld) -> None:
    registry = CollectorRegistry()
    endpoint = world.add_endpoint(f"http://{LOCAL_HOST}:{_closed_port()}/webhooks")
    delivery_id = world.add_delivery(endpoint)
    deliverer = world.deliverer(metrics=WebhookSenderMetrics(registry))
    for attempt in range(1, 9):
        claimed = _claim_one(world, deliverer, delivery_id)
        assert claimed.attempt_count == attempt
        recorded_at = world.clock.now()
        assert deliverer.attempt(claimed) is RecordResult.RECORDED
        row = world.delivery(delivery_id)
        assert row["last_failure"] == "connection_failed"
        assert row["last_response_status"] is None
        if attempt < 8:
            assert row["status"] == "PENDING"
            assert row["next_attempt_at"] == recorded_at + timedelta(
                seconds=RETRY_DELAYS_SECONDS[attempt - 1]
            )
            world.clock.set(row["next_attempt_at"])
    row = world.delivery(delivery_id)
    assert row["status"] == "DEAD"
    assert row["attempt_count"] == 8
    assert row["next_attempt_at"] is None
    assert row["completed_at"] is not None
    world.clock.advance(86_400)
    assert all(r.delivery_id != delivery_id for r in deliverer.claim(20))
    attempts = registry.get_sample_value(
        "agentpay_webhook_attempts_total", {"result": "connection_failed"}
    )
    dead = registry.get_sample_value(
        "agentpay_webhook_deliveries_completed_total", {"status": "DEAD"}
    )
    assert (attempts, dead) == (8.0, 1.0)


def test_crash_after_claim_resends_after_the_lease(world: WebhookWorld) -> None:
    probe = world.receiver()
    endpoint = world.add_endpoint(receiver_url(probe))
    raw = world.secrets_by_endpoint[endpoint].reveal()
    assert isinstance(raw, str)
    probe.state.install_secrets([raw])
    delivery_id = world.add_delivery(endpoint)
    deliverer = world.deliverer()

    _claim_one(world, deliverer, delivery_id)  # the worker "dies" here: nothing sent
    row = world.delivery(delivery_id)
    assert row["status"] == "PENDING"
    assert row["next_attempt_at"] == world.clock.now() + timedelta(seconds=LEASE)
    world.clock.advance(LEASE - 1)
    assert all(r.delivery_id != delivery_id for r in deliverer.claim(20))  # lease still held
    world.clock.advance(1)
    again = _claim_one(world, deliverer, delivery_id)
    assert again.attempt_count == 2
    assert deliverer.attempt(again) is RecordResult.RECORDED
    assert world.delivery(delivery_id)["status"] == "SUCCEEDED"
    assert len(probe.state.snapshot()["accepted"]) == 1


def test_crash_between_send_and_record_resends_once(world: WebhookWorld) -> None:
    probe = world.receiver()
    endpoint = world.add_endpoint(receiver_url(probe))
    raw = world.secrets_by_endpoint[endpoint].reveal()
    assert isinstance(raw, str)
    probe.state.install_secrets([raw])
    delivery_id = world.add_delivery(endpoint)
    deliverer = world.deliverer()

    first = _claim_one(world, deliverer, delivery_id)

    class Forgetful:
        """Sends, then the worker 'dies' before S3: the store never hears of it."""

        def __init__(self, store: Any) -> None:
            self.store = store

        def claim_due(self, **kwargs: Any) -> Any:
            return self.store.claim_due(**kwargs)

        def record_attempt(self, record: AttemptRecord) -> RecordResult:
            raise ConnectionError("database lost before the record")

        def pending_backlog(self, **kwargs: Any) -> Any:
            return self.store.pending_backlog(**kwargs)

    crashing = world.deliverer()
    crashing._store = Forgetful(crashing._store)
    with pytest.raises(ConnectionError):
        crashing.attempt(first)
    assert world.delivery(delivery_id)["status"] == "PENDING"
    assert len(probe.state.snapshot()["accepted"]) == 1

    world.clock.advance(LEASE)
    again = _claim_one(world, deliverer, delivery_id)
    assert deliverer.attempt(again) is RecordResult.RECORDED
    row = world.delivery(delivery_id)
    assert row["status"] == "SUCCEEDED"
    assert row["attempt_count"] == 2
    snapshot = probe.state.snapshot()
    assert len(snapshot["accepted"]) == 1  # processed once
    assert snapshot["duplicate_count"] == 1  # the resend, answered 2xx


def test_crash_on_last_attempt_goes_dead(world: WebhookWorld) -> None:
    endpoint = world.add_endpoint(f"http://{LOCAL_HOST}:{_closed_port()}/webhooks")
    delivery_id = world.add_delivery(endpoint)
    deliverer = world.deliverer()
    for _ in range(7):
        deliverer.attempt(_claim_one(world, deliverer, delivery_id))
        world.clock.set(world.delivery(delivery_id)["next_attempt_at"])
    eighth = _claim_one(world, deliverer, delivery_id)  # dies during the 8th attempt
    assert eighth.attempt_count == 8
    world.clock.advance(LEASE - 1)
    store = SqlWebhookDeliveryStore(world.engine)
    batch = store.claim_due(now=world.clock.now(), lease_seconds=LEASE, limit=20)
    assert all(r.delivery_id != delivery_id for r in batch.claimed)
    assert world.delivery(delivery_id)["status"] == "PENDING"
    world.clock.advance(1)
    batch = store.claim_due(now=world.clock.now(), lease_seconds=LEASE, limit=20)
    assert batch.expired_final_leases >= 1
    assert all(r.delivery_id != delivery_id for r in batch.claimed)
    row = world.delivery(delivery_id)
    assert row["status"] == "DEAD"
    assert row["attempt_count"] == 8  # never a 9th attempt


def test_stale_late_write_is_ignored(world: WebhookWorld) -> None:
    probe = world.receiver()  # no secret yet: the live attempt is rejected and stays PENDING
    endpoint = world.add_endpoint(receiver_url(probe))
    delivery_id = world.add_delivery(endpoint)
    stalled, live = world.deliverer(), world.deliverer()

    stale = _claim_one(world, stalled, delivery_id)
    world.clock.advance(LEASE)  # the stalled worker overruns its lease
    fresh = _claim_one(world, live, delivery_id)
    assert (stale.attempt_count, fresh.attempt_count) == (1, 2)
    assert live.attempt(fresh) is RecordResult.RECORDED
    before = world.delivery(delivery_id)
    assert (before["status"], before["last_failure"]) == ("PENDING", "non_2xx_response")

    # The stalled worker's call now succeeds; its late record must change nothing, or the
    # row would end SUCCEEDED on a superseded claim.
    raw = world.secrets_by_endpoint[endpoint].reveal()
    assert isinstance(raw, str)
    probe.state.install_secrets([raw])
    assert stalled.attempt(stale) is RecordResult.FENCED
    assert world.delivery(delivery_id) == before


def test_concurrent_claims_are_disjoint(world: WebhookWorld) -> None:
    endpoint = world.add_endpoint(f"http://{LOCAL_HOST}:{_closed_port()}/webhooks")
    ids = {world.add_delivery(endpoint) for _ in range(12)}
    store = SqlWebhookDeliveryStore(world.engine)
    barrier = threading.Barrier(2)

    def claim() -> set[uuid.UUID]:
        barrier.wait()
        batch = store.claim_due(now=world.clock.now(), lease_seconds=LEASE, limit=20)
        return {row.delivery_id for row in batch.claimed} & ids

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(claim), pool.submit(claim)
        a, b = first.result(), second.result()
    assert not (a & b)
    assert a | b == ids
    assert all(world.delivery(i)["attempt_count"] == 1 for i in ids)


def test_disabled_mid_send_records_on_cancelled_row(world: WebhookWorld) -> None:
    probe = world.receiver()
    endpoint = world.add_endpoint(receiver_url(probe))
    raw = world.secrets_by_endpoint[endpoint].reveal()
    assert isinstance(raw, str)
    probe.state.install_secrets([raw])
    delivery_id = world.add_delivery(endpoint)
    queued_id = world.add_delivery(endpoint)
    deliverer = world.deliverer()

    claimed = _claim_one(world, deliverer, delivery_id)
    assert world.disable(endpoint) == 2  # the leased row and the queued one
    assert deliverer.attempt(claimed) is RecordResult.RECORDED_ON_CANCELLED
    row = world.delivery(delivery_id)
    assert row["status"] == "CANCELLED"
    assert row["last_response_status"] == 200
    assert row["attempt_count"] == 1
    assert world.delivery(queued_id)["status"] == "CANCELLED"
    pending = world.app.execute(
        "SELECT count(*) FROM agentpay.webhook_deliveries WHERE endpoint_id = %s"
        " AND status = 'PENDING'",
        (endpoint,),
    ).fetchone()
    assert pending == (0,)
    world.clock.advance(3600)
    assert all(r.endpoint_id != endpoint for r in deliverer.claim(20))


def _redirecting_server(seen: list[str]) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            seen.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/internal")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_redirect_is_not_followed(world: WebhookWorld) -> None:
    seen: list[str] = []
    server = _redirecting_server(seen)
    try:
        endpoint = world.add_endpoint(f"http://{LOCAL_HOST}:{server.server_address[1]}/in")
        delivery_id = world.add_delivery(endpoint)
        deliverer = world.deliverer()
        deliverer.attempt(_claim_one(world, deliverer, delivery_id))
    finally:
        server.shutdown()
        server.server_close()
    row = world.delivery(delivery_id)
    assert row["status"] == "PENDING"
    assert row["last_failure"] == "redirect_not_followed"
    assert row["last_response_status"] == 302
    assert seen == ["/in"]


@pytest.mark.parametrize("answer", ["127.0.0.1", "10.0.0.5"])
def test_private_dns_answer_is_refused_without_contacting_anyone(
    world: WebhookWorld, answer: str
) -> None:
    probe = world.receiver()
    port = probe.server_address[1]
    endpoint = world.add_endpoint(f"https://hooks.example.com:{port}/webhooks")
    delivery_id = world.add_delivery(endpoint)
    deliverer = world.deliverer(resolver=StubResolver({"hooks.example.com": [answer]}))
    deliverer.attempt(_claim_one(world, deliverer, delivery_id))
    row = world.delivery(delivery_id)
    assert row["status"] == "PENDING"
    assert row["last_failure"] == "address_not_allowed"
    assert row["last_response_status"] is None
    snapshot = probe.state.snapshot()
    assert (snapshot["accepted"], snapshot["rejected_count"]) == ([], 0)


def test_unknown_key_id_sends_nothing(world: WebhookWorld) -> None:
    probe = world.receiver()
    endpoint = world.add_endpoint(receiver_url(probe), key_id="retired")
    delivery_id = world.add_delivery(endpoint)
    deliverer = world.deliverer()
    deliverer.attempt(_claim_one(world, deliverer, delivery_id))
    row = world.delivery(delivery_id)
    assert row["status"] == "PENDING"
    assert row["last_failure"] == "secret_unavailable"
    snapshot = probe.state.snapshot()
    assert (snapshot["accepted"], snapshot["rejected_count"]) == ([], 0)


def _hanging_server() -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            time.sleep(5)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_hanging_receiver_does_not_delay_another_endpoint(world: WebhookWorld) -> None:
    hanging = _hanging_server()
    probe = world.receiver()
    try:
        slow = world.add_endpoint(f"http://{LOCAL_HOST}:{hanging.server_address[1]}/in")
        fast = world.add_endpoint(receiver_url(probe))
        raw = world.secrets_by_endpoint[fast].reveal()
        assert isinstance(raw, str)
        probe.state.install_secrets([raw])
        slow_id = world.add_delivery(slow)
        fast_id = world.add_delivery(fast)
        stop = threading.Event()
        deliverer = world.deliverer(timeout_seconds=2)
        with ThreadPoolExecutor(max_workers=4) as executor:
            loop = WebhookAttemptLoop(
                deliverer, executor, stop, concurrency=4, poll_interval_seconds=0.05
            )
            started = time.monotonic()
            loop.step()
            while world.delivery(fast_id)["status"] != "SUCCEEDED":
                assert time.monotonic() - started < 1.5, "the fast delivery waited on the slow"
                time.sleep(0.05)
            assert world.delivery(slow_id)["last_failure"] is None  # still in flight
            assert loop.wait_idle(5)
        slow_row = world.delivery(slow_id)
        assert slow_row["last_failure"] == "timeout"
        assert slow_row["status"] == "PENDING"
    finally:
        hanging.shutdown()
        hanging.server_close()


def test_terminal_rows_are_not_touched_by_the_sweep(world: WebhookWorld) -> None:
    endpoint = world.add_endpoint(f"http://{LOCAL_HOST}:{_closed_port()}/webhooks")
    delivery_id = world.add_delivery(endpoint)
    world.disable(endpoint)
    world.clock.advance(86_400)
    SqlWebhookDeliveryStore(world.engine).claim_due(
        now=world.clock.now(), lease_seconds=LEASE, limit=20
    )
    assert world.delivery(delivery_id)["status"] == DeliveryStatus.CANCELLED.value
