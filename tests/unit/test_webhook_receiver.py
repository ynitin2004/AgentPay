"""The reference receiver over real HTTP, in-thread (ADR-188; API_SPEC §21.7; M8-06d).

Deliveries signed by ``agentpay.events.webhooks`` are posted to ``POST /webhooks``: ``200`` for
``accept`` and ``duplicate``, ``400`` for ``reject``. The admin routes answer only a trusted
(loopback) peer with the admin token.
"""

from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Iterator
from typing import Any
from uuid import UUID, uuid4

import pytest

from agentpay.domain.secret import Secret
from agentpay.events import webhooks
from apps.webhook_receiver.app import (
    DEDUPE_TTL_SECONDS,
    MAX_REQUEST_BODY_BYTES,
    MemoryDedupeStore,
    ReceiverConfig,
    ReceiverConfigurationError,
    ReceiverServer,
    create_server,
    is_loopback_peer,
    load_config,
)

TOKEN = "test-admin-token-0123456789"  # noqa: S105 - a test-only fixture value
CURRENT = "whsec_" + "A" * 43
PREVIOUS = "whsec_" + "B" * 42 + "Q"
NOW = 1_767_000_000


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def body_for(event_id: UUID, event_type: str = "grant.issued") -> bytes:
    return json.dumps(
        {"webhook_schema_version": 1, "event_id": str(event_id), "event_type": event_type},
        separators=(",", ":"),
    ).encode()


def start(
    clock: Clock, peer_is_trusted: Any = is_loopback_peer
) -> tuple[ReceiverServer, threading.Thread]:
    server = create_server(
        ReceiverConfig(bind="127.0.0.1", port=0, admin_token=TOKEN),
        wall_clock=clock,
        dedupe=MemoryDedupeStore(clock=clock),
        peer_is_trusted=peer_is_trusted,
    )
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    return server, thread


@pytest.fixture
def clock() -> Clock:
    return Clock(NOW)


@pytest.fixture
def server(clock: Clock) -> Iterator[ReceiverServer]:
    srv, thread = start(clock)
    yield srv
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=5)


def request(
    srv: ReceiverServer,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    host, port = srv.server_address[:2]
    connection = http.client.HTTPConnection(str(host), int(port), timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        raw = response.read()
        assert response.getheader("Cache-Control") == "no-store"
        return response.status, json.loads(raw) if raw else None
    finally:
        connection.close()


def admin(token: str = TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def install(srv: ReceiverServer, *secrets: str) -> None:
    status, _ = request(
        srv, "PUT", "/secrets", json.dumps({"secrets": list(secrets)}).encode(), admin()
    )
    assert status == 204


def deliver(
    srv: ReceiverServer,
    body: bytes,
    *,
    secrets: list[str],
    event_id: UUID,
    timestamp: int = NOW,
    extra: dict[str, str] | None = None,
) -> tuple[int, Any]:
    signature = webhooks.signature_header([Secret(s) for s in secrets], timestamp, body)
    headers = webhooks.delivery_headers(event_id=event_id, timestamp=timestamp, signature=signature)
    headers.update(extra or {})
    return request(srv, "POST", "/webhooks", body, headers)


# ---- verification over HTTP ----


def test_accept_then_duplicate(server: ReceiverServer) -> None:
    install(server, CURRENT)
    event_id = uuid4()
    body = body_for(event_id)
    assert deliver(server, body, secrets=[CURRENT], event_id=event_id) == (
        200,
        {"result": "accept"},
    )
    # An at-least-once resend: new timestamp and signature, same event ID.
    assert deliver(server, body, secrets=[CURRENT], event_id=event_id, timestamp=NOW + 30) == (
        200,
        {"result": "duplicate"},
    )
    status, listing = request(server, "GET", "/deliveries", headers=admin())
    assert status == 200
    assert listing == {
        "accepted": [{"event_id": str(event_id), "event_type": "grant.issued"}],
        "duplicate_count": 1,
        "rejected_count": 0,
    }


def test_no_secret_installed_rejects(server: ReceiverServer) -> None:
    event_id = uuid4()
    assert deliver(server, body_for(event_id), secrets=[CURRENT], event_id=event_id) == (
        400,
        {"result": "reject"},
    )


def test_tampered_body_rejected_and_not_recorded_for_dedupe(server: ReceiverServer) -> None:
    install(server, CURRENT)
    event_id = uuid4()
    body = body_for(event_id)
    signature = webhooks.signature_header([Secret(CURRENT)], NOW, body)
    headers = webhooks.delivery_headers(event_id=event_id, timestamp=NOW, signature=signature)
    status, _ = request(server, "POST", "/webhooks", body.replace(b"grant", b"grunt"), headers)
    assert status == 400
    # The forged request did not poison the dedupe store: the genuine one is accepted.
    assert request(server, "POST", "/webhooks", body, headers) == (200, {"result": "accept"})


def test_replay_after_the_window_is_rejected(server: ReceiverServer, clock: Clock) -> None:
    install(server, CURRENT)
    event_id = uuid4()
    body = body_for(event_id)
    assert deliver(server, body, secrets=[CURRENT], event_id=event_id)[0] == 200
    clock.now = NOW + 301
    assert deliver(server, body, secrets=[CURRENT], event_id=event_id) == (
        400,
        {"result": "reject"},
    )


def test_replay_with_only_the_id_header_changed_is_rejected(server: ReceiverServer) -> None:
    """M1: the ID header is unsigned. A captured delivery replayed inside the window under a
    fresh header ID must not pass dedupe; the signed body's event_id is what counts."""
    install(server, CURRENT)
    event_id = uuid4()
    body = body_for(event_id)
    signature = webhooks.signature_header([Secret(CURRENT)], NOW, body)
    headers = webhooks.delivery_headers(event_id=event_id, timestamp=NOW, signature=signature)
    assert request(server, "POST", "/webhooks", body, headers) == (200, {"result": "accept"})
    replayed = {**headers, "AgentPay-Webhook-Id": str(uuid4())}
    assert request(server, "POST", "/webhooks", body, replayed) == (400, {"result": "reject"})
    # The same header and body again is a resend, answered 2xx and processed once.
    assert request(server, "POST", "/webhooks", body, headers) == (200, {"result": "duplicate"})
    listing = request(server, "GET", "/deliveries", headers=admin())[1]
    assert listing["accepted"] == [{"event_id": str(event_id), "event_type": "grant.issued"}]
    assert (listing["duplicate_count"], listing["rejected_count"]) == (1, 1)


def test_signed_body_without_a_matching_event_id_is_rejected(server: ReceiverServer) -> None:
    install(server, CURRENT)
    event_id = uuid4()
    for body in (
        body_for(uuid4()),
        json.dumps({"event_type": "grant.issued"}).encode(),
        json.dumps([str(event_id)]).encode(),
        b"not json",
        json.dumps({"event_id": str(event_id).upper()}).encode(),
    ):
        assert deliver(server, body, secrets=[CURRENT], event_id=event_id) == (
            400,
            {"result": "reject"},
        )
    # None of those reached the dedupe store.
    assert deliver(server, body_for(event_id), secrets=[CURRENT], event_id=event_id)[0] == 200


def _signature_with_decoys(decoys: int, valid: str) -> str:
    return ", ".join([f"v1={index:064x}" for index in range(decoys)] + [valid])


def test_up_to_four_v1_candidates_are_checked(server: ReceiverServer) -> None:
    install(server, CURRENT, PREVIOUS)
    event_id = uuid4()
    body = body_for(event_id)
    valid = webhooks.signature_header([Secret(CURRENT)], NOW, body)
    signature = _signature_with_decoys(3, valid)
    headers = webhooks.delivery_headers(event_id=event_id, timestamp=NOW, signature=signature)
    assert request(server, "POST", "/webhooks", body, headers) == (200, {"result": "accept"})


def test_more_than_four_v1_candidates_are_rejected(server: ReceiverServer) -> None:
    """L1: a header with many v1= entries is refused before any comparison work, even when
    one of them is the valid signature."""
    install(server, CURRENT, PREVIOUS)
    event_id = uuid4()
    body = body_for(event_id)
    valid = webhooks.signature_header([Secret(CURRENT)], NOW, body)
    for decoys in (4, 500):
        signature = _signature_with_decoys(decoys, valid)
        headers = webhooks.delivery_headers(event_id=event_id, timestamp=NOW, signature=signature)
        assert request(server, "POST", "/webhooks", body, headers) == (400, {"result": "reject"})
    # Unknown schemes are ignored, not counted.
    headers["AgentPay-Signature"] = ", ".join(["v2=" + "0" * 64] * 10 + [valid])
    assert request(server, "POST", "/webhooks", body, headers) == (200, {"result": "accept"})


def test_many_v1_candidates_cost_no_hmac_work(monkeypatch: pytest.MonkeyPatch) -> None:
    from apps.webhook_receiver import app

    calls = 0
    real_new = app.hmac.new

    def counting_new(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return real_new(*args, **kwargs)

    monkeypatch.setattr(app.hmac, "new", counting_new)
    event_id = uuid4()
    body = body_for(event_id)
    headers = {
        "AgentPay-Webhook-Id": str(event_id),
        "AgentPay-Webhook-Timestamp": str(NOW),
        "AgentPay-Signature": _signature_with_decoys(2_000, "v1=" + "0" * 64),
    }
    outcome = app.verify_delivery([CURRENT, PREVIOUS], headers, body, MemoryDedupeStore(), NOW)
    assert outcome == "reject"
    assert calls == 0
    # Within the cap, one digest per secret, however many candidates are presented.
    headers["AgentPay-Signature"] = ", ".join(f"v1={index:064x}" for index in range(4))
    assert app.verify_delivery([CURRENT, PREVIOUS], headers, body, MemoryDedupeStore(), NOW) == (
        "reject"
    )
    assert calls == 2


def test_rotation_receiver_holding_either_secret_accepts(server: ReceiverServer) -> None:
    install(server, PREVIOUS)
    first = uuid4()
    assert deliver(server, body_for(first), secrets=[CURRENT, PREVIOUS], event_id=first)[0] == 200
    install(server, CURRENT)
    second = uuid4()
    assert deliver(server, body_for(second), secrets=[CURRENT, PREVIOUS], event_id=second)[0] == (
        200
    )
    third = uuid4()
    assert deliver(server, body_for(third), secrets=[PREVIOUS], event_id=third)[0] == 400


def test_duplicate_webhook_headers_are_rejected(server: ReceiverServer) -> None:
    install(server, CURRENT)
    event_id = uuid4()
    body = body_for(event_id)
    signature = webhooks.signature_header([Secret(CURRENT)], NOW, body)
    host, port = server.server_address[:2]
    connection = http.client.HTTPConnection(str(host), int(port), timeout=5)
    try:
        connection.putrequest("POST", "/webhooks")
        connection.putheader("Content-Length", str(len(body)))
        connection.putheader("AgentPay-Webhook-Id", str(event_id))
        connection.putheader("AgentPay-Webhook-Id", str(uuid4()))
        connection.putheader("AgentPay-Webhook-Timestamp", str(NOW))
        connection.putheader("AgentPay-Signature", signature)
        connection.endheaders(body)
        assert connection.getresponse().status == 400
    finally:
        connection.close()


def test_oversized_body_is_refused(server: ReceiverServer) -> None:
    status, document = request(
        server,
        "POST",
        "/webhooks",
        b"x" * (MAX_REQUEST_BODY_BYTES + 1),
        {"Content-Type": "application/json"},
    )
    assert (status, document) == (413, {"error": "payload_too_large"})


def test_chunked_body_is_refused(server: ReceiverServer) -> None:
    host, port = server.server_address[:2]
    connection = http.client.HTTPConnection(str(host), int(port), timeout=5)
    try:
        connection.request(
            "POST", "/webhooks", body=iter([b"{}"]), headers={"Transfer-Encoding": "chunked"}
        )
        assert connection.getresponse().status == 411
    finally:
        connection.close()


@pytest.mark.parametrize(("method", "path"), [("POST", "/other"), ("GET", "/"), ("PUT", "/x")])
def test_unknown_routes(server: ReceiverServer, method: str, path: str) -> None:
    assert request(server, method, path, b"" if method != "GET" else None)[0] == 404


# ---- admin routes ----


@pytest.mark.parametrize("token", ["", "wrong", TOKEN + "x", TOKEN[:-1]])
def test_admin_needs_the_token(server: ReceiverServer, token: str) -> None:
    body = json.dumps({"secrets": [CURRENT]}).encode()
    assert request(server, "PUT", "/secrets", body, admin(token))[0] == 401
    assert request(server, "GET", "/deliveries", headers=admin(token))[0] == 401
    assert request(server, "PUT", "/secrets", body, {})[0] == 401


def test_admin_refuses_an_untrusted_peer(clock: Clock) -> None:
    srv, thread = start(clock, peer_is_trusted=lambda host: False)
    try:
        body = json.dumps({"secrets": [CURRENT]}).encode()
        assert request(srv, "PUT", "/secrets", body, admin())[0] == 403
        assert request(srv, "GET", "/deliveries", headers=admin())[0] == 403
        # The webhook route itself is not an admin route.
        event_id = uuid4()
        assert deliver(srv, body_for(event_id), secrets=[CURRENT], event_id=event_id)[0] == 400
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize(
    "document",
    [
        {"secrets": []},
        {"secrets": [CURRENT, PREVIOUS, "whsec_" + "C" * 43]},
        {"secrets": [CURRENT, CURRENT]},
        {"secrets": ["whsec_short"]},
        {"secrets": [CURRENT], "extra": 1},
        {"secret": CURRENT},
        {"secrets": CURRENT},
        {"secrets": [1]},
        [CURRENT],
    ],
)
def test_put_secrets_validates(server: ReceiverServer, document: Any) -> None:
    status, response = request(server, "PUT", "/secrets", json.dumps(document).encode(), admin())
    assert (status, response) == (422, {"error": "invalid_secrets"})
    assert CURRENT not in json.dumps(response)


def test_put_secrets_refuses_non_json(server: ReceiverServer) -> None:
    assert request(server, "PUT", "/secrets", b"\xff{", admin())[0] == 422


def test_put_secrets_replaces_the_set(server: ReceiverServer) -> None:
    install(server, CURRENT, PREVIOUS)
    install(server, CURRENT)
    event_id = uuid4()
    assert deliver(server, body_for(event_id), secrets=[PREVIOUS], event_id=event_id)[0] == 400


def test_deliveries_never_echo_arbitrary_text(server: ReceiverServer) -> None:
    install(server, CURRENT)
    body = json.dumps({"event_id": "<script>", "event_type": "x" * 200}).encode()
    # The ID header must equal the signed event_id, so both carry the same arbitrary text.
    status = deliver(
        server,
        body,
        secrets=[CURRENT],
        event_id=uuid4(),
        extra={"AgentPay-Webhook-Id": "<script>"},
    )[0]
    assert status == 200
    listing = request(server, "GET", "/deliveries", headers=admin())[1]
    assert listing["accepted"] == [{"event_id": "unknown", "event_type": "unknown"}]


# ---- dedupe store ----


def test_dedupe_store_keeps_ids_for_the_ttl() -> None:
    clock = Clock(0.0)
    store = MemoryDedupeStore(clock=clock)
    assert store.add_if_absent("a", ttl_seconds=DEDUPE_TTL_SECONDS)
    clock.now = DEDUPE_TTL_SECONDS - 1
    assert not store.add_if_absent("a", ttl_seconds=DEDUPE_TTL_SECONDS)
    clock.now = DEDUPE_TTL_SECONDS
    assert store.add_if_absent("a", ttl_seconds=DEDUPE_TTL_SECONDS)
    assert len(store) == 1


def test_dedupe_ttl_is_at_least_24_hours() -> None:
    assert DEDUPE_TTL_SECONDS >= 86_400


# ---- peer check and settings ----


@pytest.mark.parametrize(
    ("host", "trusted"),
    [
        ("127.0.0.1", True),
        ("127.8.9.10", True),
        ("::1", True),
        ("::ffff:127.0.0.1", True),
        ("10.0.0.1", False),
        ("172.18.0.3", False),
        ("::ffff:10.0.0.1", False),
        ("localhost", False),
        ("", False),
    ],
)
def test_is_loopback_peer(host: str, trusted: bool) -> None:
    assert is_loopback_peer(host) is trusted


def test_load_config_defaults_and_values() -> None:
    config = load_config({"WEBHOOK_RECEIVER_ADMIN_TOKEN": TOKEN})
    assert (config.bind, config.port, config.admin_token) == ("127.0.0.1", 8097, TOKEN)
    assert TOKEN not in repr(config)
    config = load_config(
        {
            "WEBHOOK_RECEIVER_ADMIN_TOKEN": TOKEN,
            "WEBHOOK_RECEIVER_BIND": "0.0.0.0",  # noqa: S104 - a parsed value, nothing binds
            "WEBHOOK_RECEIVER_PORT": "9000",
        }
    )
    assert (config.bind, config.port) == ("0.0.0.0", 9000)  # noqa: S104 - compared, not bound


@pytest.mark.parametrize(
    "environ",
    [
        {},
        {"WEBHOOK_RECEIVER_ADMIN_TOKEN": "short"},
        {"WEBHOOK_RECEIVER_ADMIN_TOKEN": " " + TOKEN},
        {"WEBHOOK_RECEIVER_ADMIN_TOKEN": TOKEN + "\n"},
        {"WEBHOOK_RECEIVER_ADMIN_TOKEN": TOKEN, "WEBHOOK_RECEIVER_PORT": "0"},
        {"WEBHOOK_RECEIVER_ADMIN_TOKEN": TOKEN, "WEBHOOK_RECEIVER_PORT": "65536"},
        {"WEBHOOK_RECEIVER_ADMIN_TOKEN": TOKEN, "WEBHOOK_RECEIVER_PORT": "x"},
        {"WEBHOOK_RECEIVER_ADMIN_TOKEN": TOKEN, "WEBHOOK_RECEIVER_BIND": "receiver"},
    ],
)
def test_load_config_refuses(environ: dict[str, str]) -> None:
    with pytest.raises(ReceiverConfigurationError) as caught:
        load_config(environ)
    assert TOKEN not in str(caught.value)
