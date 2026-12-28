"""Send-time SSRF and resource bounds of the pinned webhook client (task M8-06e; API_SPEC
§21.8.2, §21.9.4; ADR-187; SECURITY T-28; W5, W6, W11; FAILURE_MATRIX F-119, F-131).
Activates when M8-06c merges ``agentpay.infrastructure.webhook_client``.

Real sockets on 127.0.0.1 count every accepted connection, so "no connection attempted" is
measured, not inferred. The resolver is a stub (W5 says so): it answers a public-looking name
with a private address, or answers differently on a second call (rebinding). Names that only
the stub can resolve (``*.qa-m8.test``) prove that the client connects to the stub's answer
(pinning) rather than asking the system resolver again.
"""

from __future__ import annotations

import time
import uuid

import pytest

pytest.importorskip("agentpay.infrastructure.webhook_client")

from tests.integration.m8_webhook_qa_support import (
    Receiver,
    StubResolver,
    client_send,
    delivery_headers,
    new_secret,
    production_client,
    running_receiver,
    sample_body,
)


def _request() -> tuple[dict[str, str], bytes]:
    event = uuid.uuid4()
    body = sample_body(event).encode()
    return delivery_headers(str(event), body, [new_secret()]), body


@pytest.mark.parametrize("answer", [["127.0.0.1"], ["10.0.0.5"], ["169.254.169.254"], ["::1"]])
def test_w5_private_dns_answer_is_refused_without_connecting(answer: list[str]) -> None:
    with running_receiver() as receiver:
        resolver = StubResolver(answer)
        client = production_client(resolver)
        headers, body = _request()
        outcome = client_send(client, f"https://hooks.qa-m8.test:{receiver.port}/x", headers, body)
        assert outcome.failure == "address_not_allowed"
        assert outcome.status is None
        assert receiver.connections == 0
        assert resolver.calls, "the client must resolve with the injected resolver"


def test_w5_any_private_address_in_the_answer_refuses_the_attempt() -> None:
    with running_receiver() as receiver:
        client = production_client(StubResolver(["8.8.8.8", "127.0.0.1"]))
        headers, body = _request()
        outcome = client_send(client, f"https://hooks.qa-m8.test:{receiver.port}/", headers, body)
        assert outcome.failure == "address_not_allowed"
        assert receiver.connections == 0


def test_w5_resolution_failure_is_dns_failed() -> None:
    client = production_client(StubResolver([]))
    headers, body = _request()
    outcome = client_send(client, "https://nowhere.qa-m8.test/", headers, body)
    assert outcome.failure == "dns_failed"


def test_w5_pinned_connection_uses_the_checked_address_and_the_original_host() -> None:
    """A listed local host resolved by the stub to 127.0.0.1: the request must arrive at our
    socket (so the client connected to the stub's answer, not to a fresh system lookup, which
    cannot resolve ``*.qa-m8.test``) with ``Host`` naming the original host. The resolver is
    asked once per attempt; a second answer (rebinding to 10.0.0.5) is never used."""
    host = "receiver.qa-m8.test"
    with running_receiver() as receiver:
        resolver = StubResolver(["127.0.0.1"], ["10.0.0.5"])
        client = production_client(resolver, frozenset({host}))
        headers, body = _request()
        outcome = client_send(client, f"http://{host}:{receiver.port}/hook", headers, body)
        assert outcome.failure is None, outcome
        assert outcome.status == 200
        assert len(receiver.received) == 1
        assert receiver.received[0].headers.get("Host") in (host, f"{host}:{receiver.port}")
        assert receiver.received[0].body == body
        assert len(resolver.calls) == 1


def test_w6_a_redirect_to_an_internal_target_is_not_followed() -> None:
    host = "receiver.qa-m8.test"
    with running_receiver() as internal, running_receiver() as receiver:
        receiver.default = (302, {"Location": f"http://127.0.0.1:{internal.port}/admin"}, b"", 0)
        client = production_client(StubResolver(["127.0.0.1"]), frozenset({host}))
        headers, body = _request()
        outcome = client_send(client, f"http://{host}:{receiver.port}/hook", headers, body)
        assert outcome.failure == "redirect_not_followed"
        assert outcome.status == 302
        assert len(receiver.received) == 1
        assert internal.connections == 0


@pytest.mark.parametrize("status", [301, 303, 307, 308])
def test_w6_every_redirect_status_is_a_failed_attempt(status: int) -> None:
    host = "receiver.qa-m8.test"
    with running_receiver() as receiver:
        receiver.default = (status, {"Location": "http://169.254.169.254/"}, b"", 0)
        client = production_client(StubResolver(["127.0.0.1"]), frozenset({host}))
        headers, body = _request()
        outcome = client_send(client, f"http://{host}:{receiver.port}/", headers, body)
        assert outcome.failure == "redirect_not_followed"
        assert len(receiver.received) == 1


@pytest.mark.parametrize("status", [400, 404, 500, 503])
def test_non_2xx_is_a_failure_with_the_status(status: int) -> None:
    host = "receiver.qa-m8.test"
    with running_receiver() as receiver:
        receiver.default = (status, {}, b"no", 0)
        client = production_client(StubResolver(["127.0.0.1"]), frozenset({host}))
        headers, body = _request()
        outcome = client_send(client, f"http://{host}:{receiver.port}/", headers, body)
        assert outcome.failure == "non_2xx_response"
        assert outcome.status == status


def test_w12_a_200_body_asking_for_approval_is_just_success() -> None:
    host = "receiver.qa-m8.test"
    with running_receiver() as receiver:
        receiver.default = (200, {"Content-Type": "application/json"}, b'{"approve": true}', 0)
        client = production_client(StubResolver(["127.0.0.1"]), frozenset({host}))
        headers, body = _request()
        outcome = client_send(client, f"http://{host}:{receiver.port}/", headers, body)
        assert outcome.failure is None and outcome.status == 200


def test_w11_a_hanging_receiver_costs_one_attempt_of_at_most_10_seconds() -> None:
    host = "receiver.qa-m8.test"
    with running_receiver() as receiver:
        receiver.default = (200, {}, b"", 14.0)
        client = production_client(StubResolver(["127.0.0.1"]), frozenset({host}))
        headers, body = _request()
        started = time.monotonic()
        outcome = client_send(client, f"http://{host}:{receiver.port}/", headers, body)
        elapsed = time.monotonic() - started
        assert outcome.failure == "timeout"
        assert 9.0 <= elapsed <= 11.5, elapsed
        assert len(receiver.received) == 1


def test_w11_an_oversized_response_is_cut_at_1_kib() -> None:
    """The server offers 64 MiB; the client reads at most 1 KiB and closes. Reading it all
    over loopback would take far longer than the bound asserted and stream everything."""
    host = "receiver.qa-m8.test"
    with running_receiver(Receiver(stream_bytes=64 * 1024 * 1024)) as receiver:
        client = production_client(StubResolver(["127.0.0.1"]), frozenset({host}))
        headers, body = _request()
        started = time.monotonic()
        outcome = client_send(client, f"http://{host}:{receiver.port}/", headers, body)
        assert time.monotonic() - started < 5
        assert outcome.failure is None and outcome.status == 200
        time.sleep(0.5)
        assert receiver.streamed < 64 * 1024 * 1024


def test_no_proxy_is_taken_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    host = "receiver.qa-m8.test"
    with running_receiver() as proxy, running_receiver() as receiver:
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
            monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.port}")
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)
        client = production_client(StubResolver(["127.0.0.1"]), frozenset({host}))
        headers, body = _request()
        outcome = client_send(client, f"http://{host}:{receiver.port}/", headers, body)
        assert outcome.status == 200
        assert proxy.connections == 0
        assert len(receiver.received) == 1


def test_an_unlisted_host_over_http_is_not_sent() -> None:
    """Send time re-applies the local-host exemption exactly: plain http to a name that is not
    listed, resolving to loopback, never connects."""
    with running_receiver() as receiver:
        client = production_client(StubResolver(["127.0.0.1"]), frozenset({"other.qa-m8.test"}))
        headers, body = _request()
        outcome = client_send(client, f"http://hooks.qa-m8.test:{receiver.port}/", headers, body)
        assert outcome.failure is not None
        assert receiver.connections == 0


def test_connection_refused_is_connection_failed() -> None:
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    host = "receiver.qa-m8.test"
    client = production_client(StubResolver(["127.0.0.1"]), frozenset({host}))
    headers, body = _request()
    outcome = client_send(client, f"http://{host}:{port}/", headers, body)
    assert outcome.failure == "connection_failed"
