"""The webhook sender's HTTP client (task M8-06c; API_SPEC §21.8.2, §21.9.4; ADR-187;
FAILURE_MATRIX F-119, F-131).

Real sockets on 127.0.0.1 with a stub resolver; nothing leaves the machine. ``hooks.test`` is a
listed local host (it may resolve to loopback); every other name is held to the ``address`` rule.
A spy network backend records where the client connected, so "no connection was made" and
"connected to the checked address, not the name" are facts the test reads, not assumptions.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections.abc import Iterable, Iterator, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpcore2
import httpx2
import pytest

from agentpay.events.webhook_delivery import MAX_RESPONSE_READ_BYTES, DeliveryFailure
from agentpay.infrastructure.webhook_client import (
    HttpWebhookSender,
    ResolutionFailed,
    _read_capped,
)

LISTED = frozenset({"hooks.test"})
HEADERS = {
    "Content-Type": "application/json",
    "User-Agent": "AgentPay-Webhooks/1",
    "AgentPay-Webhook-Id": "01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a1b",
    "AgentPay-Webhook-Timestamp": "1798450000",
    "AgentPay-Signature": "v1=" + "0" * 64,
}
BODY = b'{"webhook_schema_version":1}'


class StubResolver:
    def __init__(self, answers: dict[str, Sequence[str]] | None = None) -> None:
        self.answers = answers or {}
        self.calls: list[tuple[str, int]] = []

    def resolve(self, host: str, port: int) -> Sequence[str]:
        self.calls.append((host, port))
        if host not in self.answers:
            raise ResolutionFailed("no answer")
        return self.answers[host]


class SpyBackend(httpcore2.NetworkBackend):
    """Records every ``connect_tcp`` host; delegates to the real backend unless ``refuse``."""

    def __init__(self, *, refuse: bool = False) -> None:
        self.hosts: list[str] = []
        self.refuse = refuse
        self._inner = httpcore2.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.NetworkStream:
        self.hosts.append(host)
        if self.refuse:
            raise httpcore2.ConnectError("refused by the spy")
        return self._inner.connect_tcp(host, port, timeout, local_address, socket_options)

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


class Recorder:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        # The TLS test sends a ClientHello to a plain-HTTP handler; its parse error is expected.
        return


def _server(behaviour: str, recorder: Recorder) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            recorder.requests.append(
                {"path": self.path, "headers": dict(self.headers.items()), "body": body}
            )
            if behaviour == "hang":
                time.sleep(3)
                return
            if behaviour == "redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/internal")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if behaviour == "big":
                payload = b"x" * (4 * 1024 * 1024)
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                with contextlib.suppress(OSError):  # the client stops reading at 1 KiB
                    self.wfile.write(payload)
                return
            if behaviour == "trickle":
                self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                self.wfile.flush()
                for _ in range(30):
                    time.sleep(0.1)
                    try:
                        self.wfile.write(b"X")
                        self.wfile.flush()
                    except OSError:
                        return
                return
            status = 500 if behaviour == "error" else 204
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = QuietServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def serve(recorder: Recorder) -> Iterator[Any]:
    servers: list[ThreadingHTTPServer] = []

    def start(behaviour: str = "ok") -> int:
        server = _server(behaviour, recorder)
        servers.append(server)
        return int(server.server_address[1])

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _sender(
    resolver: StubResolver, backend: SpyBackend | None = None, timeout: float = 10
) -> HttpWebhookSender:
    return HttpWebhookSender(
        local_hosts=LISTED,
        resolver=resolver,
        network_backend=backend if backend is not None else SpyBackend(),
        timeout_seconds=timeout,
    )


def test_success_connects_to_checked_address_with_original_host(
    serve: Any, recorder: Recorder
) -> None:
    port = serve("ok")
    backend = SpyBackend()
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    result = _sender(resolver, backend).send(f"http://hooks.test:{port}/in?x=1", BODY, HEADERS)
    assert result.failure is None
    assert result.response_status == 204
    assert backend.hosts == ["127.0.0.1"]  # pinned: the name is never handed to the socket layer
    assert resolver.calls == [("hooks.test", port)]
    [request] = recorder.requests
    assert request["headers"]["Host"] == f"hooks.test:{port}"
    assert request["path"] == "/in?x=1"
    assert request["body"] == BODY
    for name, value in HEADERS.items():
        assert request["headers"][name] == value


@pytest.mark.parametrize(
    "answers",
    [["127.0.0.1"], ["10.0.0.5"], ["93.184.216.34", "10.0.0.5"], ["169.254.169.254"], ["::1"]],
)
def test_private_answer_for_public_name_is_refused_without_connecting(
    answers: list[str],
) -> None:
    backend = SpyBackend(refuse=True)
    resolver = StubResolver({"hooks.example.com": answers})
    result = _sender(resolver, backend).send("https://hooks.example.com/in", BODY, HEADERS)
    assert result.failure is DeliveryFailure.ADDRESS_NOT_ALLOWED
    assert result.response_status is None
    assert backend.hosts == []


def test_unparseable_answer_is_refused_without_connecting() -> None:
    backend = SpyBackend(refuse=True)
    resolver = StubResolver({"hooks.example.com": ["not-an-address"]})
    result = _sender(resolver, backend).send("https://hooks.example.com/", BODY, HEADERS)
    assert result.failure is DeliveryFailure.ADDRESS_NOT_ALLOWED
    assert backend.hosts == []


@pytest.mark.parametrize("answers", [None, []])
def test_resolution_failure_is_dns_failed(answers: list[str] | None) -> None:
    backend = SpyBackend(refuse=True)
    resolver = StubResolver({} if answers is None else {"hooks.example.com": answers})
    result = _sender(resolver, backend).send("https://hooks.example.com/", BODY, HEADERS)
    assert result.failure is DeliveryFailure.DNS_FAILED
    assert backend.hosts == []


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.example.com/",  # http for an unlisted host
        "https://127.0.0.1/",
        "https://[::ffff:127.0.0.1]/",
        "https://localhost/",
        "https://2130706433/",
        "https://user:pw@hooks.example.com/",
        "not a url",
    ],
)
def test_send_time_policy_refuses_before_any_lookup(url: str) -> None:
    backend = SpyBackend(refuse=True)
    resolver = StubResolver({"hooks.example.com": ["93.184.216.34"]})
    result = _sender(resolver, backend).send(url, BODY, HEADERS)
    assert result.failure is DeliveryFailure.ADDRESS_NOT_ALLOWED
    assert resolver.calls == []
    assert backend.hosts == []


def test_public_ip_literal_is_not_resolved_and_is_the_pinned_address() -> None:
    backend = SpyBackend(refuse=True)
    resolver = StubResolver()
    result = _sender(resolver, backend).send("https://93.184.216.34/in", BODY, HEADERS)
    assert result.failure is DeliveryFailure.CONNECTION_FAILED
    assert resolver.calls == []
    assert backend.hosts == ["93.184.216.34"]


def test_redirect_is_not_followed(serve: Any, recorder: Recorder) -> None:
    port = serve("redirect")
    backend = SpyBackend()
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    result = _sender(resolver, backend).send(f"http://hooks.test:{port}/", BODY, HEADERS)
    assert result.failure is DeliveryFailure.REDIRECT_NOT_FOLLOWED
    assert result.response_status == 302
    assert len(recorder.requests) == 1
    assert backend.hosts == ["127.0.0.1"]


def test_non_2xx_keeps_the_status(serve: Any) -> None:
    port = serve("error")
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    result = _sender(resolver).send(f"http://hooks.test:{port}/", BODY, HEADERS)
    assert result.failure is DeliveryFailure.NON_2XX_RESPONSE
    assert result.response_status == 500


def test_hanging_receiver_costs_one_bounded_attempt(serve: Any) -> None:
    port = serve("hang")
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    started = time.monotonic()
    result = _sender(resolver, timeout=0.5).send(f"http://hooks.test:{port}/", BODY, HEADERS)
    elapsed = time.monotonic() - started
    assert result.failure is DeliveryFailure.TIMEOUT
    assert result.response_status is None
    assert elapsed < 1.5


def test_trickling_receiver_is_cut_at_the_total_deadline(serve: Any) -> None:
    # One byte every 0.1 s never trips a per-read timeout; only a total deadline ends it.
    port = serve("trickle")
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    started = time.monotonic()
    result = _sender(resolver, timeout=0.6).send(f"http://hooks.test:{port}/", BODY, HEADERS)
    elapsed = time.monotonic() - started
    assert result.failure is DeliveryFailure.TIMEOUT
    assert elapsed < 1.5


def test_oversized_response_does_not_change_the_outcome(serve: Any) -> None:
    port = serve("big")
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    result = _sender(resolver).send(f"http://hooks.test:{port}/", BODY, HEADERS)
    assert result.failure is None
    assert result.response_status == 200


class CountingStream(httpx2.SyncByteStream):
    def __init__(self, chunks: int, size: int) -> None:
        self.chunks = chunks
        self.size = size
        self.pulled = 0

    def __iter__(self) -> Iterator[bytes]:
        for _ in range(self.chunks):
            self.pulled += self.size
            yield b"y" * self.size


def test_response_read_is_capped_at_one_kib() -> None:
    stream = CountingStream(chunks=256, size=100)
    response = httpx2.Response(200, stream=stream)
    assert _read_capped(response) == MAX_RESPONSE_READ_BYTES
    # The read stops at the cap: it never pulls the remaining 25 KiB.
    assert stream.pulled < MAX_RESPONSE_READ_BYTES + 256


def test_connection_refused_is_connection_failed() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    result = _sender(resolver).send(f"http://hooks.test:{port}/", BODY, HEADERS)
    assert result.failure is DeliveryFailure.CONNECTION_FAILED


def test_tls_handshake_failure_is_tls_failed(serve: Any) -> None:
    # A plain-HTTP server cannot complete a TLS handshake.
    port = serve("ok")
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    result = _sender(resolver).send(f"https://hooks.test:{port}/", BODY, HEADERS)
    assert result.failure is DeliveryFailure.TLS_FAILED


def test_environment_proxy_is_ignored(
    serve: Any, recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    port = serve("ok")
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    resolver = StubResolver({"hooks.test": ["127.0.0.1"]})
    result = _sender(resolver).send(f"http://hooks.test:{port}/", BODY, HEADERS)
    assert result.failure is None
    assert len(recorder.requests) == 1


def test_timeout_above_the_contract_is_refused() -> None:
    with pytest.raises(ValueError, match="at most"):
        HttpWebhookSender(local_hosts=LISTED, timeout_seconds=10.5)
