"""Oversized request bodies (M1-11, API_SPEC §1.3 and §1.6, SECURITY T-24). QA attack suite.

Two levels:

- ASGI level, driving the application directly, so the declared ``Content-Length`` can lie and
  the number of ``receive()`` calls the limit makes can be counted.
- Wire level, against a real uvicorn server on loopback, so ``Transfer-Encoding: chunked``,
  duplicated headers, a trickled body, and the connection state after a ``413`` are what a
  real client sees, not what the test client chooses to send.
"""

from __future__ import annotations

import contextlib
import gc
import json
import socket
import threading
import time
import tracemalloc
from collections.abc import Callable, Iterator, MutableMapping
from dataclasses import dataclass, field
from typing import Any

import pytest
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request

from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app

LIMIT = 65_536
PROBLEM_JSON = "application/problem+json"
# U+FF10 is FULLWIDTH DIGIT ZERO; built from code points so no ambiguous literal is in the source.
_FULLWIDTH_65537 = "".join(chr(0xFF10 + int(d)) for d in "65537").encode()


# --- application under test -----------------------------------------------------------------


@dataclass
class Calls:
    bodies: list[bytes] = field(default_factory=list)
    authentications: int = 0
    readiness_probes: int = 0


def _build(calls: Calls, max_bytes: int = LIMIT) -> FastAPI:
    async def counted_probe() -> None:
        calls.readiness_probes += 1

    settings = Settings(  # type: ignore[call-arg]
        _env_file=None, environment="test", max_request_body_bytes=max_bytes
    )
    app = create_app(settings, readiness_checks=[ReadinessCheck("postgres", counted_probe)])

    def authenticate() -> None:
        # Stands in for the M1-05 authentication dependency: whatever reaches it is a 401.
        calls.authentications += 1
        raise HTTPException(status_code=401, detail="unauthenticated")

    @app.post("/qa/echo")
    async def echo(request: Request) -> dict[str, int]:
        body = await request.body()
        calls.bodies.append(body)
        return {"length": len(body)}

    @app.post("/qa/protected", dependencies=[Depends(authenticate)])
    async def protected() -> dict[str, str]:
        return {"status": "unreachable"}

    @app.put("/qa/put-only")
    async def put_only(request: Request) -> dict[str, int]:
        body = await request.body()
        calls.bodies.append(body)
        return {"length": len(body)}

    return app


@dataclass
class AsgiResult:
    status: int
    headers: dict[str, str]
    body: bytes
    receives: int


async def _drive(
    app: FastAPI,
    method: str,
    path: str,
    headers: list[tuple[bytes, bytes]],
    chunks: Iterator[bytes] | list[bytes],
) -> AsgiResult:
    """Call the app as a server would, counting how many body messages it pulls."""
    source = iter(chunks)
    pending: bytes | None = next(source, None)
    receives = 0
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        nonlocal pending, receives
        if pending is None:
            return {"type": "http.disconnect"}
        receives += 1
        chunk, pending = pending, next(source, None)
        return {"type": "http.request", "body": chunk, "more_body": pending is not None}

    async def send(message: MutableMapping[str, Any]) -> None:
        sent.append(dict(message))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }
    await app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    decoded = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in start["headers"]}
    return AsgiResult(start["status"], decoded, body, receives)


def _length(n: int) -> list[tuple[bytes, bytes]]:
    return [(b"content-length", str(n).encode())]


# --- the limit itself -------------------------------------------------------------------------


async def test_exactly_the_limit_is_accepted_and_one_byte_more_is_refused() -> None:
    calls = Calls()
    app = _build(calls)

    at = await _drive(app, "POST", "/qa/echo", _length(LIMIT), [b"a" * LIMIT])
    over_declared = await _drive(app, "POST", "/qa/echo", _length(LIMIT + 1), [b"a" * (LIMIT + 1)])
    over_undeclared = await _drive(app, "POST", "/qa/echo", [], [b"a" * LIMIT, b"a"])

    assert at.status == 200
    assert over_declared.status == 413
    assert over_undeclared.status == 413
    assert calls.bodies == [b"a" * LIMIT]


async def test_a_declared_oversize_is_refused_without_reading_any_body() -> None:
    calls = Calls()
    result = await _drive(_build(calls), "POST", "/qa/echo", _length(LIMIT + 1), [b"x"] * 10)

    assert result.status == 413
    assert result.receives == 0
    assert calls.bodies == []


@pytest.mark.parametrize(
    "declared",
    [
        b"18446744073709551616",  # 2**64: past any fixed-width integer
        b"1" + b"0" * 30,
        b"9" * 5000,  # past int()'s 4,300-digit guard
        b"0000000000000065537",  # leading zeros must not hide the size
    ],
)
async def test_an_absurd_declared_length_is_413_without_reading(declared: bytes) -> None:
    calls = Calls()
    result = await _drive(_build(calls), "POST", "/qa/echo", [(b"content-length", declared)], [b""])

    assert result.status == 413
    assert result.receives == 0
    assert calls.bodies == []


@pytest.mark.parametrize(
    "declared",
    # The last value is 65537 in FULLWIDTH digits: str.isdigit() is true for it, int() parses it.
    [b"-1", b"-99999999", b"+65537", b"0x10001", b"1e9", b" ", b"", _FULLWIDTH_65537],
)
async def test_a_malformed_declared_length_falls_back_to_the_bytes_received(
    declared: bytes,
) -> None:
    # Not a plain decimal, so it is trusted neither way: a small body passes, a big one is 413.
    calls = Calls()
    app = _build(calls)
    headers = [(b"content-length", declared)]

    small = await _drive(app, "POST", "/qa/echo", headers, [b"{}"])
    big = await _drive(app, "POST", "/qa/echo", headers, [b"b" * (LIMIT + 1)])

    assert small.status == 200
    assert big.status == 413
    assert calls.bodies == [b"{}"]


@pytest.mark.parametrize(
    "headers",
    [
        [(b"content-length", b"2"), (b"content-length", str(LIMIT + 1).encode())],
        [(b"content-length", str(LIMIT + 1).encode()), (b"content-length", b"2")],
        [(b"content-length", b"2, 70000")],
    ],
    ids=["small-then-large", "large-then-small", "comma-list"],
)
async def test_duplicated_content_length_cannot_carry_an_oversized_body(
    headers: list[tuple[bytes, bytes]],
) -> None:
    calls = Calls()
    result = await _drive(_build(calls), "POST", "/qa/echo", headers, [b"c" * (LIMIT + 1)])

    assert result.status == 413
    assert calls.bodies == []


async def test_an_understated_length_is_refused_on_the_bytes_received() -> None:
    calls = Calls()
    result = await _drive(
        _build(calls), "POST", "/qa/echo", _length(2), [b"{}", b"d" * LIMIT, b"d" * LIMIT]
    )

    assert result.status == 413
    assert calls.bodies == []


async def test_reading_stops_at_the_first_chunk_past_the_limit() -> None:
    # 10 MiB offered in 1 KiB pieces; the limit must stop pulling after 65 KiB, not drain it.
    calls = Calls()
    chunks = (b"e" * 1024 for _ in range(10 * 1024))

    result = await _drive(_build(calls), "POST", "/qa/echo", [], chunks)

    assert result.status == 413
    assert result.receives == LIMIT // 1024 + 1
    assert calls.bodies == []


async def test_many_one_byte_chunks_are_counted() -> None:
    calls = Calls()
    app = _build(calls, max_bytes=256)

    at = await _drive(app, "POST", "/qa/echo", [], [b"f"] * 256)
    over = await _drive(app, "POST", "/qa/echo", [], [b"f"] * 10_000)

    assert at.status == 200
    assert over.status == 413
    assert over.receives == 257
    assert calls.bodies == [b"f" * 256]


async def test_memory_held_for_one_request_is_bounded_by_the_limit() -> None:
    # 16 MiB streamed in 4 KiB chunks. If the body were buffered before the check, the peak
    # would be at least 16 MiB; bounded by the limit it stays near 64 KiB plus overhead.
    calls = Calls()
    app = _build(calls)
    # A fresh object per chunk: a literal like b"g" * 4096 is constant-folded into one shared
    # object, and buffering 4,096 references to it would cost almost nothing to trace.
    chunk_size = 4096
    chunks = (bytes([103]) * chunk_size for _ in range(4096))
    gc.collect()
    tracemalloc.start()
    try:
        result = await _drive(app, "POST", "/qa/echo", [], chunks)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result.status == 413
    assert peak < 1024 * 1024, f"peak traced memory {peak} bytes for a {LIMIT}-byte limit"


# --- order of checks (API_SPEC §1.6) ----------------------------------------------------------


async def test_unknown_route_and_wrong_method_win_over_size_and_read_nothing() -> None:
    calls = Calls()
    app = _build(calls)
    huge = _length(10**9)

    missing = await _drive(app, "POST", "/qa/no-such-route", huge, [b"h"] * 4)
    wrong_method = await _drive(app, "POST", "/qa/put-only", huge, [b"h"] * 4)
    wrong_method_on_readyz = await _drive(app, "DELETE", "/readyz", huge, [b"h"] * 4)

    assert (missing.status, missing.receives) == (404, 0)
    assert (wrong_method.status, wrong_method.receives) == (405, 0)
    assert wrong_method_on_readyz.status == 405
    assert b"not_found" in missing.body
    assert b"method_not_allowed" in wrong_method.body
    assert calls.bodies == []


async def test_an_oversized_body_never_reaches_authentication() -> None:
    calls = Calls()
    app = _build(calls)

    declared = await _drive(app, "POST", "/qa/protected", _length(LIMIT + 1), [b"i"])
    streamed = await _drive(app, "POST", "/qa/protected", [], [b"i" * 4096] * 17)
    small = await _drive(app, "POST", "/qa/protected", _length(2), [b"{}"])

    assert declared.status == 413
    assert streamed.status == 413
    assert small.status == 401
    assert calls.authentications == 1


async def test_a_get_with_an_oversized_body_is_413_and_runs_no_probe() -> None:
    calls = Calls()
    app = _build(calls)

    with_body = await _drive(app, "GET", "/readyz", [], [b"j" * (LIMIT + 1)])
    small_body = await _drive(app, "GET", "/readyz", _length(2), [b"{}"])

    assert with_body.status == 413
    assert small_body.status == 200
    assert calls.readiness_probes == 1


# --- the 413 response -------------------------------------------------------------------------


async def test_the_413_is_problem_json_no_store_close_with_the_correlation_id() -> None:
    calls = Calls()
    supplied = "qa-oversize-0001"
    result = await _drive(
        _build(calls),
        "POST",
        "/qa/echo",
        [*_length(LIMIT + 1), (b"x-correlation-id", supplied.encode())],
        [b""],
    )

    assert result.status == 413
    assert result.headers["content-type"].startswith(PROBLEM_JSON)
    assert result.headers["cache-control"] == "no-store"
    assert result.headers["connection"] == "close"
    body = json.loads(result.body)
    assert body["code"] == "payload_too_large"
    assert body["status"] == 413
    assert body["max_bytes"] == LIMIT
    assert type(body["max_bytes"]) is int
    assert body["correlation_id"] == result.headers["x-correlation-id"]


# --- wire level: a real uvicorn server --------------------------------------------------------


@dataclass
class LiveServer:
    port: int
    calls: Calls


@pytest.fixture(scope="module")
def live() -> Iterator[LiveServer]:
    calls = Calls()
    config = uvicorn.Config(
        _build(calls),
        host="127.0.0.1",
        port=0,
        log_config=None,
        access_log=False,
        lifespan="off",
        http="h11",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("uvicorn did not start")
        time.sleep(0.02)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield LiveServer(port, calls)
    server.should_exit = True
    thread.join(timeout=10)


@pytest.fixture
def calls_reset(live: LiveServer) -> LiveServer:
    live.calls.bodies.clear()
    live.calls.authentications = 0
    live.calls.readiness_probes = 0
    return live


def _connect(live: LiveServer) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", live.port), timeout=10)
    return sock


def _read_until_closed(sock: socket.socket, budget_seconds: float = 10) -> bytes:
    received = b""
    deadline = time.monotonic() + budget_seconds
    while time.monotonic() < deadline:
        try:
            data = sock.recv(65536)
        except (ConnectionResetError, ConnectionAbortedError):
            break
        if not data:
            break
        received += data
    else:
        raise AssertionError("the server kept the connection open")
    return received


def _status_lines(raw: bytes) -> list[bytes]:
    return [line for line in raw.split(b"\r\n") if line.startswith(b"HTTP/1.1 ")]


def _send_quietly(sock: socket.socket, data: bytes) -> None:
    # The server may close as soon as it has refused; a reset on our side is expected.
    with contextlib.suppress(ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        sock.sendall(data)


def test_wire_declared_oversize_is_answered_before_the_body_is_sent(
    calls_reset: LiveServer,
) -> None:
    with _connect(calls_reset) as sock:
        sock.sendall(
            b"POST /qa/protected HTTP/1.1\r\nHost: qa\r\n"
            b"Content-Type: application/json\r\nContent-Length: 1073741824\r\n\r\n"
        )
        raw = _read_until_closed(sock)

    statuses = _status_lines(raw)
    assert len(statuses) == 1
    assert statuses[0].startswith(b"HTTP/1.1 413")
    assert b"payload_too_large" in raw
    assert b"connection: close" in raw.lower()
    assert calls_reset.calls.authentications == 0


def test_wire_chunked_oversize_is_413(calls_reset: LiveServer) -> None:
    # Exactly one byte over the limit, then the client stops and reads, as a client does that
    # watches for an early response. The earlier form kept streaming 4 KiB past the limit, so the
    # server closed with request bytes still unread: the kernel then answers with RST and may
    # discard the queued 413 (no lingering close, RFC 9112 §9.6), which made this test fail about
    # 1 run in 70 on loopback (QA-M4-03-1). The rule under test is unchanged and the boundary is
    # sharper: 16 x 4096 = LIMIT bytes are served (next test), LIMIT + 1 are refused.
    piece = b"k" * 4096
    chunk = f"{len(piece):x}\r\n".encode() + piece + b"\r\n"
    with _connect(calls_reset) as sock:
        sock.sendall(b"POST /qa/echo HTTP/1.1\r\nHost: qa\r\nTransfer-Encoding: chunked\r\n\r\n")
        _send_quietly(sock, chunk * (LIMIT // 4096) + b"1\r\nk\r\n")
        raw = _read_until_closed(sock)

    assert _status_lines(raw)[0].startswith(b"HTTP/1.1 413")
    assert calls_reset.calls.bodies == []


def test_wire_chunked_body_within_the_limit_is_served(calls_reset: LiveServer) -> None:
    piece = b"l" * 4096
    chunk = f"{len(piece):x}\r\n".encode() + piece + b"\r\n"
    with _connect(calls_reset) as sock:
        sock.sendall(
            b"POST /qa/echo HTTP/1.1\r\nHost: qa\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n" + chunk * 16 + b"0\r\n\r\n"
        )
        raw = _read_until_closed(sock)

    assert _status_lines(raw)[0].startswith(b"HTTP/1.1 200")
    assert calls_reset.calls.bodies == [piece * 16]


def test_wire_duplicated_content_length_is_never_served(calls_reset: LiveServer) -> None:
    with _connect(calls_reset) as sock:
        sock.sendall(
            b"POST /qa/echo HTTP/1.1\r\nHost: qa\r\nContent-Length: 2\r\n"
            b"Content-Length: 70000\r\n\r\n{}"
        )
        raw = _read_until_closed(sock)

    status = _status_lines(raw)[0]
    assert status.startswith((b"HTTP/1.1 400", b"HTTP/1.1 413")), status
    assert calls_reset.calls.bodies == []


def test_wire_negative_content_length_is_never_served(calls_reset: LiveServer) -> None:
    with _connect(calls_reset) as sock:
        sock.sendall(b"POST /qa/echo HTTP/1.1\r\nHost: qa\r\nContent-Length: -1\r\n\r\n{}")
        raw = _read_until_closed(sock)

    status = _status_lines(raw)[0]
    assert status.startswith((b"HTTP/1.1 400", b"HTTP/1.1 413")), status
    assert calls_reset.calls.bodies == []


def test_wire_trickled_oversize_is_413_once_the_limit_is_crossed(calls_reset: LiveServer) -> None:
    # The body arrives slowly in small pieces with no declared length; the refusal must come as
    # soon as the limit is crossed, not after the client finishes.
    piece = b"m" * 8192
    chunk = f"{len(piece):x}\r\n".encode() + piece + b"\r\n"
    with _connect(calls_reset) as sock:
        sock.sendall(b"POST /qa/echo HTTP/1.1\r\nHost: qa\r\nTransfer-Encoding: chunked\r\n\r\n")
        for _ in range(LIMIT // len(piece) + 1):
            _send_quietly(sock, chunk)
            time.sleep(0.02)
        # Never send the terminating chunk: the server must answer anyway.
        raw = _read_until_closed(sock)

    assert _status_lines(raw)[0].startswith(b"HTTP/1.1 413")
    assert calls_reset.calls.bodies == []


def test_wire_unread_body_is_not_parsed_as_a_second_request(calls_reset: LiveServer) -> None:
    # The oversized body is itself a stream of valid requests to a protected endpoint. After the
    # 413 the server must close, not read the rest as pipelined requests (smuggling).
    smuggled = b"POST /qa/protected HTTP/1.1\r\nHost: qa\r\nContent-Length: 0\r\n\r\n"
    body = smuggled * (LIMIT // len(smuggled) + 50)
    with _connect(calls_reset) as sock:
        _send_quietly(
            sock,
            b"POST /qa/echo HTTP/1.1\r\nHost: qa\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body,
        )
        raw = _read_until_closed(sock)

    assert len(_status_lines(raw)) == 1
    assert _status_lines(raw)[0].startswith(b"HTTP/1.1 413")
    assert calls_reset.calls.authentications == 0


def test_wire_404_with_an_oversized_body_is_not_parsed_as_further_requests(
    calls_reset: LiveServer,
) -> None:
    # The size limit lets 404 through unread (§1.6); the unread body still must not be
    # interpreted as pipelined requests.
    smuggled = b"POST /qa/protected HTTP/1.1\r\nHost: qa\r\nContent-Length: 0\r\n\r\n"
    body = smuggled * (LIMIT // len(smuggled) + 50)
    with _connect(calls_reset) as sock:
        _send_quietly(
            sock,
            b"POST /qa/no-such-route HTTP/1.1\r\nHost: qa\r\nConnection: close\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body,
        )
        raw = _read_until_closed(sock)

    assert len(_status_lines(raw)) == 1
    assert _status_lines(raw)[0].startswith(b"HTTP/1.1 404")
    assert calls_reset.calls.authentications == 0


def test_wire_keep_alive_survives_a_request_within_the_limit(calls_reset: LiveServer) -> None:
    # The limit must not close or desynchronise a healthy keep-alive connection.
    request: Callable[[bytes], bytes] = lambda b: (  # noqa: E731
        b"POST /qa/echo HTTP/1.1\r\nHost: qa\r\n" + f"Content-Length: {len(b)}\r\n\r\n".encode() + b
    )
    with _connect(calls_reset) as sock:
        sock.sendall(request(b"n" * LIMIT) + request(b"{}"))
        raw = b""
        deadline = time.monotonic() + 10
        while raw.count(b"HTTP/1.1 200") < 2 and time.monotonic() < deadline:
            raw += sock.recv(65536)

    assert raw.count(b"HTTP/1.1 200") == 2
    assert calls_reset.calls.bodies == [b"n" * LIMIT, b"{}"]
