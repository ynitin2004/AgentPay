"""Request body size limit (M1-11, API_SPEC §1.3, §1.6; SECURITY T-24).

The limit is checked after the route is known (404/405 win) and before anything reads or
authenticates the body, on the declared ``Content-Length`` and on the bytes actually received.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agentpay.domain.problem_details import ProblemCode, problem_type
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app

DEFAULT_LIMIT = 65_536
PROBLEM_JSON = "application/problem+json"


async def _reachable() -> None:
    return None


def all_reachable() -> list[ReadinessCheck]:
    return [ReadinessCheck("postgres", _reachable)]


class _Calls:
    def __init__(self) -> None:
        self.bodies: list[bytes] = []
        self.dependency_runs = 0


def _refuse_everyone() -> None:
    # Stands in for the M1-05 authentication dependency: anything reaching it is a 401.
    raise HTTPException(status_code=401, detail="unauthenticated")


def _routes(calls: _Calls) -> Callable[[FastAPI], None]:
    def configure(app: FastAPI) -> None:
        @app.post("/test/echo")
        async def echo(request: Request) -> dict[str, int]:
            body = await request.body()
            calls.bodies.append(body)
            return {"length": len(body)}

        def counted_refusal() -> None:
            calls.dependency_runs += 1
            _refuse_everyone()

        @app.post("/test/protected", dependencies=[Depends(counted_refusal)])
        async def protected() -> dict[str, str]:
            return {"status": "unreachable"}

        @app.get("/test/read-only")
        async def read_only() -> dict[str, str]:
            return {"status": "ok"}

    return configure


@pytest.fixture
def calls() -> _Calls:
    return _Calls()


@pytest.fixture
def client(make_client: Callable[..., TestClient], calls: _Calls) -> TestClient:
    return make_client(configure=_routes(calls))


def _assert_payload_too_large(response: Any, max_bytes: int) -> None:
    assert response.status_code == 413
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    body = response.json()
    assert body["code"] == ProblemCode.PAYLOAD_TOO_LARGE.value == "payload_too_large"
    assert body["type"] == problem_type(ProblemCode.PAYLOAD_TOO_LARGE)
    assert body["status"] == 413
    assert body["max_bytes"] == max_bytes
    assert type(body["max_bytes"]) is int
    assert body["correlation_id"] == response.headers["x-correlation-id"]


# --- declared Content-Length -------------------------------------------------------------


def test_a_declared_body_over_the_limit_is_413_and_never_reaches_the_endpoint(
    client: TestClient, calls: _Calls
) -> None:
    response = client.post("/test/echo", content=b"x" * (DEFAULT_LIMIT + 1))

    _assert_payload_too_large(response, DEFAULT_LIMIT)
    assert calls.bodies == []


def test_a_body_of_exactly_the_limit_is_accepted_intact(client: TestClient, calls: _Calls) -> None:
    payload = bytes(range(256)) * (DEFAULT_LIMIT // 256)

    response = client.post("/test/echo", content=payload)

    assert response.status_code == 200
    assert response.json() == {"length": DEFAULT_LIMIT}
    assert calls.bodies == [payload]


def test_the_413_carries_no_part_of_the_body(client: TestClient) -> None:
    marker = b"agp_should-never-be-echoed"
    response = client.post("/test/echo", content=marker * 4000)

    assert response.status_code == 413
    assert marker.decode() not in response.text


# --- order of checks (API_SPEC §1.6) ------------------------------------------------------


def test_an_unknown_route_is_404_even_with_an_oversized_body(client: TestClient) -> None:
    response = client.post("/test/no-such-route", content=b"x" * (DEFAULT_LIMIT + 1))

    assert response.status_code == 404
    assert response.json()["code"] == "not_found"


def test_a_wrong_method_is_405_even_with_an_oversized_body(client: TestClient) -> None:
    response = client.post("/test/read-only", content=b"x" * (DEFAULT_LIMIT + 1))

    assert response.status_code == 405
    assert response.json()["code"] == "method_not_allowed"


def test_the_size_check_runs_before_authentication(client: TestClient, calls: _Calls) -> None:
    oversized = client.post("/test/protected", content=b"x" * (DEFAULT_LIMIT + 1))
    small = client.post("/test/protected", content=b"{}")

    _assert_payload_too_large(oversized, DEFAULT_LIMIT)
    assert small.status_code == 401
    assert calls.dependency_runs == 1


def test_an_undeclared_oversized_body_is_413_before_authentication(
    client: TestClient, calls: _Calls
) -> None:
    def chunks() -> Iterator[bytes]:
        for _ in range(DEFAULT_LIMIT // 1024 + 1):
            yield b"y" * 1024

    response = client.post("/test/protected", content=chunks())

    _assert_payload_too_large(response, DEFAULT_LIMIT)
    assert calls.dependency_runs == 0


# --- bytes received, not bytes declared ---------------------------------------------------


def test_a_chunked_body_over_the_limit_is_413(client: TestClient, calls: _Calls) -> None:
    def chunks() -> Iterator[bytes]:
        for _ in range(65):
            yield b"z" * 1024

    response = client.post("/test/echo", content=chunks())

    _assert_payload_too_large(response, DEFAULT_LIMIT)
    assert calls.bodies == []


def test_a_chunked_body_under_the_limit_reaches_the_endpoint_intact(
    client: TestClient, calls: _Calls
) -> None:
    def chunks() -> Iterator[bytes]:
        for index in range(10):
            yield bytes([index]) * 1000

    response = client.post("/test/echo", content=chunks())

    assert response.status_code == 200
    assert calls.bodies == [b"".join(bytes([i]) * 1000 for i in range(10))]


async def _call_asgi(
    app: FastAPI, path: str, headers: list[tuple[bytes, bytes]], chunks: list[bytes]
) -> tuple[int, dict[bytes, bytes], bytes]:
    """Drive the app directly, so the declared length can disagree with the bytes sent."""
    pending = [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
        for index, chunk in enumerate(chunks)
    ]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        if pending:
            return pending.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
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
    return start["status"], dict(start["headers"]), body


async def test_a_content_length_that_understates_the_body_cannot_bypass_the_limit(
    settings: Settings, calls: _Calls
) -> None:
    app = create_app(settings, readiness_checks=all_reachable())
    _routes(calls)(app)

    status, headers, _ = await _call_asgi(
        app,
        "/test/echo",
        [(b"content-length", b"10"), (b"content-type", b"application/octet-stream")],
        [b"a" * 10, b"b" * DEFAULT_LIMIT],
    )

    assert status == 413
    assert calls.bodies == []
    assert headers[b"content-type"].startswith(PROBLEM_JSON.encode())


async def test_a_malformed_content_length_is_still_bounded_by_the_bytes_received(
    settings: Settings, calls: _Calls
) -> None:
    app = create_app(settings, readiness_checks=all_reachable())
    _routes(calls)(app)

    status, _, _ = await _call_asgi(
        app,
        "/test/echo",
        [(b"content-length", b"not-a-number")],
        [b"c" * (DEFAULT_LIMIT + 1)],
    )

    assert status == 413
    assert calls.bodies == []


async def test_a_content_length_too_long_to_parse_is_413_not_500(
    settings: Settings, calls: _Calls
) -> None:
    # int() refuses more than 4,300 digits; that must not become an unhandled error.
    app = create_app(settings, readiness_checks=all_reachable())
    _routes(calls)(app)

    status, _, _ = await _call_asgi(app, "/test/echo", [(b"content-length", b"9" * 5000)], [b""])

    assert status == 413
    assert calls.bodies == []


async def test_the_413_asks_the_client_to_close_the_connection(
    settings: Settings, calls: _Calls
) -> None:
    # The unread remainder of the body must not be parsed as the next request on the connection.
    app = create_app(settings, readiness_checks=all_reachable())
    _routes(calls)(app)

    status, headers, _ = await _call_asgi(
        app, "/test/echo", [(b"content-length", str(DEFAULT_LIMIT + 1).encode())], [b""]
    )

    assert status == 413
    assert headers[b"connection"] == b"close"


# --- configuration ------------------------------------------------------------------------


def test_the_limit_is_a_setting_and_the_error_reports_the_value_in_force(calls: _Calls) -> None:
    settings = Settings(environment="test", max_request_body_bytes=16)
    app = create_app(settings, readiness_checks=all_reachable())
    _routes(calls)(app)

    with TestClient(app, raise_server_exceptions=False) as client:
        at_limit = client.post("/test/echo", content=b"x" * 16)
        over = client.post("/test/echo", content=b"x" * 17)

    assert at_limit.status_code == 200
    _assert_payload_too_large(over, 16)


def test_the_default_limit_is_64_kib() -> None:
    assert Settings(environment="test").max_request_body_bytes == DEFAULT_LIMIT


@pytest.mark.parametrize("value", [0, -1])
def test_a_limit_below_one_byte_is_refused(value: int) -> None:
    with pytest.raises(ValidationError):
        Settings(environment="test", max_request_body_bytes=value)


def test_the_limit_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTPAY_MAX_REQUEST_BODY_BYTES", "1024")

    assert Settings().max_request_body_bytes == 1024
