from __future__ import annotations

import io
import json
import logging
import uuid
from collections.abc import Callable, Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.observability.logging import REDACTED, JsonFormatter, redact

AUTH_VALUE = "Bearer apk_live_9f8e7d6c5b4a"


@pytest.fixture
def log_stream() -> Iterator[io.StringIO]:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    yield stream
    root.removeHandler(handler)
    root.setLevel(previous_level)


def _lines(stream: io.StringIO) -> list[dict[str, object]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


def test_each_request_writes_one_json_line_with_its_correlation_id(
    make_client: Callable[..., TestClient], log_stream: io.StringIO
) -> None:
    make_client().get("/healthz", headers={"X-Correlation-ID": "corr-1"})

    completed = [e for e in _lines(log_stream) if e["message"] == "request.completed"]
    assert len(completed) == 1
    entry = completed[0]
    assert entry["correlation_id"] == "corr-1"
    assert entry["method"] == "GET"
    assert entry["path"] == "/healthz"
    assert entry["status"] == 200
    assert entry["level"] == "INFO"
    assert isinstance(entry["duration_ms"], float)


def test_authorization_header_value_is_never_logged(
    make_client: Callable[..., TestClient], log_stream: io.StringIO
) -> None:
    def add_failing_route(app: FastAPI) -> None:
        @app.get("/test/boom")
        async def boom() -> None:
            raise RuntimeError("unexpected")

    async def refused() -> None:
        raise ConnectionRefusedError

    client = make_client(checks=[ReadinessCheck("postgres", refused)], configure=add_failing_route)
    headers = {"Authorization": AUTH_VALUE, "Proxy-Authorization": AUTH_VALUE}

    for path in ("/healthz", "/readyz", "/nope", "/test/boom"):
        client.get(path, headers=headers)

    output = log_stream.getvalue()
    assert output, "expected log output to inspect"
    assert "apk_live_9f8e7d6c5b4a" not in output


def test_sensitive_extra_fields_are_redacted_at_any_depth(log_stream: io.StringIO) -> None:
    logging.getLogger("agentpay.test").info(
        "outbound",
        extra={
            "headers": {"Authorization": AUTH_VALUE, "Accept": "application/json"},
            "items": [{"x-api-key": "k-123"}, {"client_secret": "s-456"}],
            "password": "p-789",
        },
    )

    entry = _lines(log_stream)[-1]
    assert entry["headers"] == {"Authorization": REDACTED, "Accept": "application/json"}
    assert entry["items"] == [{"x-api-key": REDACTED}, {"client_secret": REDACTED}]
    assert entry["password"] == REDACTED
    for secret in ("apk_live", "k-123", "s-456", "p-789"):
        assert secret not in log_stream.getvalue()


@pytest.mark.parametrize(
    "key",
    [
        "agent_credential",
        "access_token",
        "refresh_token",
        "accessToken",
        "raw_grant",
        "grant",
        "bearer_token",
        "bearer",
        "id_token",
        "jwt",
        "session",
        "session_id",
        "Set-Cookie",
        "apiKey",
        "private_key",
        "signing_key",
        "access_key",
        "encryption_key",
        "db_passwd",
        "pwd",
        "passphrase",
        "hash_pepper",
        "X-Auth",
        "dsn",
        "database_url",
        "connection_string",
    ],
)
def test_keys_matching_a_sensitive_pattern_are_redacted(key: str) -> None:
    assert redact({key: "value-123", "nested": [{key: "value-456"}]}) == {
        key: REDACTED,
        "nested": [{key: REDACTED}],
    }


@pytest.mark.parametrize("key", ["grant_id", "credential_id", "Grant-ID"])
def test_identifier_keys_keep_a_uuid_value(key: str) -> None:
    identifier = uuid.uuid4()

    assert redact({key: identifier}) == {key: identifier}
    assert redact({key: str(identifier)}) == {key: str(identifier)}


@pytest.mark.parametrize(
    "value", ["grt_live_9f8e7d6c5b4a", "", 42, None, {"token": "x"}, "not-a-uuid"]
)
def test_identifier_keys_with_a_non_uuid_value_are_redacted(value: object) -> None:
    assert redact({"grant_id": value}) == {"grant_id": REDACTED}


def test_redact_leaves_ordinary_values_alone() -> None:
    ordinary = {
        "amount_minor": 8000000,
        "currency": "INR",
        "method": "GET",
        "path": "/readyz",
        "status": 200,
        "duration_ms": 1.5,
        "dependency": "postgres",
        "error_type": "TimeoutError",
        "tenant_id": "t-1",
        "idempotency_key_present": True,
    }

    assert redact(ordinary) == ordinary


def test_log_line_outside_a_request_has_no_correlation_id(log_stream: io.StringIO) -> None:
    logging.getLogger("agentpay.test").warning("standalone")

    entry = _lines(log_stream)[-1]
    assert entry["message"] == "standalone"
    assert "correlation_id" not in entry
