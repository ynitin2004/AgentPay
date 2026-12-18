"""Policy routes without a database: the history cursor and fail-closed wiring (M2-04b).

The endpoints themselves are exercised over HTTP against PostgreSQL in
tests/integration/test_policy_endpoints.py.
"""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app
from apps.api.pagination import (
    InvalidCursorError,
    decode_policy_version_cursor,
    encode_agent_cursor,
    encode_policy_version_cursor,
)

AGENT = "/v1/agents/8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24"
DOCUMENT = {
    "limits": [
        {
            "currency": "INR",
            "per_transaction_max_minor": 8000000,
            "daily_limit_minor": 15000000,
            "approval_threshold_minor": 2500000,
        }
    ],
    "allowed_merchants": ["merchant-amazon-demo"],
    "base_version": None,
}


async def _reachable() -> None:
    return None


def _raw(payload: object) -> str:
    text = json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


@pytest.mark.parametrize("version", [1, 2, 2**31 - 1])
def test_history_cursor_round_trips(version: int) -> None:
    assert decode_policy_version_cursor(encode_policy_version_cursor(version)) == version


@pytest.mark.parametrize(
    "cursor",
    [
        "",
        "!!!",
        _raw({"v": 1}),
        _raw({"v": 2, "n": 3}),
        _raw({"v": 1, "n": 0}),
        _raw({"v": 1, "n": 2**31}),
        _raw({"v": 1, "n": True}),
        _raw({"v": 1, "n": "3"}),
        _raw({"v": 1, "n": 3, "s": None}),
        _raw([1, 3]),
    ],
)
def test_history_cursor_refuses_malformed_values(cursor: str) -> None:
    with pytest.raises(InvalidCursorError):
        decode_policy_version_cursor(cursor)


def test_an_agent_list_cursor_is_not_a_history_cursor() -> None:
    from datetime import UTC, datetime
    from uuid import uuid4

    with pytest.raises(InvalidCursorError):
        decode_policy_version_cursor(encode_agent_cursor(datetime.now(UTC), uuid4(), None))


def test_an_app_without_policy_wiring_fails_closed() -> None:
    app = create_app(
        Settings(environment="test"), readiness_checks=[ReadinessCheck("postgres", _reachable)]
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        for response in (
            client.put(f"{AGENT}/policies", json=DOCUMENT),
            client.get(f"{AGENT}/policies/current"),
            client.get(f"{AGENT}/policies/versions"),
        ):
            assert response.status_code == 503
            assert response.json()["code"] == "authentication_unavailable"
