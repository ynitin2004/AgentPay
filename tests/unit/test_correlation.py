from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from agentpay.observability.correlation import accept_or_generate


def test_supplied_correlation_id_is_echoed(make_client: Callable[..., TestClient]) -> None:
    response = make_client().get("/healthz", headers={"X-Correlation-ID": "req-123_abc.def"})

    assert response.headers["x-correlation-id"] == "req-123_abc.def"


def test_missing_correlation_id_is_generated_as_uuid(
    make_client: Callable[..., TestClient],
) -> None:
    response = make_client().get("/healthz")

    uuid.UUID(response.headers["x-correlation-id"])


def test_each_request_without_an_id_gets_a_fresh_one(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client()

    first = client.get("/healthz").headers["x-correlation-id"]
    second = client.get("/healthz").headers["x-correlation-id"]

    assert first != second


@pytest.mark.parametrize(
    "candidate",
    ["", " ", "a" * 129, "has space", "line\nbreak", '{"json":1}', "-leading-dash", "naïve"],
)
def test_unacceptable_correlation_ids_are_replaced(candidate: str) -> None:
    result = accept_or_generate(candidate)

    assert result != candidate
    uuid.UUID(result)


def test_longest_accepted_correlation_id_is_kept() -> None:
    candidate = "a" * 128

    assert accept_or_generate(candidate) == candidate
