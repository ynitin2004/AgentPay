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


PRESENTED = "agp_0193e5a8-7b2c-7d4e-9f10-2a3b4c5d6e7f_" + "S" * 43


@pytest.mark.parametrize(
    "candidate", [PRESENTED, PRESENTED.upper(), "AgP_x", "req-1.agp_", "x" * 120 + "aGP_1"]
)
def test_an_id_containing_agp_in_any_case_is_replaced(candidate: str) -> None:
    """ADR-069 (1): a credential sent as the correlation ID is never echoed."""
    result = accept_or_generate(candidate)

    assert result != candidate
    uuid.UUID(result)


def test_a_credential_sent_as_the_correlation_id_is_not_echoed_or_logged(
    make_client: Callable[..., TestClient], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG")

    response = make_client().get("/healthz", headers={"X-Correlation-ID": PRESENTED})

    uuid.UUID(response.headers["x-correlation-id"])
    assert "S" * 43 not in response.text
    assert "S" * 43 not in str(response.headers)
    assert all("S" * 43 not in record.getMessage() for record in caplog.records)
    assert all("S" * 43 not in str(record.__dict__) for record in caplog.records)
