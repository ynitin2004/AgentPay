from __future__ import annotations

from collections.abc import Callable

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from agentpay.domain.problem_details import ProblemCode, ProblemDetails, problem_type

PROBLEM_JSON = "application/problem+json"
REQUIRED_MEMBERS = {"type", "title", "status", "detail", "code", "correlation_id"}


class _Payload(BaseModel):
    amount_minor: int
    currency: str


def _with_test_routes(app: FastAPI) -> None:
    @app.post("/test/validate")
    async def validate(payload: _Payload) -> dict[str, str]:
        return {"currency": payload.currency}

    @app.get("/test/boom")
    async def boom() -> None:
        raise RuntimeError("database password is hunter2")


def _assert_problem(body: dict[str, object], code: ProblemCode, status: int) -> None:
    assert body.keys() >= REQUIRED_MEMBERS
    assert body["type"] == problem_type(code)
    assert body["code"] == code.value
    assert body["status"] == status
    assert isinstance(body["title"], str) and body["title"]
    assert isinstance(body["detail"], str) and body["detail"]


def test_problem_type_is_a_stable_urn_per_code() -> None:
    assert problem_type(ProblemCode.VALIDATION_ERROR) == "urn:agentpay:problem:validation-error"
    assert problem_type(ProblemCode.INTERNAL_ERROR) == "urn:agentpay:problem:internal-error"


def test_extensions_cannot_override_standard_members() -> None:
    problem = ProblemDetails(
        code=ProblemCode.NOT_FOUND,
        status=404,
        detail="missing",
        extensions={"status": 200, "type": "about:blank", "code": "ok"},
    )

    body = problem.to_dict()

    assert body["status"] == 404
    assert body["type"] == "urn:agentpay:problem:not-found"
    assert body["code"] == "not_found"


def test_unknown_route_is_404_problem(make_client: Callable[..., TestClient]) -> None:
    response = make_client().get("/nope")

    assert response.status_code == 404
    assert response.headers["content-type"] == PROBLEM_JSON
    _assert_problem(response.json(), ProblemCode.NOT_FOUND, 404)


def test_wrong_method_is_405_problem_with_allow_header(
    make_client: Callable[..., TestClient],
) -> None:
    response = make_client().post("/healthz")

    assert response.status_code == 405
    assert response.headers["content-type"] == PROBLEM_JSON
    assert "GET" in response.headers["allow"]
    _assert_problem(response.json(), ProblemCode.METHOD_NOT_ALLOWED, 405)


def test_validation_error_is_422_problem_without_echoing_input(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client(configure=_with_test_routes)

    response = client.post("/test/validate", json={"amount_minor": "sk-live-not-a-number"})

    assert response.status_code == 422
    assert response.headers["content-type"] == PROBLEM_JSON
    body = response.json()
    _assert_problem(body, ProblemCode.VALIDATION_ERROR, 422)
    locations = sorted(tuple(e["location"]) for e in body["errors"])
    assert locations == [("body", "amount_minor"), ("body", "currency")]
    for error in body["errors"]:
        assert set(error) == {"location", "message", "type"}
    assert "sk-live-not-a-number" not in response.text


def test_unhandled_error_is_500_problem_without_internals(
    make_client: Callable[..., TestClient],
) -> None:
    client = make_client(configure=_with_test_routes)

    response = client.get("/test/boom", headers={"X-Correlation-ID": "trace-500"})

    assert response.status_code == 500
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.headers["x-correlation-id"] == "trace-500"
    body = response.json()
    _assert_problem(body, ProblemCode.INTERNAL_ERROR, 500)
    assert body["correlation_id"] == "trace-500"
    for leaked in ("hunter2", "RuntimeError", "Traceback", "boom", ".py"):
        assert leaked not in response.text


def test_problem_body_correlation_id_matches_response_header(
    make_client: Callable[..., TestClient],
) -> None:
    response = make_client().get("/nope")

    assert response.json()["correlation_id"] == response.headers["x-correlation-id"]
