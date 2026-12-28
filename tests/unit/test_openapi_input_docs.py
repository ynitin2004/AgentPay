"""The OpenAPI document declares the input routes read themselves (``apps.api.openapi_docs``),
so the console's typed client (M7-03) can type it, and the declarations change nothing at
runtime: FastAPI still parses no query, header or body of these routes."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app
from apps.api.openapi_docs import json_request_body
from apps.api.routers import agents, approvals, audit_events, policies, purchase_requests
from apps.api.schemas import RotateCredentialRequest

PURCHASE = "/v1/purchase-requests/{request_id}"


async def _reachable() -> None:
    return None


def _app() -> Any:
    settings = Settings(_env_file=None, environment="test")  # type: ignore[call-arg]
    return create_app(settings, readiness_checks=[ReadinessCheck("postgres", _reachable)])


@pytest.fixture(scope="module")
def document() -> dict[str, Any]:
    openapi: dict[str, Any] = _app().openapi()
    return openapi


def _operation(document: dict[str, Any], method: str, path: str) -> dict[str, Any]:
    operation: dict[str, Any] = document["paths"][path][method]
    return operation


def _parameters(operation: dict[str, Any], where: str) -> dict[str, dict[str, Any]]:
    return {p["name"]: p for p in operation.get("parameters", []) if p["in"] == where}


def _body_schema(operation: dict[str, Any]) -> dict[str, Any]:
    schema: dict[str, Any] = operation["requestBody"]["content"]["application/json"]["schema"]
    return schema


@pytest.mark.parametrize(
    ("path", "accepted"),
    [
        ("/v1/approvals", approvals._QUERY),
        ("/v1/purchase-requests", purchase_requests._LIST_QUERY),
        ("/v1/agents", agents._LIST_QUERY),
        ("/v1/agents/{agent_id}/policies/versions", policies._LIST_QUERY),
        ("/v1/audit-events", audit_events._QUERY),
    ],
)
def test_list_routes_declare_exactly_the_query_parameters_they_accept(
    document: dict[str, Any], path: str, accepted: frozenset[str]
) -> None:
    query = _parameters(_operation(document, "get", path), "query")
    assert set(query) == accepted
    assert not any(parameter["required"] for parameter in query.values())
    limit = query["limit"]["schema"]
    assert (limit["type"], limit["minimum"], limit["maximum"], limit["default"]) == (
        "integer",
        1,
        100,
        50,
    )
    assert query["cursor"]["schema"] == {"type": "string"}


def test_list_filters_carry_their_values(document: dict[str, Any]) -> None:
    purchases = _parameters(_operation(document, "get", "/v1/purchase-requests"), "query")
    assert purchases["decision"]["schema"]["enum"] == [
        "AUTHORIZE",
        "REQUIRE_HUMAN_APPROVAL",
        "DENY",
    ]
    assert "PENDING_APPROVAL" in purchases["status"]["schema"]["enum"]
    assert purchases["agent_id"]["schema"] == {"type": "string", "format": "uuid"}
    queue = _parameters(_operation(document, "get", "/v1/approvals"), "query")
    assert queue["agent_id"]["schema"] == {"type": "string", "format": "uuid"}
    agent_list = _parameters(_operation(document, "get", "/v1/agents"), "query")
    assert agent_list["status"]["schema"]["enum"] == ["ACTIVE", "SUSPENDED", "REVOKED"]
    audit = _parameters(_operation(document, "get", "/v1/audit-events"), "query")
    assert "purchase_request" in audit["resource_type"]["schema"]["enum"]
    assert audit["occurred_from"]["schema"] == {"type": "string", "format": "date-time"}
    assert audit["occurred_before"]["schema"] == {"type": "string", "format": "date-time"}
    assert audit["action"]["schema"] == {"type": "string", "maxLength": 64}


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("post", "/v1/purchase-requests"),
        ("post", f"{PURCHASE}/approve"),
        ("post", f"{PURCHASE}/deny"),
        ("post", "/v1/authorizations/{grant_id}/execute"),
    ],
)
def test_keyed_routes_require_the_idempotency_key_header(
    document: dict[str, Any], method: str, path: str
) -> None:
    operation = _operation(document, method, path)
    header = _parameters(operation, "header")["Idempotency-Key"]
    assert header["required"] is True
    assert header["schema"]["pattern"] == "^[A-Za-z0-9._:-]{1,128}$"
    # The path parameter FastAPI declares is still there beside it.
    if "{" in path:
        assert len(_parameters(operation, "path")) == 1


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/v1/approvals"),
        ("get", "/v1/purchase-requests"),
        ("get", PURCHASE),
        ("get", "/v1/agents/{agent_id}/policies/current"),
        ("post", "/v1/agents"),
        ("put", "/v1/agents/{agent_id}/policies"),
        ("post", "/v1/tenants"),
        ("post", "/v1/purchase-requests/{request_id}/authorization"),
    ],
)
def test_unkeyed_routes_declare_no_idempotency_key(
    document: dict[str, Any], method: str, path: str
) -> None:
    assert "Idempotency-Key" not in _parameters(_operation(document, method, path), "header")


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_approve_and_deny_take_an_optional_note_only_body(
    document: dict[str, Any], action: str
) -> None:
    operation = _operation(document, "post", f"{PURCHASE}/{action}")
    assert operation["requestBody"]["required"] is False
    schema = _body_schema(operation)
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == {"note"}
    # An explicit null is refused (omit the member), so the type has no null branch.
    assert schema["properties"]["note"]["type"] == "string"
    assert "anyOf" not in schema["properties"]["note"]
    assert "required" not in schema


def test_create_purchase_request_body(document: dict[str, Any]) -> None:
    operation = _operation(document, "post", "/v1/purchase-requests")
    assert operation["requestBody"]["required"] is True
    schema = _body_schema(operation)
    assert set(schema["required"]) == {"merchant_id", "amount_minor", "currency", "purpose"}
    assert schema["properties"]["amount_minor"]["type"] == "integer"
    assert schema["properties"]["description"]["type"] == "string"


def test_policy_body_keeps_null_only_where_the_contract_allows_it(
    document: dict[str, Any],
) -> None:
    operation = _operation(document, "put", "/v1/agents/{agent_id}/policies")
    schema = _body_schema(operation)
    assert "base_version" in schema["required"]
    assert {"type": "null"} in schema["properties"]["base_version"]["anyOf"]
    assert {"type": "null"} in schema["properties"]["valid_until"]["anyOf"]
    limit = schema["properties"]["limits"]["items"]
    assert limit["properties"]["daily_limit_minor"]["type"] == "integer"
    identical = operation["responses"]["200"]["content"]["application/json"]["schema"]
    assert identical == {"$ref": "#/components/schemas/PolicyVersionResponse"}


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("post", "/v1/agents"),
        ("patch", "/v1/agents/{agent_id}"),
        ("post", "/v1/agents/{agent_id}/credentials/rotate"),
        ("post", "/v1/tenants"),
        ("post", "/v1/authorizations/{grant_id}/execute"),
    ],
)
def test_json_object_routes_declare_a_required_closed_body(
    document: dict[str, Any], method: str, path: str
) -> None:
    operation = _operation(document, method, path)
    assert operation["requestBody"]["required"] is True
    assert _body_schema(operation)["additionalProperties"] is False


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/v1/approvals"),
        ("get", PURCHASE),
        ("get", "/v1/executions/{execution_id}"),
        ("post", "/v1/agents/{agent_id}/revoke"),
        ("post", "/v1/authorizations/{grant_id}/revoke"),
        ("post", "/v1/purchase-requests/{request_id}/authorization"),
    ],
)
def test_routes_without_a_body_declare_none(
    document: dict[str, Any], method: str, path: str
) -> None:
    assert "requestBody" not in _operation(document, method, path)


def test_console_reads_have_typed_success_responses(document: dict[str, Any]) -> None:
    for method, path, status in (
        ("get", "/v1/approvals", "200"),
        ("get", "/v1/purchase-requests", "200"),
        ("get", PURCHASE, "200"),
        ("post", f"{PURCHASE}/approve", "200"),
        ("post", f"{PURCHASE}/deny", "200"),
        ("get", "/v1/executions/{execution_id}", "200"),
        ("get", "/v1/agents", "200"),
        ("get", "/v1/agents/{agent_id}", "200"),
        ("get", "/v1/agents/{agent_id}/policies/current", "200"),
        ("get", "/v1/agents/{agent_id}/policies/versions", "200"),
    ):
        content = _operation(document, method, path)["responses"][status]["content"]
        assert content["application/json"]["schema"]["$ref"].startswith("#/components/schemas/")


def test_no_schema_points_at_a_local_defs_section(document: dict[str, Any]) -> None:
    def walk(node: Any) -> None:
        if isinstance(node, dict):
            assert "$defs" not in node
            reference = node.get("$ref")
            assert not (isinstance(reference, str) and reference.startswith("#/$defs/"))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(document["paths"])


def test_json_request_body_drops_null_only_outside_the_nullable_members() -> None:
    strict = json_request_body(RotateCredentialRequest, required=True)
    scopes = strict["content"]["application/json"]["schema"]["properties"]["scopes"]
    assert scopes["type"] == "array"
    assert "default" not in scopes
    relaxed = json_request_body(RotateCredentialRequest, required=True, nullable_fields={"scopes"})
    scopes = relaxed["content"]["application/json"]["schema"]["properties"]["scopes"]
    assert {"type": "null"} in scopes["anyOf"]


def test_declared_input_is_not_parsed_by_fastapi() -> None:
    """Unwired, every route fails closed at access (``503``) before any input is read. FastAPI
    decodes a declared body before any dependency runs, so a body declared to FastAPI would turn
    the malformed bodies below into its own ``422``. (Declared query and header parameters are
    validated after the dependencies; the integration suites pin their problem shapes.)"""
    with TestClient(_app()) as client:
        for response in (
            client.get("/v1/approvals", params={"limit": "many", "agent_id": "x"}),
            client.get("/v1/purchase-requests", params={"status": "nope"}),
            client.post(
                "/v1/purchase-requests/x/approve",
                content=b"[not json",
                headers={"content-type": "application/json"},
            ),
            client.post("/v1/purchase-requests", content=b"1"),
            client.put("/v1/agents/x/policies", json={"limits": "none"}),
        ):
            assert response.status_code == 503, response.text
            assert response.json()["code"] == "authentication_unavailable"
