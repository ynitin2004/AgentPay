"""The M5 grant and execution routes without a database (task M5-05c; API_SPEC §1.4, §1.6,
§17.3-§17.6, §17.11, §17.13).

The routers run behind the real error handlers and request middleware, with stub access
dependencies (the caller is fixed per test) and stub use cases that record what they were
given and answer as configured. Authentication, scopes, principal types and every database
outcome are exercised over HTTP against PostgreSQL in tests/integration/test_grants_api.py.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any, cast

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from agentpay.application.context import AdminContext, AgentContext, RequestOrigin
from agentpay.application.errors import (
    ApplicationError,
    ApprovalRequiredError,
    CredentialNoLongerValidError,
    ExecutionNotFoundError,
    GrantBindingMismatchError,
    GrantKeyUnavailableError,
    GrantNotFoundError,
    GrantNotRevocableError,
    GrantNotUsableError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvalidExecutionRequestError,
    InvalidGrantError,
    InvariantViolationError,
    PurchaseRequestBusyError,
    PurchaseRequestNotApprovedError,
    PurchaseRequestNotFoundError,
    PurchaseRequestRevalidationDeniedError,
)
from agentpay.application.execute_grant import ExecutionClaim, ExecutionDraft
from agentpay.application.get_execution import ExecutionResultView, ExecutionView
from agentpay.application.issue_grant import GrantIssue, GrantView
from agentpay.application.purchase_views import (
    PurchaseExecutionView,
    PurchaseGrantView,
    PurchaseRequestView,
    ReservationView,
)
from agentpay.application.revoke_grant import RevokerContext
from agentpay.audit.actions import SERVER_OWNED_FIELDS, ResourceType
from agentpay.audit.records import Actor
from agentpay.domain.execution import ExecutionStatus, FailureCode
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus
from agentpay.domain.secret import Secret
from agentpay.identity.rejections import AuthFailureReason
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app
from apps.api.auth import request_origin
from apps.api.errors import install_error_handlers
from apps.api.grant_schemas import render_execution, render_grant
from apps.api.middleware import RequestContextMiddleware
from apps.api.purchase_schemas import render_purchase_request
from apps.api.routers.authorizations import authorizations_router
from apps.api.routers.executions import executions_router
from apps.api.routers.purchase_requests import purchase_requests_router
from apps.api.services import GrantServices

NOW = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
TENANT = uuid.UUID("01941320-0000-7000-8000-000000000001")
AGENT = uuid.UUID("01941320-0000-7000-8000-00000000000a")
HUMAN = uuid.UUID("01941320-0000-7000-8000-0000000000a1")
REQUEST = uuid.UUID("019412a7-3c5e-7b20-9f41-6d8e2a0c4b13")
GRANT = uuid.UUID("01941320-4d7e-7a1b-9c05-2e8f6b3a1d90")
EXECUTION = uuid.UUID("01941321-0000-7000-8000-0000000000e1")
TOKEN = "grt_" + "Ab3_-" * 8 + "xyz"
"""A well-formed token (47 characters); the stubs never verify it."""
MALFORMED_TOKEN = "grt_short"  # noqa: S105  # a malformed test value, not a secret
MERCHANT = "merchant-flipkart-demo"
AMOUNT = 6_499_900
GRANT_KEYS = [
    "grant_id", "request_id", "agent_id", "merchant_id", "amount_minor", "currency", "status",
    "expires_at", "created_at",
]  # fmt: skip
EXECUTION_KEYS = [
    "execution_id", "request_id", "grant_id", "agent_id", "merchant_id", "amount_minor",
    "currency", "status", "attempt_count", "result", "failure_code", "created_at", "updated_at",
    "completed_at",
]  # fmt: skip
ISSUE = f"/v1/purchase-requests/{REQUEST}/authorization"
EXECUTE = f"/v1/authorizations/{GRANT}/execute"
REVOKE = f"/v1/authorizations/{GRANT}/revoke"
EXECUTION_PATH = f"/v1/executions/{EXECUTION}"

assert len(TOKEN) == 47


def grant_view(status: GrantStatus = GrantStatus.ISSUED) -> GrantView:
    return GrantView(
        grant_id=GRANT,
        request_id=REQUEST,
        agent_id=AGENT,
        merchant_id=MERCHANT,
        amount_minor=AMOUNT,
        currency="INR",
        status=status,
        expires_at=NOW + timedelta(minutes=5),
        created_at=NOW,
    )


def execution_view(
    status: ExecutionStatus = ExecutionStatus.PENDING,
    result: ExecutionResultView | None = None,
    failure_code: FailureCode | None = None,
    completed_at: datetime | None = None,
) -> ExecutionView:
    return ExecutionView(
        execution_id=EXECUTION,
        request_id=REQUEST,
        grant_id=GRANT,
        agent_id=AGENT,
        merchant_id=MERCHANT,
        amount_minor=AMOUNT,
        currency="INR",
        status=status,
        attempt_count=0,
        result=result,
        failure_code=failure_code,
        created_at=NOW,
        updated_at=NOW,
        completed_at=completed_at,
    )


def execute_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "grant_token": TOKEN,
        "merchant_id": MERCHANT,
        "amount_minor": AMOUNT,
        "currency": "INR",
    }
    body.update(overrides)
    return body


@dataclass
class Answer:
    """What a stub use case returns, or raises when ``error`` is set."""

    value: Any = None
    error: Exception | None = None
    calls: list[tuple[Any, ...]] = field(default_factory=list)

    def __call__(self, *args: Any) -> Any:
        self.calls.append(args)
        if self.error is not None:
            raise self.error
        return self.value


@dataclass
class Rejections:
    not_found_calls: list[tuple[uuid.UUID, Actor, str, ResourceType]] = field(default_factory=list)
    forbidden: list[list[str]] = field(default_factory=list)

    def not_found(
        self,
        tenant_id: uuid.UUID,
        actor: Actor,
        requested_id: str,
        origin: RequestOrigin,
        resource_type: ResourceType = ResourceType.AGENT,
    ) -> None:
        self.not_found_calls.append((tenant_id, actor, requested_id, resource_type))

    def forbidden_fields(
        self, tenant_id: uuid.UUID, actor: Actor, fields: list[str], origin: RequestOrigin
    ) -> None:
        self.forbidden.append(fields)


class World:
    def __init__(self) -> None:
        self.issue = Answer(GrantIssue(view=grant_view(), token=Secret(TOKEN), reissued=False))
        self.execute = Answer(
            ExecutionClaim(
                execution_id=EXECUTION, body=render_execution(execution_view()), replayed=False
            )
        )
        self.revoke = Answer(grant_view(GrantStatus.REVOKED))
        self.read = Answer(execution_view())
        self.rejections = Rejections()
        self.caller: AgentContext | AdminContext = self.agent()
        services = GrantServices(
            issue_grant=cast(Any, self.issue),
            execute_grant=cast(Any, self.execute),
            revoke_grant=cast(Any, self.revoke),
            get_execution=cast(Any, self.read),
            record_rejection=cast(Any, self.rejections),
        )
        app = FastAPI()
        install_error_handlers(app)
        app.add_middleware(RequestContextMiddleware)
        app.include_router(
            purchase_requests_router(
                self._agent_only, self._any, self._unused, None, self._agent_only, services
            )
        )
        app.include_router(authorizations_router(self._agent_only, self._any, services))
        app.include_router(executions_router(self._any, services))
        self.client = TestClient(app, raise_server_exceptions=False)

    @staticmethod
    def agent() -> AgentContext:
        return AgentContext(TENANT, AGENT, uuid.uuid4(), "unused")

    @staticmethod
    def human() -> AdminContext:
        return AdminContext(TENANT, Actor.human(HUMAN), "unused")

    def _with_correlation(self, request: Request) -> AgentContext | AdminContext:
        correlation_id = request_origin(request).correlation_id
        caller = self.caller
        if isinstance(caller, AgentContext):
            return AgentContext(caller.tenant_id, caller.agent_id, caller.credential_id,
                                correlation_id)  # fmt: skip
        return AdminContext(caller.tenant_id, caller.actor, correlation_id)

    def _agent_only(self, request: Request) -> AgentContext:
        caller = self._with_correlation(request)
        assert isinstance(caller, AgentContext)
        return caller

    def _any(self, request: Request) -> AgentContext | AdminContext:
        return self._with_correlation(request)

    def _unused(self, request: Request) -> Any:
        raise AssertionError("approve and deny are not exercised here")


@pytest.fixture
def world() -> Iterator[World]:
    built = World()
    yield built
    built.client.close()


def problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    assert body["correlation_id"] == response.headers["x-correlation-id"]
    return body


# ---- issue -----------------------------------------------------------------------------------


def test_issue_answers_201_with_the_token_last_and_no_store(world: World) -> None:
    response = world.client.post(ISSUE)

    assert response.status_code == 201, response.text
    assert response.headers["content-type"] == "application/json"
    assert response.headers["cache-control"] == "no-store"
    assert "location" not in response.headers
    body = response.json()
    assert list(body) == [*GRANT_KEYS, "grant_token"]
    assert body["grant_token"] == TOKEN
    assert body["status"] == "ISSUED"
    assert body["expires_at"] == "2026-12-24T10:05:00.000000Z"
    assert body["created_at"] == "2026-12-24T10:00:00.000000Z"
    ((context, request_id),) = world.issue.calls
    assert isinstance(context, AgentContext) and context.agent_id == AGENT
    assert request_id == REQUEST


def test_reissue_answers_200_with_the_new_token(world: World) -> None:
    world.issue.value = GrantIssue(view=grant_view(), token=Secret(TOKEN), reissued=True)

    response = world.client.post(ISSUE)

    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["grant_token"] == TOKEN


def test_issue_refuses_an_idempotency_key_before_anything_else(world: World) -> None:
    response = world.client.post(ISSUE, headers={"Idempotency-Key": "k-1"})

    problem(response, 400, "idempotency_not_supported")
    assert world.issue.calls == []


@pytest.mark.parametrize(
    ("raw", "content_type", "status", "code"),
    [
        (b"{}", "application/json", 422, "validation_error"),
        (b'{"note": "x"}', "application/json", 422, "validation_error"),
        # Not in the API_SPEC §1.4 server-owned set: an ordinary unexpected body.
        (b'{"amount_minor": 1}', "application/json", 422, "validation_error"),
        (b'{"grant_token": "x"}', "application/json", 422, "forbidden_field"),
        (b'{"expires_at": "x"}', "application/json", 422, "forbidden_field"),
        (b'{"status": "AUTHORIZED"}', "application/json", 422, "forbidden_field"),
        (b"x", "text/plain", 415, "unsupported_media_type"),
    ],
)
def test_issue_takes_no_body(
    world: World, raw: bytes, content_type: str, status: int, code: str
) -> None:
    response = world.client.post(ISSUE, content=raw, headers={"Content-Type": content_type})

    problem(response, status, code)
    assert world.issue.calls == []
    assert world.rejections.forbidden == ([] if code != "forbidden_field" else [mock_fields(raw)])


def mock_fields(raw: bytes) -> list[str]:
    return sorted(json.loads(raw))


def test_issue_with_a_non_uuid_path_is_404_recorded_against_purchase_requests(
    world: World,
) -> None:
    response = world.client.post("/v1/purchase-requests/not-a-uuid/authorization")

    problem(response, 404, "not_found")
    assert world.issue.calls == []
    assert world.rejections.not_found_calls == [
        (TENANT, Actor.agent(AGENT), "not-a-uuid", ResourceType.PURCHASE_REQUEST)
    ]


def test_issue_of_an_unknown_request_is_the_same_404(world: World) -> None:
    world.issue.error = PurchaseRequestNotFoundError()

    unknown = problem(world.client.post(ISSUE), 404, "not_found")
    malformed = problem(
        world.client.post("/v1/purchase-requests/x/authorization"), 404, "not_found"
    )

    assert {k: v for k, v in unknown.items() if k != "correlation_id"} == {
        k: v for k, v in malformed.items() if k != "correlation_id"
    }
    assert world.rejections.not_found_calls[0][2:] == (str(REQUEST), ResourceType.PURCHASE_REQUEST)


REFUSALS: list[tuple[ApplicationError, int, str, dict[str, Any]]] = [
    (
        PurchaseRequestNotApprovedError(PurchaseStatus.EXPIRED),
        409,
        "purchase_request_not_approved",
        {"request_status": "EXPIRED"},
    ),
    (
        PurchaseRequestRevalidationDeniedError(
            (ReasonCode.MERCHANT_NOT_ALLOWED, ReasonCode.DAILY_LIMIT_EXCEEDED)
        ),
        409,
        "purchase_request_revalidation_denied",
        {
            "request_status": "DENIED",
            "reason_codes": ["MERCHANT_NOT_ALLOWED", "DAILY_LIMIT_EXCEEDED"],
        },
    ),
    (ApprovalRequiredError(), 409, "approval_required", {"request_status": "CANCELLED"}),
    (
        GrantNotUsableError(GrantStatus.CLAIMED),
        409,
        "grant_not_usable",
        {"grant_status": "CLAIMED"},
    ),
    (PurchaseRequestBusyError(), 503, "purchase_request_busy", {}),
]


@pytest.mark.parametrize(("error", "status", "code", "extensions"), REFUSALS)
def test_issue_refusals_map_to_their_problems(
    world: World, error: ApplicationError, status: int, code: str, extensions: dict[str, Any]
) -> None:
    world.issue.error = error

    body = problem(world.client.post(ISSUE), status, code)

    standard = {"type", "title", "status", "detail", "code", "correlation_id"}
    assert {k: v for k, v in body.items() if k not in standard} == extensions
    assert "grant_token" not in body


def test_busy_answers_carry_retry_after(world: World) -> None:
    world.issue.error = PurchaseRequestBusyError()

    response = world.client.post(ISSUE)

    problem(response, 503, "purchase_request_busy")
    assert response.headers["retry-after"] == "1"


@pytest.mark.parametrize(
    ("reason", "code"),
    [
        (AuthFailureReason.CREDENTIAL_ROTATED, "credential_revoked"),
        (AuthFailureReason.AGENT_REVOKED, "credential_revoked"),
        (AuthFailureReason.CREDENTIAL_EXPIRED, "credential_expired"),
    ],
)
def test_a_credential_revoked_inside_the_transaction_is_401(
    world: World, reason: AuthFailureReason, code: str
) -> None:
    world.issue.error = CredentialNoLongerValidError(reason)

    response = world.client.post(ISSUE)

    problem(response, 401, code)
    assert response.headers["www-authenticate"] == 'Bearer realm="agentpay"'


@pytest.mark.parametrize(
    "error",
    [InvariantViolationError("no hold"), GrantKeyUnavailableError("key k0 not loaded")],
)
def test_bugs_and_an_unloaded_grant_key_are_500(world: World, error: Exception) -> None:
    world.execute.error = error

    response = world.client.post(EXECUTE, json=execute_body(), headers={"Idempotency-Key": "k"})

    body = problem(response, 500, "internal_error")
    assert "k0" not in response.text and "hold" not in body["detail"]


# ---- execute ---------------------------------------------------------------------------------


def test_execute_answers_202_with_location_and_the_stored_bytes(world: World) -> None:
    response = world.client.post(EXECUTE, json=execute_body(), headers={"Idempotency-Key": "k-1"})

    assert response.status_code == 202, response.text
    assert response.headers["location"] == f"/v1/executions/{EXECUTION}"
    assert response.headers["cache-control"] == "no-store"
    assert "idempotency-replayed" not in response.headers
    assert response.content == render_execution(execution_view())
    assert list(response.json()) == EXECUTION_KEYS
    ((context, grant_id, key, draft),) = world.execute.calls
    assert isinstance(context, AgentContext) and grant_id == GRANT and key == "k-1"
    assert isinstance(draft, ExecutionDraft)
    assert isinstance(draft.grant_token, Secret) and draft.grant_token.reveal() == TOKEN
    assert (draft.merchant_id, draft.amount_minor, draft.currency) == (MERCHANT, AMOUNT, "INR")


def test_execute_replay_carries_the_replayed_header(world: World) -> None:
    world.execute.value = ExecutionClaim(
        execution_id=EXECUTION, body=b'{"stored":true}', replayed=True
    )

    response = world.client.post(EXECUTE, json=execute_body(), headers={"Idempotency-Key": "k-1"})

    assert response.status_code == 202
    assert response.content == b'{"stored":true}'
    assert response.headers["idempotency-replayed"] == "true"
    assert response.headers["location"] == f"/v1/executions/{EXECUTION}"


@pytest.mark.parametrize(
    ("headers", "code"),
    [
        ({}, "idempotency_key_required"),
        ({"Idempotency-Key": "has space"}, "invalid_idempotency_key"),
        ({"Idempotency-Key": "x" * 129}, "invalid_idempotency_key"),
        ({"Idempotency-Key": "agp_abc"}, "invalid_idempotency_key"),
    ],
)
def test_execute_requires_a_valid_idempotency_key(
    world: World, headers: dict[str, str], code: str
) -> None:
    problem(world.client.post(EXECUTE, json=execute_body(), headers=headers), 400, code)
    assert world.execute.calls == []


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (execute_body(execution_id=str(EXECUTION)), "forbidden_field"),
        (execute_body(status="CLAIMED"), "forbidden_field"),
        (execute_body(grant_id=str(GRANT)), "forbidden_field"),
        (execute_body(agent_id=str(AGENT)), "forbidden_field"),
        (execute_body(note="x"), "validation_error"),
        (execute_body(amount_minor="6499900"), "validation_error"),
        (execute_body(amount_minor=True), "validation_error"),
        (execute_body(grant_token=12), "validation_error"),
        ({k: v for k, v in execute_body().items() if k != "currency"}, "validation_error"),
    ],
)
def test_execute_body_is_strict(world: World, body: dict[str, Any], code: str) -> None:
    response = world.client.post(EXECUTE, json=body, headers={"Idempotency-Key": "k-1"})

    problem(response, 422, code)
    assert world.execute.calls == []
    assert TOKEN not in response.text


def test_a_fractional_amount_is_refused_without_a_float(world: World) -> None:
    raw = json.dumps(execute_body()).replace(str(AMOUNT), "6499900.0").encode()

    response = world.client.post(
        EXECUTE,
        content=raw,
        headers={"Idempotency-Key": "k-1", "Content-Type": "application/json"},
    )

    problem(response, 422, "validation_error")
    assert world.execute.calls == []


def test_an_invalid_token_shape_from_the_use_case_is_a_422_at_the_member(world: World) -> None:
    world.execute.error = InvalidExecutionRequestError(
        "grant_token", "Must be a grant token: grt_ followed by 43 base64url characters."
    )

    body = problem(
        world.client.post(
            EXECUTE,
            json=execute_body(grant_token=MALFORMED_TOKEN),
            headers={"Idempotency-Key": "k"},
        ),
        422,
        "validation_error",
    )

    assert body["errors"][0]["location"] == ["body", "grant_token"]
    assert MALFORMED_TOKEN not in json.dumps(body)


def test_a_non_uuid_grant_checks_the_body_first(world: World) -> None:
    bad = world.client.post(
        "/v1/authorizations/not-a-uuid/execute",
        json=execute_body(grant_token=MALFORMED_TOKEN),
        headers={"Idempotency-Key": "k"},
    )
    good = world.client.post(
        "/v1/authorizations/not-a-uuid/execute",
        json=execute_body(),
        headers={"Idempotency-Key": "k"},
    )

    assert problem(bad, 422, "validation_error")["errors"][0]["location"] == [
        "body",
        "grant_token",
    ]
    problem(good, 404, "not_found")
    assert world.execute.calls == []
    # One R17 record, for the 404 only, naming the grant kind (ADR-137).
    assert world.rejections.not_found_calls == [
        (TENANT, Actor.agent(AGENT), "not-a-uuid", ResourceType.AUTHORIZATION_GRANT)
    ]


def test_an_unknown_grant_is_404_recorded_as_a_grant(world: World) -> None:
    world.execute.error = GrantNotFoundError()

    problem(
        world.client.post(EXECUTE, json=execute_body(), headers={"Idempotency-Key": "k"}),
        404,
        "not_found",
    )

    assert world.rejections.not_found_calls == [
        (TENANT, Actor.agent(AGENT), str(GRANT), ResourceType.AUTHORIZATION_GRANT)
    ]


EXECUTE_REFUSALS: list[tuple[ApplicationError, int, str, dict[str, Any]]] = [
    (InvalidGrantError(), 403, "invalid_grant", {}),
    (GrantBindingMismatchError(("amount_minor", "currency")), 409, "grant_binding_mismatch", {}),
    (GrantNotUsableError(GrantStatus.REVOKED), 409, "grant_not_usable",
     {"grant_status": "REVOKED"}),
    (GrantNotUsableError(GrantStatus.EXPIRED), 409, "grant_not_usable",
     {"grant_status": "EXPIRED"}),
    (IdempotencyKeyConflictError(REQUEST), 409, "idempotency_key_conflict", {}),
    (IdempotencyInProgressError(), 409, "idempotency_in_progress", {}),
    *REFUSALS[1:3],
    (PurchaseRequestBusyError(), 503, "purchase_request_busy", {}),
]  # fmt: skip


@pytest.mark.parametrize(("error", "status", "code", "extensions"), EXECUTE_REFUSALS)
def test_execute_refusals_map_to_their_problems(
    world: World, error: ApplicationError, status: int, code: str, extensions: dict[str, Any]
) -> None:
    world.execute.error = error

    response = world.client.post(EXECUTE, json=execute_body(), headers={"Idempotency-Key": "k"})

    body = problem(response, status, code)
    standard = {"type", "title", "status", "detail", "code", "correlation_id"}
    assert {k: v for k, v in body.items() if k not in standard} == extensions
    # Never the token, nor the asserted binding values (API_SPEC §17.13).
    assert TOKEN not in response.text
    assert str(AMOUNT) not in response.text and MERCHANT not in response.text
    if code == "idempotency_in_progress":
        assert response.headers["retry-after"] == "1"


def test_the_token_appears_in_no_log_line(world: World, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)

    world.client.post(ISSUE)
    world.client.post(EXECUTE, json=execute_body(), headers={"Idempotency-Key": "k"})
    world.client.post(EXECUTE, json=execute_body(note="x"), headers={"Idempotency-Key": "k"})
    world.execute.error = InvalidGrantError()
    world.client.post(EXECUTE, json=execute_body(), headers={"Idempotency-Key": "k"})

    assert caplog.records, "the middleware logs every request"
    for record in caplog.records:
        assert TOKEN not in record.getMessage()
        assert TOKEN not in json.dumps(record.__dict__, default=str)


# ---- revoke ----------------------------------------------------------------------------------


def test_an_agent_revokes_its_own_grant(world: World) -> None:
    response = world.client.post(REVOKE)

    assert response.status_code == 200, response.text
    body = response.json()
    assert list(body) == GRANT_KEYS
    assert body["status"] == "REVOKED"
    ((revoker, grant_id),) = world.revoke.calls
    assert isinstance(revoker, RevokerContext)
    assert (revoker.tenant_id, revoker.agent_id, revoker.actor) == (
        TENANT,
        AGENT,
        Actor.agent(AGENT),
    )
    assert grant_id == GRANT


def test_a_human_revokes_with_the_tenant_scope_only(world: World) -> None:
    world.caller = world.human()

    response = world.client.post(REVOKE)

    assert response.status_code == 200, response.text
    assert "grant_token" not in response.json()
    ((revoker, _),) = world.revoke.calls
    assert (revoker.tenant_id, revoker.agent_id, revoker.actor) == (
        TENANT,
        None,
        Actor.human(HUMAN),
    )


def test_revoke_refusals(world: World) -> None:
    problem(world.client.post(REVOKE, headers={"Idempotency-Key": "k"}), 400,
            "idempotency_not_supported")  # fmt: skip
    problem(world.client.post(REVOKE, json={}), 422, "validation_error")
    problem(world.client.post(REVOKE, json={"grant_id": str(GRANT)}), 422, "forbidden_field")
    assert world.revoke.calls == []

    world.revoke.error = GrantNotRevocableError(GrantStatus.EXPIRED, PurchaseStatus.EXPIRED)
    body = problem(world.client.post(REVOKE), 409, "grant_not_revocable")
    assert (body["grant_status"], body["request_status"]) == ("EXPIRED", "EXPIRED")

    world.revoke.error = GrantNotFoundError()
    problem(world.client.post(REVOKE), 404, "not_found")
    problem(world.client.post("/v1/authorizations/x/revoke"), 404, "not_found")
    assert [call[2:] for call in world.rejections.not_found_calls] == [
        (str(GRANT), ResourceType.AUTHORIZATION_GRANT),
        ("x", ResourceType.AUTHORIZATION_GRANT),
    ]


# ---- execution read --------------------------------------------------------------------------


def test_get_execution_returns_the_representation(world: World) -> None:
    world.read.value = execution_view(
        ExecutionStatus.SUCCEEDED,
        result=ExecutionResultView("sim-ref-1", NOW + timedelta(seconds=3)),
        completed_at=NOW + timedelta(seconds=4),
    )

    response = world.client.get(EXECUTION_PATH)

    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert list(body) == EXECUTION_KEYS
    assert body["status"] == "SUCCEEDED"
    assert body["result"] == {
        "simulator_reference": "sim-ref-1",
        "recorded_at": "2026-12-24T10:00:03.000000Z",
    }
    assert body["failure_code"] is None
    assert body["completed_at"] == "2026-12-24T10:00:04.000000Z"
    ((reader, execution_id),) = world.read.calls
    assert isinstance(reader, AgentContext) and execution_id == EXECUTION


def test_get_execution_refusals(world: World) -> None:
    problem(world.client.get(EXECUTION_PATH + "?limit=1"), 422, "validation_error")
    problem(world.client.get(EXECUTION_PATH + "?tenant_id=x"), 422, "forbidden_field")
    problem(world.client.get("/v1/executions/not-a-uuid"), 404, "not_found")
    assert world.read.calls == []
    world.read.error = ExecutionNotFoundError()
    problem(world.client.get(EXECUTION_PATH), 404, "not_found")
    assert [call[2:] for call in world.rejections.not_found_calls] == [
        ("not-a-uuid", ResourceType.EXECUTION_ATTEMPT),
        (str(EXECUTION), ResourceType.EXECUTION_ATTEMPT),
    ]


# ---- renderers and wiring --------------------------------------------------------------------


def test_render_grant_adds_the_token_only_when_given() -> None:
    without = json.loads(render_grant(grant_view()))
    with_token = json.loads(render_grant(grant_view(), Secret(TOKEN)))

    assert list(without) == GRANT_KEYS
    assert list(with_token) == [*GRANT_KEYS, "grant_token"]
    assert with_token["grant_token"] == TOKEN
    assert {k: v for k, v in with_token.items() if k != "grant_token"} == without


def test_render_execution_of_a_failure() -> None:
    body = json.loads(
        render_execution(
            execution_view(
                ExecutionStatus.FAILED,
                failure_code=FailureCode.MERCHANT_DECLINED,
                completed_at=NOW,
            )
        )
    )

    assert body["failure_code"] == "MERCHANT_DECLINED"
    assert body["result"] is None
    assert body["amount_minor"] == AMOUNT and isinstance(body["amount_minor"], int)


def _purchase(
    grant: PurchaseGrantView | None, execution: PurchaseExecutionView | None
) -> PurchaseRequestView:
    return PurchaseRequestView(
        request_id=REQUEST,
        tenant_id=TENANT,
        agent_id=AGENT,
        merchant_id=MERCHANT,
        amount_minor=AMOUNT,
        currency="INR",
        purpose="Replacement laptop",
        description=None,
        status=PurchaseStatus.EXECUTING,
        decision=Decision.AUTHORIZE,
        reason_codes=(ReasonCode.WITHIN_POLICY,),
        policy_version_id=uuid.uuid4(),
        policy_version=1,
        reservation=ReservationView(
            ReservationStatus.HELD, date(2026, 12, 24), NOW + timedelta(hours=1)
        ),
        created_at=NOW,
        updated_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        grant=grant,
        execution=execution,
    )


def test_every_purchase_representation_carries_grant_and_execution_last() -> None:
    empty = json.loads(render_purchase_request(_purchase(None, None)))
    full = json.loads(
        render_purchase_request(
            _purchase(
                PurchaseGrantView(GRANT, GrantStatus.CLAIMED, NOW + timedelta(minutes=5)),
                PurchaseExecutionView(EXECUTION, ExecutionStatus.PENDING),
            )
        )
    )

    assert list(empty)[-3:] == ["approval", "grant", "execution"]
    assert empty["grant"] is None and empty["execution"] is None
    assert full["grant"] == {
        "grant_id": str(GRANT),
        "status": "CLAIMED",
        "expires_at": "2026-12-24T10:05:00.000000Z",
    }
    assert full["execution"] == {"execution_id": str(EXECUTION), "status": "PENDING"}


def test_m5_names_are_server_owned() -> None:
    assert {
        "grant", "grant_id", "grant_hash", "grant_token", "execution", "execution_id",
        "attempt_count", "result", "failure_code", "simulator_reference", "claimed_at",
        "consumed_at", "completed_at",
    } <= SERVER_OWNED_FIELDS  # fmt: skip


async def _reachable() -> None:
    return None


def test_an_app_without_grant_wiring_fails_closed() -> None:
    app = create_app(
        Settings(environment="test"), readiness_checks=[ReadinessCheck("postgres", _reachable)]
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        for response in (
            client.post(ISSUE),
            client.post(EXECUTE, json=execute_body(), headers={"Idempotency-Key": "k"}),
            client.post(REVOKE),
            client.get(EXECUTION_PATH),
        ):
            problem(response, 503, "authentication_unavailable")
