"""Agent endpoints under ``/v1/agents`` (API_SPEC §6.4-§6.10).

``GET /v1/agents/me`` is the agent endpoint (M1-05), and ``GET /v1/agents/me/allowed-merchants``
the agent's own allow-list (M8-02c, API_SPEC §20.4, ADR-173): agent credential with
``purchase:create`` only, no body and no query parameter, merchant IDs only, ``Cache-Control:
no-store``. Tenant and agent come from the credential; the route takes nothing that could name
another agent, and no ``/v1/agents/{agent_id}/allowed-merchants`` exists.

The others are for a human with ``tenant_admin`` in its tenant (M1-06): the tenant always comes
from the caller's context, never from the request. ``/me`` and ``/me/allowed-merchants`` are
declared before ``/{agent_id}`` so they are never read as an agent ID.

Each handler validates transport input and calls one use case. ``agent_id`` is taken as text
and parsed after the body and query checks: a malformed ID is a ``404`` like an unknown one
(API_SPEC §6.7), recorded as R17 without the value.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time, and it refers to the dependencies passed to ``agents_router``.
"""

import uuid
from collections.abc import Callable
from typing import Annotated, Any, NoReturn

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict

from agentpay.application.context import AdminContext, AgentContext
from agentpay.application.errors import AgentNotFoundError, ApplicationError
from agentpay.application.list_agents import MAX_PAGE_SIZE, MIN_PAGE_SIZE
from agentpay.application.record_rejection import canonical_uuid
from agentpay.audit.records import audit_timestamp
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode
from agentpay.identity.agents import AgentStatus, validate_patch
from agentpay.identity.credentials import validate_lifetime_days
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.scopes import validate_scopes
from apps.api.openapi_docs import (
    cursor_parameter,
    enum_query_parameter,
    json_request_body,
    limit_parameter,
    openapi_input,
)
from apps.api.pagination import InvalidCursorError, decode_agent_cursor, encode_agent_cursor
from apps.api.request_input import (
    AdminRequest,
    BodyRule,
    InputRules,
    admin_input,
    error_item,
    problem,
    validate_body,
    validation_error,
)
from apps.api.schemas import (
    AgentListResponse,
    AgentResponse,
    AllowedMerchantsResponse,
    IssuedAgentResponse,
    RegisterAgentRequest,
    RotateCredentialRequest,
    RotatedAgentResponse,
    UpdateAgentRequest,
)
from apps.api.services import IdentityAdminServices, PolicyServices
from apps.api.use_case_errors import (
    INPUT_RULE_ERRORS,
    conflict_problem,
    input_rule_problem,
    not_found_problem,
)

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}
_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {"description": "Not a human with tenant_admin in its tenant", **_PROBLEM},
    422: {"description": "Server-owned field or invalid input", **_PROBLEM},
    503: {"description": "Authentication cannot complete", **_PROBLEM},
}
_WRITE_ERRORS: dict[int | str, dict[str, Any]] = {
    **_AUTH_ERRORS,
    400: {"description": "Idempotency-Key is not accepted", **_PROBLEM},
    413: {"description": "Body too large", **_PROBLEM},
    415: {"description": "Body is not application/json", **_PROBLEM},
}
_NOT_FOUND: dict[int | str, dict[str, Any]] = {
    404: {"description": "No such agent in the caller's tenant", **_PROBLEM},
}
_CONFLICT: dict[int | str, dict[str, Any]] = {409: {"description": "Conflict", **_PROBLEM}}

_LIST_QUERY = frozenset({"status", "limit", "cursor"})
_DEFAULT_LIMIT = 50
_LIST_DOCS = openapi_input(
    parameters=[
        enum_query_parameter("status", AgentStatus, "Only agents in this state."),
        limit_parameter(minimum=MIN_PAGE_SIZE, maximum=MAX_PAGE_SIZE, default=_DEFAULT_LIMIT),
        cursor_parameter(),
    ]
)
_REGISTER_DOCS = openapi_input(request_body=json_request_body(RegisterAgentRequest, required=True))
_UPDATE_DOCS = openapi_input(request_body=json_request_body(UpdateAgentRequest, required=True))
_ROTATE_DOCS = openapi_input(request_body=json_request_body(RotateCredentialRequest, required=True))


class PresentedCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    credential_id: str
    scopes: list[str]
    expires_at: str


class AgentIdentity(BaseModel):
    """What the credential holder already knows, plus its scopes. No ``last_used_at``, no
    secret, nothing about other credentials or agents."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str
    tenant_id: str
    name: str
    status: str
    credential: PresentedCredential


def agents_router(
    authenticated_agent: Callable[..., AgentPrincipal],
    tenant_admin: Callable[..., AdminContext],
    services: IdentityAdminServices | None,
    allow_list_agent: Callable[..., AgentContext],
    policies: PolicyServices | None,
) -> APIRouter:
    """``services`` is ``None`` only in an application built without identity wiring, whose
    ``tenant_admin`` dependency fails closed (``503``) before any handler runs; likewise
    ``policies`` and ``allow_list_agent`` (an agent with ``purchase:create``)."""
    router = APIRouter(prefix="/v1/agents", tags=["agents"])
    record = None if services is None else services.record_rejection

    def wired_policies() -> PolicyServices:
        if policies is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("policy services are not wired")
        return policies

    # No query field: tenant_id / agent_id are 422 forbidden_field (R18), anything else 422
    # validation_error (API_SPEC §20.4).
    allow_list_input = admin_input(
        allow_list_agent,
        InputRules(BodyRule.IGNORED),
        None if policies is None else policies.record_rejection,
    )

    def wired() -> IdentityAdminServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("identity administration is not wired")
        return services

    def not_found(given: AdminRequest[AdminContext], requested: str) -> NoReturn:
        wired().record_rejection.not_found(
            given.caller.tenant_id, given.caller.actor, requested, given.origin
        )
        raise not_found_problem(given.origin)

    def agent_id_of(given: AdminRequest[AdminContext], requested: str) -> uuid.UUID:
        parsed = canonical_uuid(requested)
        if parsed is None:
            not_found(given, requested)
        return parsed

    register_input = admin_input(
        tenant_admin,
        InputRules(BodyRule.JSON_OBJECT, allowed_owned_fields=frozenset({"scopes"})),
        record,
    )
    list_input = admin_input(
        tenant_admin, InputRules(BodyRule.IGNORED, query_fields=_LIST_QUERY), record
    )
    read_input = admin_input(tenant_admin, InputRules(BodyRule.IGNORED), record)
    update_input = admin_input(
        tenant_admin,
        InputRules(BodyRule.JSON_OBJECT, allowed_owned_fields=frozenset({"status"})),
        record,
    )
    rotate_input = admin_input(
        tenant_admin,
        InputRules(BodyRule.JSON_OBJECT, allowed_owned_fields=frozenset({"scopes"})),
        record,
    )
    revoke_input = admin_input(tenant_admin, InputRules(BodyRule.EMPTY), record)

    @router.post(
        "",
        status_code=201,
        summary="Register an agent and issue its first credential (shown once).",
        responses={**_WRITE_ERRORS, **_CONFLICT},
        openapi_extra=_REGISTER_DOCS,
    )
    def register_agent(
        given: Annotated[AdminRequest[AdminContext], Depends(register_input)], response: Response
    ) -> IssuedAgentResponse:
        body = validate_body(RegisterAgentRequest, given.body, given.origin)
        try:
            issued = wired().register_agent(
                given.caller,
                name=body.name,
                scopes=body.scopes,
                credential_expires_in_days=body.credential_expires_in_days,
            )
        except INPUT_RULE_ERRORS as error:
            raise input_rule_problem(error, given.origin) from None
        except ApplicationError as error:
            raise conflict_problem(error, given.origin) from None
        response.headers["Location"] = f"/v1/agents/{issued.agent.agent_id}"
        return IssuedAgentResponse.of(issued)

    @router.get(
        "",
        summary="List the tenant's agents, newest first, by keyset cursor.",
        responses={**_AUTH_ERRORS, 400: {"description": "Invalid cursor", **_PROBLEM}},
        openapi_extra=_LIST_DOCS,
    )
    def list_agents(
        given: Annotated[AdminRequest[AdminContext], Depends(list_input)],
    ) -> AgentListResponse:
        status, limit = _list_filters(given)
        after = None
        cursor = given.query.get("cursor")
        if cursor is not None:
            try:
                after = decode_agent_cursor(cursor, status)
            except InvalidCursorError:
                raise problem(
                    ProblemCode.INVALID_CURSOR,
                    400,
                    "The cursor is malformed or was issued for different filters.",
                    given.origin,
                ) from None
        page = wired().list_agents(given.caller.tenant_id, status=status, after=after, limit=limit)
        next_cursor = None
        if page.has_more and page.items:
            last = page.items[-1]
            next_cursor = encode_agent_cursor(last.created_at, last.agent_id, status)
        return AgentListResponse(
            data=[AgentResponse.of(item) for item in page.items], next_cursor=next_cursor
        )

    @router.get(
        "/me",
        summary="The calling agent's identity and the presented credential's scopes.",
        responses={
            401: {"description": "Missing or unusable credential", **_PROBLEM},
            503: {"description": "Authentication cannot complete", **_PROBLEM},
        },
    )
    def get_me(principal: Annotated[AgentPrincipal, Depends(authenticated_agent)]) -> AgentIdentity:
        # Answered from the authentication read alone (DATA_MODEL §9.6); no further query.
        return AgentIdentity(
            agent_id=str(principal.agent_id),
            tenant_id=str(principal.tenant_id),
            name=principal.agent_name,
            status=principal.agent_status.value,
            credential=PresentedCredential(
                credential_id=str(principal.credential_id),
                scopes=[scope.value for scope in principal.scopes],
                expires_at=audit_timestamp(principal.expires_at),
            ),
        )

    @router.get(
        "/me/allowed-merchants",
        summary="Merchant IDs the calling agent's current policy allows (a hint, not a check).",
        responses={
            401: {"description": "Missing or unusable credential", **_PROBLEM},
            403: {"description": "Not an agent with purchase:create", **_PROBLEM},
            422: {"description": "Any query parameter", **_PROBLEM},
            503: {"description": "Authentication cannot complete", **_PROBLEM},
        },
    )
    def list_allowed_merchants(
        given: Annotated[AdminRequest[AgentContext], Depends(allow_list_input)],
        response: Response,
    ) -> AllowedMerchantsResponse:
        merchant_ids = wired_policies().list_allowed_merchants(given.caller)
        response.headers["Cache-Control"] = "no-store"
        return AllowedMerchantsResponse(merchant_ids=list(merchant_ids))

    @router.get(
        "/{agent_id}",
        summary="One agent of the caller's tenant with its current credential.",
        responses={**_AUTH_ERRORS, **_NOT_FOUND},
    )
    def get_agent(
        agent_id: str, given: Annotated[AdminRequest[AdminContext], Depends(read_input)]
    ) -> AgentResponse:
        try:
            view = wired().get_agent(given.caller.tenant_id, agent_id_of(given, agent_id))
        except AgentNotFoundError:
            not_found(given, agent_id)
        return AgentResponse.of(view)

    @router.patch(
        "/{agent_id}",
        summary="Change an agent's name or status (ACTIVE or SUSPENDED).",
        responses={**_WRITE_ERRORS, **_NOT_FOUND, **_CONFLICT},
        openapi_extra=_UPDATE_DOCS,
    )
    def update_agent(
        agent_id: str, given: Annotated[AdminRequest[AdminContext], Depends(update_input)]
    ) -> AgentResponse:
        body = validate_body(UpdateAgentRequest, given.body, given.origin)
        if body.name is None and body.status is None:
            raise validation_error(
                given.origin,
                [error_item(["body"], "An update must change at least one field.", "missing")],
            )
        status = None if body.status is None else _status(body.status, given, ["body", "status"])
        # The input rules run again in the use case; here they keep 422 ahead of the 404 of a
        # malformed agent ID (API_SPEC §1.6 steps 6 and 7).
        try:
            validate_patch(body.name, status)
        except INPUT_RULE_ERRORS as error:
            raise input_rule_problem(error, given.origin) from None
        target = agent_id_of(given, agent_id)
        try:
            view = wired().update_agent(given.caller, target, name=body.name, status=status)
        except INPUT_RULE_ERRORS as error:
            raise input_rule_problem(error, given.origin) from None
        except AgentNotFoundError:
            not_found(given, agent_id)
        except ApplicationError as error:
            raise conflict_problem(error, given.origin) from None
        return AgentResponse.of(view)

    @router.post(
        "/{agent_id}/credentials/rotate",
        status_code=201,
        summary="Retire the current credential and issue a new one (shown once).",
        responses={**_WRITE_ERRORS, **_NOT_FOUND, **_CONFLICT},
        openapi_extra=_ROTATE_DOCS,
    )
    def rotate_credential(
        agent_id: str, given: Annotated[AdminRequest[AdminContext], Depends(rotate_input)]
    ) -> RotatedAgentResponse:
        body = validate_body(RotateCredentialRequest, given.body, given.origin)
        replaces = canonical_uuid(body.replaces_credential_id)
        if replaces is None:
            raise validation_error(
                given.origin,
                [
                    error_item(
                        ["body", "replaces_credential_id"],
                        "Must be a lowercase hyphenated UUID.",
                        "uuid_parsing",
                    )
                ],
            )
        # As in PATCH: 422 ahead of the 404 of a malformed agent ID.
        try:
            if body.scopes is not None:
                validate_scopes(body.scopes)
            validate_lifetime_days(body.credential_expires_in_days)
        except INPUT_RULE_ERRORS as error:
            raise input_rule_problem(error, given.origin) from None
        target = agent_id_of(given, agent_id)
        try:
            issued = wired().rotate_credential(
                given.caller,
                target,
                replaces_credential_id=replaces,
                scopes=body.scopes,
                credential_expires_in_days=body.credential_expires_in_days,
            )
        except INPUT_RULE_ERRORS as error:
            raise input_rule_problem(error, given.origin) from None
        except AgentNotFoundError:
            not_found(given, agent_id)
        except ApplicationError as error:
            raise conflict_problem(error, given.origin) from None
        return RotatedAgentResponse.of(issued)

    @router.post(
        "/{agent_id}/revoke",
        summary="Revoke the agent and every credential it has (terminal).",
        responses={**_WRITE_ERRORS, **_NOT_FOUND},
    )
    def revoke_agent(
        agent_id: str, given: Annotated[AdminRequest[AdminContext], Depends(revoke_input)]
    ) -> AgentResponse:
        try:
            view = wired().revoke_agent(given.caller, agent_id_of(given, agent_id))
        except AgentNotFoundError:
            not_found(given, agent_id)
        return AgentResponse.of(view)

    return router


def _status(value: str, given: AdminRequest[AdminContext], location: list[str]) -> AgentStatus:
    try:
        return AgentStatus(value)
    except ValueError:
        raise validation_error(
            given.origin,
            [error_item(location, "Must be ACTIVE, SUSPENDED or REVOKED.", "enum")],
        ) from None


def _list_filters(given: AdminRequest[AdminContext]) -> tuple[AgentStatus | None, int]:
    errors = []
    status = None
    raw_status = given.query.get("status")
    if raw_status is not None:
        try:
            status = AgentStatus(raw_status)
        except ValueError:
            errors.append(
                error_item(["query", "status"], "Must be ACTIVE, SUSPENDED or REVOKED.", "enum")
            )
    limit = _DEFAULT_LIMIT
    raw_limit = given.query.get("limit")
    if raw_limit is not None:
        # Digits only: no sign, space, exponent or fraction; then the range.
        if raw_limit.isascii() and raw_limit.isdigit() and len(raw_limit) <= 3:
            limit = int(raw_limit)
        else:
            limit = 0
        if not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
            errors.append(
                error_item(
                    ["query", "limit"],
                    f"Must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}.",
                    "range",
                )
            )
    if errors:
        raise validation_error(given.origin, errors)
    return status, limit
