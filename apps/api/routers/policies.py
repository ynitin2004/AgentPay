"""Policy endpoints under ``/v1/agents/{agent_id}/policies`` (API_SPEC §6.11-§6.13).

For a human with ``tenant_admin`` in the agent's tenant only: agents get ``403
principal_type_not_allowed`` (ADR-035) and approvers ``403 insufficient_role`` (ADR-083), both
from the access dependency. The tenant always comes from the caller's context. ``agent_id`` is
taken as text and parsed after the body and query checks: a malformed ID is a ``404`` like an
unknown one (§3.6), recorded as R17 without the value.

Each handler validates transport input and calls one use case.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any, NoReturn

from fastapi import APIRouter, Depends, Response

from agentpay.application.context import AdminContext, RequestOrigin
from agentpay.application.create_policy_version import PolicyDraft, PolicyLimitInput
from agentpay.application.errors import (
    AgentNotFoundError,
    ApplicationError,
    InvalidPolicyError,
    PolicyNotFoundError,
    PolicyVersionConflictError,
)
from agentpay.application.list_agents import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, MIN_PAGE_SIZE
from agentpay.application.record_rejection import canonical_uuid
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode
from apps.api.errors import ProblemError
from apps.api.openapi_docs import (
    cursor_parameter,
    json_request_body,
    limit_parameter,
    openapi_input,
)
from apps.api.pagination import (
    InvalidCursorError,
    decode_policy_version_cursor,
    encode_policy_version_cursor,
)
from apps.api.policy_schemas import (
    PolicyVersionListResponse,
    PolicyVersionResponse,
    PutPolicyRequest,
)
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
from apps.api.services import PolicyServices
from apps.api.use_case_errors import conflict_problem, not_found_problem

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}
_READ_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {"description": "Not a human with tenant_admin in its tenant", **_PROBLEM},
    404: {"description": "No such agent (or policy) in the caller's tenant", **_PROBLEM},
    422: {"description": "Invalid input", **_PROBLEM},
    503: {"description": "Authentication cannot complete", **_PROBLEM},
}
_WRITE_ERRORS: dict[int | str, dict[str, Any]] = {
    **_READ_ERRORS,
    400: {"description": "Idempotency-Key is not accepted", **_PROBLEM},
    409: {"description": "Agent revoked, or base_version is stale", **_PROBLEM},
    413: {"description": "Body too large", **_PROBLEM},
    415: {"description": "Body is not application/json", **_PROBLEM},
}
_LIST_QUERY = frozenset({"limit", "cursor"})
_LIST_DOCS = openapi_input(
    parameters=[
        limit_parameter(minimum=MIN_PAGE_SIZE, maximum=MAX_PAGE_SIZE, default=DEFAULT_PAGE_SIZE),
        cursor_parameter(),
    ]
)
# The body members whose contract allows null (base_version: ADR-082).
_NULLABLE_FIELDS = frozenset({"base_version", "valid_until"})
_PUT_DOCS = openapi_input(
    request_body=json_request_body(
        PutPolicyRequest, required=True, nullable_fields=_NULLABLE_FIELDS
    )
)
# RFC 3339 date-time with an explicit offset (API_SPEC §1.1); a naive time is ambiguous.
_RFC3339 = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", re.ASCII
)


def policies_router(
    tenant_admin: Callable[..., AdminContext], services: PolicyServices | None
) -> APIRouter:
    """``services`` is ``None`` only in an application built without policy wiring, whose
    ``tenant_admin`` dependency fails closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/agents/{agent_id}/policies", tags=["policies"])
    record = None if services is None else services.record_rejection

    def wired() -> PolicyServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("policy administration is not wired")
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

    put_input = admin_input(
        tenant_admin,
        InputRules(BodyRule.JSON_OBJECT, nullable_fields=_NULLABLE_FIELDS),
        record,
    )
    read_input = admin_input(tenant_admin, InputRules(BodyRule.IGNORED), record)
    list_input = admin_input(
        tenant_admin, InputRules(BodyRule.IGNORED, query_fields=_LIST_QUERY), record
    )

    @router.put(
        "",
        status_code=201,
        summary="Create a new immutable policy version (200 if identical to the current one).",
        responses={
            **_WRITE_ERRORS,
            200: {
                "model": PolicyVersionResponse,
                "description": "Identical document; nothing created",
            },
        },
        openapi_extra=_PUT_DOCS,
    )
    def put_policy(
        agent_id: str,
        given: Annotated[AdminRequest[AdminContext], Depends(put_input)],
        response: Response,
    ) -> PolicyVersionResponse:
        body = validate_body(PutPolicyRequest, given.body, given.origin)
        draft = PolicyDraft(
            limits=tuple(
                PolicyLimitInput(
                    currency=item.currency,
                    per_transaction_max_minor=item.per_transaction_max_minor,
                    approval_threshold_minor=item.approval_threshold_minor,
                    daily_limit_minor=item.daily_limit_minor,
                )
                for item in body.limits
            ),
            allowed_merchants=tuple(body.allowed_merchants),
            blocked_merchants=tuple(body.blocked_merchants),
            valid_until=_timestamp(body.valid_until, given.origin),
        )
        use_case = wired().create_policy_version
        # The rules run again in the use case; here they keep 422 ahead of the 404 of a
        # malformed agent ID (API_SPEC §1.6 steps 6 and 7).
        try:
            use_case.check(draft)
        except InvalidPolicyError as error:
            raise _policy_problem(error, given.origin) from None
        target = agent_id_of(given, agent_id)
        try:
            result = use_case(given.caller, target, draft, base_version=body.base_version)
        except InvalidPolicyError as error:
            raise _policy_problem(error, given.origin) from None
        except AgentNotFoundError:
            not_found(given, agent_id)
        except PolicyVersionConflictError as error:
            raise problem(
                ProblemCode.POLICY_VERSION_CONFLICT,
                409,
                "base_version is not the agent's current policy version.",
                given.origin,
                current_version=error.current_version,
            ) from None
        except ApplicationError as error:
            raise conflict_problem(error, given.origin) from None
        response.status_code = 201 if result.created else 200
        response.headers["Location"] = f"/v1/agents/{target}/policies/current"
        return PolicyVersionResponse.of(result.view)

    @router.get(
        "/current",
        summary="The agent's current policy version (expired ones included).",
        responses=_READ_ERRORS,
    )
    def get_current_policy(
        agent_id: str, given: Annotated[AdminRequest[AdminContext], Depends(read_input)]
    ) -> PolicyVersionResponse:
        try:
            view = wired().get_current_policy(given.caller.tenant_id, agent_id_of(given, agent_id))
        except AgentNotFoundError:
            not_found(given, agent_id)
        except PolicyNotFoundError:
            raise problem(
                ProblemCode.POLICY_NOT_FOUND,
                404,
                "The agent has no policy version yet.",
                given.origin,
            ) from None
        return PolicyVersionResponse.of(view)

    @router.get(
        "/versions",
        summary="The agent's policy versions, newest first, by keyset cursor.",
        responses={**_READ_ERRORS, 400: {"description": "Invalid cursor", **_PROBLEM}},
        openapi_extra=_LIST_DOCS,
    )
    def list_policy_versions(
        agent_id: str, given: Annotated[AdminRequest[AdminContext], Depends(list_input)]
    ) -> PolicyVersionListResponse:
        limit = _limit(given)
        before = None
        cursor = given.query.get("cursor")
        if cursor is not None:
            try:
                before = decode_policy_version_cursor(cursor)
            except InvalidCursorError:
                raise problem(
                    ProblemCode.INVALID_CURSOR,
                    400,
                    "The cursor is malformed or was issued for a different list.",
                    given.origin,
                ) from None
        target = agent_id_of(given, agent_id)
        try:
            page = wired().list_policy_versions(
                given.caller.tenant_id, target, before_version=before, limit=limit
            )
        except AgentNotFoundError:
            not_found(given, agent_id)
        next_cursor = None
        if page.has_more and page.items:
            next_cursor = encode_policy_version_cursor(page.items[-1].version)
        return PolicyVersionListResponse(
            data=[PolicyVersionResponse.of(item) for item in page.items], next_cursor=next_cursor
        )

    return router


def _policy_problem(error: InvalidPolicyError, origin: RequestOrigin) -> ProblemError:
    return validation_error(
        origin, [error_item(["body", *error.field.split(".")], str(error), "value_error")]
    )


def _timestamp(value: str | None, origin: RequestOrigin) -> datetime | None:
    if value is None:
        return None
    parsed = None
    if _RFC3339.fullmatch(value) is not None:
        try:
            # In UTC from here on; an offset that moves it outside years 1-9999 is refused
            # here rather than overflowing later.
            parsed = datetime.fromisoformat(value).astimezone(UTC)
        except (ValueError, OverflowError):
            parsed = None
    if parsed is None:
        raise validation_error(
            origin,
            [
                error_item(
                    ["body", "valid_until"],
                    "Must be an RFC 3339 timestamp with a time-zone offset.",
                    "datetime_parsing",
                )
            ],
        )
    return parsed


def _limit(given: AdminRequest[AdminContext]) -> int:
    raw = given.query.get("limit")
    if raw is None:
        return DEFAULT_PAGE_SIZE
    # Digits only: no sign, space, exponent or fraction; then the range.
    value = int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 3 else 0
    if not MIN_PAGE_SIZE <= value <= MAX_PAGE_SIZE:
        raise validation_error(
            given.origin,
            [
                error_item(
                    ["query", "limit"],
                    f"Must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}.",
                    "range",
                )
            ],
        )
    return value
