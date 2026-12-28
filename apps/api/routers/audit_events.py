"""``GET /v1/audit-events``: the caller's tenant audit history (API_SPEC §19.1-§19.3, §1.5;
ADR-167, ADR-169).

Only a human holding ``tenant_admin`` or ``approver`` in its tenant gets here: the access
dependency refuses any agent credential (R12) and a human with neither role (R14,
``required_role: approver``), each recorded. Then, in API_SPEC §19.1 order: ``422
forbidden_field`` (server-owned names, recorded R18), ``422 validation_error``, ``400
invalid_cursor``, and last the approver resource-type check (``403 insufficient_role``,
``required_role: tenant_admin``, recorded R14), which needs the validated ``resource_type``.

The tenant and the approver row restriction come from the principal on every page; the cursor
binds only the filters. ``security_events`` rows and ``tenant_id`` are never returned, and
``metadata`` is reduced to the read allow-list by the use case. Reading writes no audit.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends

from agentpay.application.list_audit_events import (
    MAX_PAGE_SIZE,
    MIN_PAGE_SIZE,
    AuditEventFilters,
    AuditReaderContext,
    AuditScopeRefusedError,
    InvalidAuditFilterError,
)
from agentpay.audit.actions import ResourceType, is_valid_action_filter
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode
from agentpay.identity.human_access import HumanAuthority
from apps.api.audit_schemas import AuditEventListResponse, AuditEventResponse
from apps.api.openapi_docs import (
    cursor_parameter,
    enum_query_parameter,
    limit_parameter,
    openapi_input,
    query_parameter,
    uuid_query_parameter,
)
from apps.api.pagination import InvalidCursorError, decode_audit_cursor, encode_audit_cursor
from apps.api.request_input import (
    AdminRequest,
    BodyRule,
    InputRules,
    admin_input,
    error_item,
    problem,
    validation_error,
)
from apps.api.services import AuditServices

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}
_QUERY = frozenset(
    {
        "resource_type",
        "resource_id",
        "action",
        "occurred_from",
        "occurred_before",
        "limit",
        "cursor",
    }
)
_DEFAULT_LIMIT = 50
_TIMESTAMP_DOC = "RFC 3339 with an explicit offset and at most microseconds."
_QUERY_DOCS = openapi_input(
    parameters=[
        enum_query_parameter(
            "resource_type",
            ResourceType,
            "Only events about this resource type (approvers: purchase requests and holds).",
        ),
        uuid_query_parameter("resource_id", "Only events about this resource (any letter case)."),
        query_parameter(
            "action",
            {"type": "string", "maxLength": 64},
            "Only this action name, such as `approval.approved`.",
        ),
        query_parameter(
            "occurred_from",
            {"type": "string", "format": "date-time"},
            f"Inclusive lower bound. {_TIMESTAMP_DOC}",
        ),
        query_parameter(
            "occurred_before",
            {"type": "string", "format": "date-time"},
            f"Exclusive upper bound. {_TIMESTAMP_DOC}",
        ),
        limit_parameter(minimum=MIN_PAGE_SIZE, maximum=MAX_PAGE_SIZE, default=_DEFAULT_LIMIT),
        cursor_parameter(),
    ]
)
_INSUFFICIENT_ROLE_DETAIL = "The caller lacks the role this endpoint requires."
_UUID_ANY_CASE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII | re.IGNORECASE
)
# RFC 3339 date-time with an explicit offset and at most microseconds (API_SPEC §19.2).
_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d{1,6})?([Zz]|[+-]\d{2}:\d{2})", re.ASCII
)


def _timestamp(raw: str) -> datetime | None:
    """The instant in UTC, or ``None`` when ``raw`` is not an accepted RFC 3339 value."""
    if _TIMESTAMP.fullmatch(raw) is None:
        return None
    try:
        parsed = datetime.fromisoformat(raw.upper())
    except ValueError:
        return None
    if parsed.utcoffset() is None:  # pragma: no cover - the pattern requires an offset
        return None
    try:
        return parsed.astimezone(UTC)
    except OverflowError:
        # The offset moves the instant outside years 1-9999 (QA-M7-00c-1).
        return None


def _audit_query(given: AdminRequest[AuditReaderContext]) -> tuple[AuditEventFilters, int]:
    """The §19.2 filters and page size, or ``422 validation_error``. Values are never
    echoed."""
    errors: list[dict[str, Any]] = []
    query = given.query
    resource_type = None
    raw_type = query.get("resource_type")
    if raw_type is not None:
        try:
            resource_type = ResourceType(raw_type)
        except ValueError:
            errors.append(
                error_item(["query", "resource_type"], "Must be a known resource type.", "enum")
            )
    resource_id = None
    raw_id = query.get("resource_id")
    if raw_id is not None:
        if _UUID_ANY_CASE.fullmatch(raw_id) is None:
            errors.append(error_item(["query", "resource_id"], "Must be a UUID.", "uuid"))
        else:
            resource_id = uuid.UUID(raw_id.lower())
    action = query.get("action")
    if action is not None and not is_valid_action_filter(action):
        errors.append(
            error_item(
                ["query", "action"],
                "Must be an action name of at most 64 characters, such as a.b.",
                "pattern",
            )
        )
        action = None
    bounds: dict[str, datetime | None] = {}
    for name in ("occurred_from", "occurred_before"):
        raw_bound = query.get(name)
        bounds[name] = None if raw_bound is None else _timestamp(raw_bound)
        if raw_bound is not None and bounds[name] is None:
            errors.append(
                error_item(
                    ["query", name],
                    "Must be an RFC 3339 timestamp with an offset and at most microseconds.",
                    "datetime",
                )
            )
    limit = _DEFAULT_LIMIT
    raw_limit = query.get("limit")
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
    try:
        filters = AuditEventFilters(
            resource_type=resource_type,
            resource_id=resource_id,
            action=action,
            occurred_from=bounds["occurred_from"],
            occurred_before=bounds["occurred_before"],
        )
    except InvalidAuditFilterError as error:
        raise validation_error(
            given.origin, [error_item(["query", error.field], str(error), "value_error")]
        ) from None
    return filters, limit


def audit_events_router(
    reader_access: Callable[..., AuditReaderContext], services: AuditServices | None
) -> APIRouter:
    """``services`` is ``None`` only in an application built without audit wiring, whose
    access dependency fails closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/audit-events", tags=["audit-events"])
    record = None if services is None else services.record_rejection

    def wired() -> AuditServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("audit events are not wired")
        return services

    list_input = admin_input(
        reader_access, InputRules(BodyRule.IGNORED, query_fields=_QUERY), record
    )

    @router.get(
        "",
        summary="The caller's tenant audit history, newest first (approvers: purchases and"
        " holds only).",
        responses={
            400: {"description": "Invalid cursor", **_PROBLEM},
            401: {"description": "Missing or unusable credential", **_PROBLEM},
            403: {
                "description": "Not a human with tenant_admin or approver, or an approver"
                " asking for a resource type it may not read",
                **_PROBLEM,
            },
            422: {"description": "Invalid or forbidden query parameter", **_PROBLEM},
            503: {"description": "Authentication cannot complete", **_PROBLEM},
        },
        openapi_extra=_QUERY_DOCS,
    )
    def list_audit_events(
        given: Annotated[AdminRequest[AuditReaderContext], Depends(list_input)],
    ) -> AuditEventListResponse:
        filters, limit = _audit_query(given)
        after = None
        cursor = given.query.get("cursor")
        if cursor is not None:
            try:
                after = decode_audit_cursor(cursor, filters)
            except InvalidCursorError:
                raise problem(
                    ProblemCode.INVALID_CURSOR,
                    400,
                    "The cursor is malformed or was issued for different filters.",
                    given.origin,
                ) from None
        try:
            page = wired().list_audit_events(given.caller, filters, after=after, limit=limit)
        except AuditScopeRefusedError:
            # §19.1a: recorded as R14 with required tenant_admin, in the caller's tenant.
            wired().record_rejection.insufficient_role(
                given.caller.principal, HumanAuthority.TENANT_ADMIN, given.origin
            )
            raise problem(
                ProblemCode.INSUFFICIENT_ROLE,
                403,
                _INSUFFICIENT_ROLE_DETAIL,
                given.origin,
                required_role=HumanAuthority.TENANT_ADMIN.value,
            ) from None
        next_cursor = None
        if page.has_more and page.items:
            last = page.items[-1]
            next_cursor = encode_audit_cursor(last.occurred_at, last.audit_event_id, filters)
        return AuditEventListResponse(
            data=[AuditEventResponse.of(item) for item in page.items],
            next_cursor=next_cursor,
        )

    return router
