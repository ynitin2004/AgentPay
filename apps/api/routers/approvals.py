"""``GET /v1/approvals``: the approver's queue (API_SPEC §16.1, §16.2, §1.5; ADR-099).

Only a human holding ``approver`` in its tenant gets here: the access dependency refuses any
agent credential (R12, ``403 principal_type_not_allowed``) and a human without the role (R14,
``403 insufficient_role``, ``required_role: approver``), each recorded. The tenant is the
approver's membership. Query: ``agent_id`` (optional, narrows the tenant), ``limit``,
``cursor``; ``status`` and ``decision`` are unknown parameters here (``422
validation_error``) and ``tenant_id`` is ``422 forbidden_field``.

Items are the purchase representation with the current ``reservation``, ``expires_at`` and
``approval`` (always ``null``: a pending request has none). Nothing in it shows a limit,
remaining budget, counter, snapshot, hash, key or secret (§16.2).

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

import uuid
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends

from agentpay.application.context import ApproverContext
from agentpay.application.list_purchase_requests import MAX_PAGE_SIZE, MIN_PAGE_SIZE
from agentpay.application.record_rejection import canonical_uuid
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode
from apps.api.openapi_docs import (
    cursor_parameter,
    limit_parameter,
    openapi_input,
    uuid_query_parameter,
)
from apps.api.pagination import InvalidCursorError, decode_queue_cursor, encode_queue_cursor
from apps.api.purchase_schemas import PurchaseRequestListResponse, PurchaseRequestResponse
from apps.api.request_input import (
    AdminRequest,
    BodyRule,
    InputRules,
    admin_input,
    error_item,
    problem,
    validation_error,
)
from apps.api.services import PurchaseServices

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}
_QUERY = frozenset({"agent_id", "limit", "cursor"})
_DEFAULT_LIMIT = 50
_QUERY_DOCS = openapi_input(
    parameters=[
        uuid_query_parameter("agent_id", "Only this agent's requests (lowercase hyphenated)."),
        limit_parameter(minimum=MIN_PAGE_SIZE, maximum=MAX_PAGE_SIZE, default=_DEFAULT_LIMIT),
        cursor_parameter(),
    ]
)


def _queue_query(given: AdminRequest[ApproverContext]) -> tuple[uuid.UUID | None, int]:
    """The ``agent_id`` filter and page size, or ``422 validation_error``. Values are never
    echoed."""
    errors = []
    agent_id = None
    raw_agent_id = given.query.get("agent_id")
    if raw_agent_id is not None:
        agent_id = canonical_uuid(raw_agent_id)
        if agent_id is None:
            errors.append(
                error_item(["query", "agent_id"], "Must be a lowercase hyphenated UUID.", "uuid")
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
    return agent_id, limit


def approvals_router(
    approver_access: Callable[..., ApproverContext], services: PurchaseServices | None
) -> APIRouter:
    """``services`` is ``None`` only in an application built without purchase wiring, whose
    access dependency fails closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/approvals", tags=["approvals"])
    record = None if services is None else services.record_rejection

    def wired() -> PurchaseServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("approvals are not wired")
        return services

    queue_input = admin_input(
        approver_access,
        InputRules(
            BodyRule.IGNORED,
            query_fields=_QUERY,
            unknown_owned_query_fields=frozenset({"status", "decision"}),
        ),
        record,
    )

    @router.get(
        "",
        summary="The approver's queue: pending, unexpired requests, the soonest to lapse first.",
        responses={
            400: {"description": "Invalid cursor", **_PROBLEM},
            401: {"description": "Missing or unusable credential", **_PROBLEM},
            403: {"description": "Not a human with the approver role", **_PROBLEM},
            422: {"description": "Invalid or forbidden query parameter", **_PROBLEM},
            503: {"description": "Authentication cannot complete", **_PROBLEM},
        },
        openapi_extra=_QUERY_DOCS,
    )
    def list_approval_queue(
        given: Annotated[AdminRequest[ApproverContext], Depends(queue_input)],
    ) -> PurchaseRequestListResponse:
        agent_id, limit = _queue_query(given)
        after = None
        cursor = given.query.get("cursor")
        if cursor is not None:
            try:
                after = decode_queue_cursor(cursor, agent_id)
            except InvalidCursorError:
                raise problem(
                    ProblemCode.INVALID_CURSOR,
                    400,
                    "The cursor is malformed or was issued for different filters.",
                    given.origin,
                ) from None
        page = wired().list_approval_queue(
            given.caller, agent_id=agent_id, after=after, limit=limit
        )
        next_cursor = None
        if page.has_more and page.items:
            last = page.items[-1]
            if last.expires_at is None:  # pragma: no cover - a pending request has a deadline
                raise RuntimeError("a queued request has no deadline")
            next_cursor = encode_queue_cursor(last.expires_at, last.request_id, agent_id)
        return PurchaseRequestListResponse(
            data=[PurchaseRequestResponse.of(item) for item in page.items],
            next_cursor=next_cursor,
        )

    return router
