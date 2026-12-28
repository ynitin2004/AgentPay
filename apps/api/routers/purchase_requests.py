"""``POST /v1/purchase-requests`` (API_SPEC §5.2, §6.14), the list and detail reads (§6.15,
§6.16, ADR-083 (2)), approve and deny (§16.3, §16.4, §16.7; ADR-099), and grant issuance
(§17.3).

Approve and deny are for a human holding ``approver`` only: any agent credential is ``403
principal_type_not_allowed`` (R12) whatever its scopes, including an agent approving its own
request, and a human without the role is ``403 insufficient_role`` (R14). Then
``Idempotency-Key`` (required), the optional body (``note`` only), and only then the request:
an unknown ID, another tenant's, and a non-UUID path are the same ``404`` with an R17 record.
The ``200`` body is the bytes the use case stored, so a replay is byte-identical and carries
``Idempotency-Replayed: true``. A re-evaluation that denies is a ``200`` too (OQ-M4-10).
Every purchase representation carries ``expires_at`` and ``approval``; an agent reader's has
``approver`` and ``note`` ``null`` (the read use cases clear them).

Reads: an agent with ``purchase:read`` sees only its own requests (the use case confines it
from the credential; an ``agent_id`` query is ``422 forbidden_field``); a human with
``tenant_admin`` or ``approver`` sees its tenant and may filter by ``agent_id``. The policy
snapshot is never selected. A successful read writes no audit; a ``404`` (unknown ID, another
tenant's, another agent's for an agent, or a malformed ID) has one body and an R17 record.

Creation is for an agent with ``purchase:create`` only: a human gets ``403
principal_type_not_allowed`` and a credential without the scope ``403 insufficient_scope``,
both from the access dependency.
Tenant and agent always come from the credential (ADR-014). The checks then run in API_SPEC
§1.6 order: media type, ``Idempotency-Key``, server-owned fields, body shape (here), the
§6.14 rules (use case), and only then the transaction.

A policy decision, ``DENY`` included, is a ``201`` with the stored representation. The body is
the exact bytes the use case stored, so a replay is byte-identical and carries
``Idempotency-Replayed: true``.

Grant issuance (M5, API_SPEC §17.3, §17.3.1) is for the agent that created the request, with
``execution:create``: a human is ``403 principal_type_not_allowed``, a missing scope ``403
insufficient_scope``. It takes no body and refuses ``Idempotency-Key`` (``400
idempotency_not_supported``): the response carries the token, which is never stored for
replay. ``201`` for a new grant, ``200`` for a re-issue; both carry ``grant_token`` and
``Cache-Control: no-store``. Another agent's request, another tenant's, an unknown ID and a
non-UUID path are one ``404`` with an R17 record. Every purchase representation carries
``grant`` and ``execution`` (§17.11).

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

import uuid
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response

from agentpay.application.approval_transaction import ApprovalResult
from agentpay.application.context import AgentContext, ApproverContext, RequestOrigin
from agentpay.application.create_purchase_request import PurchaseDraft
from agentpay.application.errors import (
    ApplicationError,
    BudgetBusyError,
    CredentialNoLongerValidError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvalidPurchaseRequestError,
    PurchaseRequestBusyError,
    PurchaseRequestNotFoundError,
    PurchaseRequestNotPendingError,
)
from agentpay.application.get_purchase_request import PurchaseReader
from agentpay.application.list_purchase_requests import MAX_PAGE_SIZE, MIN_PAGE_SIZE
from agentpay.application.record_rejection import canonical_uuid
from agentpay.audit.actions import ResourceType
from agentpay.domain.approval import InvalidNoteError, validate_note
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode, ProblemDetails
from agentpay.domain.purchase import Decision, PurchaseStatus
from apps.api.approval_schemas import ApprovalActionBody
from apps.api.auth import WWW_AUTHENTICATE
from apps.api.errors import ProblemError
from apps.api.grant_schemas import GrantIssueResponse, render_grant
from apps.api.openapi_docs import (
    cursor_parameter,
    enum_query_parameter,
    idempotency_key_header,
    json_request_body,
    limit_parameter,
    openapi_input,
    uuid_query_parameter,
)
from apps.api.pagination import (
    InvalidCursorError,
    PurchaseListFilters,
    decode_purchase_cursor,
    encode_purchase_cursor,
)
from apps.api.purchase_schemas import (
    CreatePurchaseRequestBody,
    PurchaseRequestListResponse,
    PurchaseRequestResponse,
    render_purchase_request,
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
from apps.api.services import GrantServices, PurchaseServices
from apps.api.use_case_errors import grant_refusal_problem, not_found_problem

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}
_ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"description": "Idempotency-Key missing or invalid", **_PROBLEM},
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {"description": "Not an agent with purchase:create", **_PROBLEM},
    409: {"description": "Key reused with another payload, or still in progress", **_PROBLEM},
    413: {"description": "Body too large", **_PROBLEM},
    415: {"description": "Body is not application/json", **_PROBLEM},
    422: {"description": "Invalid input", **_PROBLEM},
    503: {
        "description": "Authentication cannot complete, or the budget is busy (Retry-After)",
        **_PROBLEM,
    },
}
_REVOKED_DETAIL = "The credential has been revoked."
_EXPIRED_DETAIL = "The credential has expired."
_READ_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {"description": "Agent without purchase:read, or human without a role", **_PROBLEM},
    422: {"description": "Invalid or forbidden query parameter", **_PROBLEM},
    503: {"description": "Authentication cannot complete", **_PROBLEM},
}
_DECISION_ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"description": "Idempotency-Key missing or invalid", **_PROBLEM},
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {"description": "Not a human with the approver role", **_PROBLEM},
    404: {"description": "No such request in the caller's tenant", **_PROBLEM},
    409: {
        "description": "Not pending approval (possibly just expired), key reused with another"
        " request or note, or key still in progress (Retry-After)",
        **_PROBLEM,
    },
    413: {"description": "Body too large", **_PROBLEM},
    415: {"description": "Body is not application/json", **_PROBLEM},
    422: {"description": "Invalid input", **_PROBLEM},
    503: {
        "description": "Authentication cannot complete, or the request is busy (Retry-After)",
        **_PROBLEM,
    },
}
_ISSUE_ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"description": "Idempotency-Key sent (not accepted here)", **_PROBLEM},
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {"description": "Not an agent with execution:create", **_PROBLEM},
    404: {"description": "No such request of this agent", **_PROBLEM},
    409: {
        "description": "Not approved (possibly just expired), grant not usable, or denied or"
        " cancelled by re-evaluation (request_status, grant_status, reason_codes)",
        **_PROBLEM,
    },
    413: {"description": "Body too large", **_PROBLEM},
    415: {"description": "Body is not application/json", **_PROBLEM},
    422: {"description": "A body was sent (this endpoint takes none)", **_PROBLEM},
    503: {
        "description": "Authentication cannot complete, or the request is busy (Retry-After)",
        **_PROBLEM,
    },
}
_AGENT_LIST_QUERY = frozenset({"status", "decision", "limit", "cursor"})
_LIST_QUERY = _AGENT_LIST_QUERY | {"agent_id"}
_DEFAULT_LIMIT = 50
_LIST_DOCS = openapi_input(
    parameters=[
        enum_query_parameter("status", PurchaseStatus, "Only requests in this state."),
        enum_query_parameter("decision", Decision, "Only requests with this policy decision."),
        uuid_query_parameter(
            "agent_id",
            "Only this agent's requests (lowercase hyphenated). Humans only: an agent caller"
            " sending it gets `422 forbidden_field`.",
        ),
        limit_parameter(minimum=MIN_PAGE_SIZE, maximum=MAX_PAGE_SIZE, default=_DEFAULT_LIMIT),
        cursor_parameter(),
    ]
)
_CREATE_DOCS = openapi_input(
    parameters=[idempotency_key_header()],
    request_body=json_request_body(CreatePurchaseRequestBody, required=True),
)
_DECISION_DOCS = openapi_input(
    parameters=[idempotency_key_header()],
    request_body=json_request_body(ApprovalActionBody, required=False),
)


def _list_filters(given: AdminRequest[PurchaseReader]) -> tuple[PurchaseListFilters, int]:
    """The §6.15 filters and page size, or ``422 validation_error``. Values are never echoed."""
    errors = []
    status = decision = agent_id = None
    raw_status = given.query.get("status")
    if raw_status is not None:
        try:
            status = PurchaseStatus(raw_status)
        except ValueError:
            errors.append(error_item(["query", "status"], "Must be a request state.", "enum"))
    raw_decision = given.query.get("decision")
    if raw_decision is not None:
        try:
            decision = Decision(raw_decision)
        except ValueError:
            errors.append(
                error_item(
                    ["query", "decision"],
                    "Must be AUTHORIZE, REQUIRE_HUMAN_APPROVAL or DENY.",
                    "enum",
                )
            )
    raw_agent_id = given.query.get("agent_id")
    if raw_agent_id is not None:
        # Only humans get here (an agent's agent_id is a forbidden field).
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
    return PurchaseListFilters(status=status, decision=decision, agent_id=agent_id), limit


def purchase_requests_router(
    agent_access: Callable[..., AgentContext],
    reader_access: Callable[..., PurchaseReader],
    approver_access: Callable[..., ApproverContext],
    services: PurchaseServices | None,
    issue_access: Callable[..., AgentContext],
    grants: GrantServices | None,
) -> APIRouter:
    """``services`` (``grants`` for the issue route) is ``None`` only in an application built
    without that wiring, whose access dependencies fail closed (``503``) before any handler
    runs."""
    router = APIRouter(prefix="/v1/purchase-requests", tags=["purchase-requests"])
    record = None if services is None else services.record_rejection

    def wired() -> PurchaseServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("purchase requests are not wired")
        return services

    def wired_grants() -> GrantServices:
        if grants is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("grants are not wired")
        return grants

    list_input = admin_input(
        reader_access,
        InputRules(
            BodyRule.IGNORED, query_fields=_LIST_QUERY, agent_query_fields=_AGENT_LIST_QUERY
        ),
        record,
    )
    read_input = admin_input(reader_access, InputRules(BodyRule.IGNORED), record)

    @router.get(
        "",
        summary="List purchase requests, newest first: an agent's own, or a human's tenant's.",
        responses={
            **_READ_ERRORS,
            400: {"description": "Invalid cursor", **_PROBLEM},
        },
        openapi_extra=_LIST_DOCS,
    )
    def list_purchase_requests(
        given: Annotated[AdminRequest[PurchaseReader], Depends(list_input)],
    ) -> PurchaseRequestListResponse:
        filters, limit = _list_filters(given)
        after = None
        cursor = given.query.get("cursor")
        if cursor is not None:
            try:
                after = decode_purchase_cursor(cursor, filters)
            except InvalidCursorError:
                raise problem(
                    ProblemCode.INVALID_CURSOR,
                    400,
                    "The cursor is malformed or was issued for different filters.",
                    given.origin,
                ) from None
        page = wired().list_purchase_requests(
            given.caller,
            agent_id=filters.agent_id,
            status=filters.status,
            decision=filters.decision,
            after=after,
            limit=limit,
        )
        next_cursor = None
        if page.has_more and page.items:
            last = page.items[-1]
            next_cursor = encode_purchase_cursor(last.created_at, last.request_id, filters)
        return PurchaseRequestListResponse(
            data=[PurchaseRequestResponse.of(item) for item in page.items],
            next_cursor=next_cursor,
        )

    @router.get(
        "/{request_id}",
        summary="One purchase request visible to the caller, in its current state.",
        responses={
            200: {"model": PurchaseRequestResponse, "description": "The request"},
            **_READ_ERRORS,
            404: {"description": "No such request visible to the caller", **_PROBLEM},
        },
    )
    def get_purchase_request(
        request_id: str, given: Annotated[AdminRequest[PurchaseReader], Depends(read_input)]
    ) -> Response:
        parsed = canonical_uuid(request_id)
        view = None
        if parsed is not None:
            try:
                view = wired().get_purchase_request(given.caller, parsed)
            except PurchaseRequestNotFoundError:
                view = None
        if view is None:
            caller = given.caller
            wired().record_rejection.not_found(
                caller.tenant_id,
                caller.actor,
                request_id,
                given.origin,
                ResourceType.PURCHASE_REQUEST,
            )
            raise not_found_problem(given.origin)
        # The renderer the create endpoint stores, so detail equals the creation body (§6.16).
        return Response(
            content=render_purchase_request(view), status_code=200, media_type="application/json"
        )

    create_input = admin_input(
        agent_access,
        InputRules(BodyRule.JSON_OBJECT, idempotency_key_required=True),
        record,
    )

    @router.post(
        "",
        status_code=201,
        summary="Propose a purchase; the backend evaluates it against the agent's policy.",
        responses={
            201: {"model": PurchaseRequestResponse, "description": "Created and evaluated"},
            **_ERRORS,
        },
        openapi_extra=_CREATE_DOCS,
    )
    def create_purchase_request(
        given: Annotated[AdminRequest[AgentContext], Depends(create_input)],
    ) -> Response:
        body = validate_body(CreatePurchaseRequestBody, given.body, given.origin)
        if given.idempotency_key is None:  # pragma: no cover - the input rules require it
            raise RuntimeError("the idempotency key was not checked")
        draft = PurchaseDraft(
            merchant_id=body.merchant_id,
            amount_minor=body.amount_minor,
            currency=body.currency,
            purpose=body.purpose,
            description=body.description,
        )
        origin = given.origin
        try:
            result = wired().create_purchase_request(given.caller, given.idempotency_key, draft)
        except InvalidPurchaseRequestError as error:
            raise validation_error(
                origin, [error_item(["body", error.field], str(error), "value_error")]
            ) from None
        except IdempotencyKeyConflictError:
            raise problem(
                ProblemCode.IDEMPOTENCY_KEY_CONFLICT,
                409,
                "This Idempotency-Key was already used with a different request.",
                origin,
            ) from None
        except IdempotencyInProgressError:
            raise ProblemError(
                ProblemDetails(
                    code=ProblemCode.IDEMPOTENCY_IN_PROGRESS,
                    status=409,
                    detail="A request with this Idempotency-Key is still in progress. Retry.",
                    correlation_id=origin.correlation_id,
                ),
                headers={"Retry-After": "1"},
            ) from None
        except BudgetBusyError:
            # Fixed detail: never an amount, limit or counter (API_SPEC §2.2).
            raise ProblemError(
                ProblemDetails(
                    code=ProblemCode.BUDGET_BUSY,
                    status=503,
                    detail="The budget is busy with other requests. Nothing was created. Retry.",
                    correlation_id=origin.correlation_id,
                ),
                headers={"Retry-After": "1"},
            ) from None
        except CredentialNoLongerValidError as error:
            code = ProblemCode(error.reason.problem_code)
            expired = code is ProblemCode.CREDENTIAL_EXPIRED
            raise ProblemError(
                ProblemDetails(
                    code=code,
                    status=401,
                    detail=_EXPIRED_DETAIL if expired else _REVOKED_DETAIL,
                    correlation_id=origin.correlation_id,
                ),
                headers={"WWW-Authenticate": WWW_AUTHENTICATE},
            ) from None
        headers = {"Location": f"/v1/purchase-requests/{result.request_id}"}
        if result.replayed:
            headers["Idempotency-Replayed"] = "true"
        return Response(
            content=result.body,
            status_code=201,
            media_type="application/json",
            headers=headers,
        )

    decision_input = admin_input(
        approver_access,
        InputRules(BodyRule.OPTIONAL_JSON_OBJECT, idempotency_key_required=True),
        record,
    )

    def decide(
        request_id: str, given: AdminRequest[ApproverContext], decide_call: ApprovalCall
    ) -> Response:
        """Approve or deny after access and step 6 (API_SPEC §1.6 M4 addition): the body,
        then the request (``404``), then the transaction's own outcomes."""
        origin = given.origin
        body = validate_body(ApprovalActionBody, given.body, origin)
        try:
            # The §16.3 rules belong to the domain; checked here too so a bad note is a 422
            # before the path is looked at (step 6 before step 7), whatever the path is.
            validate_note(body.note)
        except InvalidNoteError as error:
            raise _note_problem(error, origin) from None
        if given.idempotency_key is None:  # pragma: no cover - the input rules require it
            raise RuntimeError("the idempotency key was not checked")
        parsed = canonical_uuid(request_id)
        try:
            if parsed is None:
                raise PurchaseRequestNotFoundError()
            result = decide_call(given.caller, parsed, given.idempotency_key, body.note)
        except PurchaseRequestNotFoundError:
            caller = given.caller
            wired().record_rejection.not_found(
                caller.tenant_id, caller.actor, request_id, origin, ResourceType.PURCHASE_REQUEST
            )
            raise not_found_problem(origin) from None
        except PurchaseRequestNotPendingError as not_pending:
            # `request_status`, not `status`: RFC 9457 reserves `status` for the HTTP code
            # (API_SPEC §2.1, §2.2; ADR-112).
            raise problem(
                ProblemCode.PURCHASE_REQUEST_NOT_PENDING,
                409,
                "The purchase request is not pending approval.",
                origin,
                request_status=not_pending.status.value,
            ) from None
        except IdempotencyKeyConflictError:
            raise problem(
                ProblemCode.IDEMPOTENCY_KEY_CONFLICT,
                409,
                "This Idempotency-Key was already used with a different request.",
                origin,
            ) from None
        except IdempotencyInProgressError:
            raise _retry_later(
                ProblemCode.IDEMPOTENCY_IN_PROGRESS,
                409,
                "A request with this Idempotency-Key is still in progress. Retry.",
                origin,
            ) from None
        except PurchaseRequestBusyError:
            # Fixed detail (API_SPEC §2.2): nothing about who holds the lock.
            raise _retry_later(
                ProblemCode.PURCHASE_REQUEST_BUSY,
                503,
                "The purchase request is busy with another action. Nothing was changed. Retry.",
                origin,
            ) from None
        headers = {"Idempotency-Replayed": "true"} if result.replayed else None
        return Response(
            content=result.body, status_code=200, media_type="application/json", headers=headers
        )

    @router.post(
        "/{request_id}/approve",
        summary="Approve a pending request; the backend re-evaluates it against current policy.",
        responses={
            200: {
                "model": PurchaseRequestResponse,
                "description": "Approved, or denied by re-evaluation (status, approval.outcome)",
            },
            **_DECISION_ERRORS,
        },
        openapi_extra=_DECISION_DOCS,
    )
    def approve_purchase_request(
        request_id: str, given: Annotated[AdminRequest[ApproverContext], Depends(decision_input)]
    ) -> Response:
        return decide(request_id, given, wired().approve_purchase_request)

    @router.post(
        "/{request_id}/deny",
        summary="Deny a pending request and release its budget hold.",
        responses={
            200: {"model": PurchaseRequestResponse, "description": "Denied"},
            **_DECISION_ERRORS,
        },
        openapi_extra=_DECISION_DOCS,
    )
    def deny_purchase_request(
        request_id: str, given: Annotated[AdminRequest[ApproverContext], Depends(decision_input)]
    ) -> Response:
        return decide(request_id, given, wired().deny_purchase_request)

    issue_input = admin_input(
        issue_access,
        InputRules(BodyRule.EMPTY),
        None if grants is None else grants.record_rejection,
    )

    @router.post(
        "/{request_id}/authorization",
        status_code=201,
        summary="Request a one-time grant for an approved purchase; the backend decides.",
        responses={
            201: {"model": GrantIssueResponse, "description": "Issued; grant_token shown once"},
            200: {
                "model": GrantIssueResponse,
                "description": "Re-issued after a lost response: same grant, new grant_token",
            },
            **_ISSUE_ERRORS,
        },
    )
    def issue_grant(
        request_id: str, given: Annotated[AdminRequest[AgentContext], Depends(issue_input)]
    ) -> Response:
        origin = given.origin
        parsed = canonical_uuid(request_id)
        try:
            if parsed is None:
                raise PurchaseRequestNotFoundError()
            issued = wired_grants().issue_grant(given.caller, parsed)
        except PurchaseRequestNotFoundError:
            caller = given.caller
            wired_grants().record_rejection.not_found(
                caller.tenant_id, caller.actor, request_id, origin, ResourceType.PURCHASE_REQUEST
            )
            raise not_found_problem(origin) from None
        except ApplicationError as error:
            raise grant_refusal_problem(error, origin) from None
        # The token is in this body only; nothing stores it (API_SPEC §17.1).
        return Response(
            content=render_grant(issued.view, issued.token),
            status_code=200 if issued.reissued else 201,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    return router


ApprovalCall = Callable[[ApproverContext, uuid.UUID, str, str | None], ApprovalResult]
"""``ApprovePurchaseRequest`` or ``DenyPurchaseRequest``."""


def _note_problem(error: InvalidNoteError, origin: RequestOrigin) -> ProblemError:
    # error.detail names the broken rule and never quotes the note (ADR-104).
    return validation_error(origin, [error_item(["body", "note"], error.detail, "value_error")])


def _retry_later(
    code: ProblemCode, status: int, detail: str, origin: RequestOrigin
) -> ProblemError:
    return ProblemError(
        ProblemDetails(
            code=code, status=status, detail=detail, correlation_id=origin.correlation_id
        ),
        headers={"Retry-After": "1"},
    )
