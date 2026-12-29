"""Webhook endpoints under ``/v1/webhook-endpoints`` (API_SPEC §21.2-§21.5, §21.11).

Every route is for a human with ``tenant_admin`` in its tenant: an agent credential is ``403
principal_type_not_allowed`` and any other human ``403 insufficient_role`` (W9), both decided
by the access dependency before any input is read. The tenant comes from the caller's context,
never from the request. ``Idempotency-Key`` on a ``POST`` is ``400 idempotency_not_supported``:
create and rotate return a secret that must never be stored for replay (§21.2).

Order of checks (§1.6): body and query shape, then the event-type and URL-syntax rules (``422
validation_error``), then the URL policy (``422 webhook_url_not_allowed`` with ``url_rule``; the
URL is never echoed), then the lookup (``404``) and the state checks (``409``). The path ID is
taken as text and parsed after the input checks: a malformed ID is a ``404`` like an unknown or
another tenant's one, recorded as R17 without the value.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

import uuid
from collections.abc import Callable
from enum import StrEnum
from typing import Annotated, Any, NoReturn

from fastapi import APIRouter, Depends, Response

from agentpay.application.context import AdminContext
from agentpay.application.errors import (
    ApplicationError,
    InvalidWebhookEventTypesError,
    InvariantViolationError,
    WebhookEndpointDisabledError,
    WebhookEndpointLimitReachedError,
    WebhookEndpointNotFoundError,
    WebhookEndpointUrlConflictError,
    WebhookSecretRotationConflictError,
)
from agentpay.application.record_rejection import canonical_uuid
from agentpay.application.webhook_views import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    MIN_PAGE_SIZE,
    normalise_event_types,
)
from agentpay.audit.actions import ResourceType
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode
from agentpay.events.webhook_delivery import DeliveryStatus, EndpointStatus
from agentpay.events.webhook_targets import InvalidWebhookUrl, WebhookUrlNotAllowed, normalise_url
from agentpay.events.webhooks import MAX_ACTIVE_ENDPOINTS, WEBHOOK_EVENT_TYPES
from apps.api.errors import ProblemError
from apps.api.openapi_docs import (
    cursor_parameter,
    enum_query_parameter,
    json_request_body,
    limit_parameter,
    openapi_input,
    query_parameter,
)
from apps.api.pagination import (
    InvalidCursorError,
    decode_webhook_delivery_cursor,
    decode_webhook_endpoint_cursor,
    encode_webhook_delivery_cursor,
    encode_webhook_endpoint_cursor,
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
from apps.api.services import WebhookServices
from apps.api.use_case_errors import not_found_problem
from apps.api.webhook_schemas import (
    IssuedWebhookEndpointResponse,
    RegisterWebhookEndpointRequest,
    RotateWebhookSecretRequest,
    WebhookDeliveryListResponse,
    WebhookDeliveryResponse,
    WebhookEndpointListResponse,
    WebhookEndpointResponse,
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
    404: {"description": "No such webhook endpoint in the caller's tenant", **_PROBLEM},
}
_CONFLICT: dict[int | str, dict[str, Any]] = {409: {"description": "Conflict", **_PROBLEM}}
_BAD_CURSOR: dict[int | str, dict[str, Any]] = {400: {"description": "Invalid cursor", **_PROBLEM}}

_ENDPOINT_LIST_QUERY = frozenset({"status", "limit", "cursor"})
_DELIVERY_LIST_QUERY = frozenset({"status", "event_type", "limit", "cursor"})
_NO_STORE = "no-store"
_EVENT_TYPE_VALUES = [event_type.value for event_type in WEBHOOK_EVENT_TYPES]

_ENDPOINT_LIST_DOCS = openapi_input(
    parameters=[
        enum_query_parameter("status", EndpointStatus, "Only endpoints in this state."),
        limit_parameter(minimum=MIN_PAGE_SIZE, maximum=MAX_PAGE_SIZE, default=DEFAULT_PAGE_SIZE),
        cursor_parameter(),
    ]
)
_DELIVERY_LIST_DOCS = openapi_input(
    parameters=[
        enum_query_parameter("status", DeliveryStatus, "Only deliveries in this state."),
        query_parameter(
            "event_type",
            {"type": "string", "enum": _EVENT_TYPE_VALUES},
            "Only deliveries of this event type.",
        ),
        limit_parameter(minimum=MIN_PAGE_SIZE, maximum=MAX_PAGE_SIZE, default=DEFAULT_PAGE_SIZE),
        cursor_parameter(),
    ]
)
_REGISTER_DOCS = openapi_input(
    request_body=json_request_body(RegisterWebhookEndpointRequest, required=True)
)
_ROTATE_DOCS = openapi_input(
    request_body=json_request_body(RotateWebhookSecretRequest, required=True)
)


def webhook_endpoints_router(
    tenant_admin: Callable[..., AdminContext], services: WebhookServices | None
) -> APIRouter:
    """``services`` is ``None`` only in an application built without webhook wiring, whose
    ``tenant_admin`` dependency fails closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/webhook-endpoints", tags=["webhook-endpoints"])
    record = None if services is None else services.record_rejection

    def wired() -> WebhookServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("webhook endpoints are not wired")
        return services

    def not_found(given: AdminRequest[AdminContext], requested: str) -> NoReturn:
        wired().record_rejection.not_found(
            given.caller.tenant_id,
            given.caller.actor,
            requested,
            given.origin,
            resource_type=ResourceType.WEBHOOK_ENDPOINT,
        )
        raise not_found_problem(given.origin)

    def endpoint_id_of(given: AdminRequest[AdminContext], requested: str) -> uuid.UUID:
        parsed = canonical_uuid(requested)
        if parsed is None:
            not_found(given, requested)
        return parsed

    register_input = admin_input(tenant_admin, InputRules(BodyRule.JSON_OBJECT), record)
    list_input = admin_input(
        tenant_admin, InputRules(BodyRule.IGNORED, query_fields=_ENDPOINT_LIST_QUERY), record
    )
    read_input = admin_input(tenant_admin, InputRules(BodyRule.IGNORED), record)
    deliveries_input = admin_input(
        tenant_admin, InputRules(BodyRule.IGNORED, query_fields=_DELIVERY_LIST_QUERY), record
    )
    disable_input = admin_input(tenant_admin, InputRules(BodyRule.EMPTY), record)
    rotate_input = admin_input(tenant_admin, InputRules(BodyRule.JSON_OBJECT), record)

    @router.post(
        "",
        status_code=201,
        summary="Register a webhook endpoint; its signing secret is shown once.",
        responses={**_WRITE_ERRORS, **_CONFLICT},
        openapi_extra=_REGISTER_DOCS,
    )
    def register_webhook_endpoint(
        given: Annotated[AdminRequest[AdminContext], Depends(register_input)], response: Response
    ) -> IssuedWebhookEndpointResponse:
        body = validate_body(RegisterWebhookEndpointRequest, given.body, given.origin)
        _check_registration_syntax(body, given)
        try:
            issued = wired().register_webhook_endpoint(
                given.caller, url=body.url, event_types=body.event_types
            )
        except WebhookUrlNotAllowed as refused:
            raise _url_not_allowed(refused, given) from None
        except (InvalidWebhookEventTypesError, InvalidWebhookUrl):  # pragma: no cover
            # Checked above with the same rules; kept so a drift is a 422, never a 500.
            raise validation_error(
                given.origin, [error_item(["body"], "The request is not valid.", "value_error")]
            ) from None
        except ApplicationError as error:
            raise _conflict(error, given) from None
        response.headers["Location"] = (
            f"/v1/webhook-endpoints/{issued.endpoint.webhook_endpoint_id}"
        )
        response.headers["Cache-Control"] = _NO_STORE
        return IssuedWebhookEndpointResponse.issued(issued)

    @router.get(
        "",
        summary="List the tenant's webhook endpoints, newest first, by keyset cursor.",
        responses={**_AUTH_ERRORS, **_BAD_CURSOR},
        openapi_extra=_ENDPOINT_LIST_DOCS,
    )
    def list_webhook_endpoints(
        given: Annotated[AdminRequest[AdminContext], Depends(list_input)], response: Response
    ) -> WebhookEndpointListResponse:
        errors: list[dict[str, Any]] = []
        status = _enum_filter(EndpointStatus, given, "status", errors)
        limit = _limit(given, errors)
        if errors:
            raise validation_error(given.origin, errors)
        status_value = None if status is None else status.value
        after = None
        cursor = given.query.get("cursor")
        if cursor is not None:
            try:
                after = decode_webhook_endpoint_cursor(cursor, status_value)
            except InvalidCursorError:
                raise _invalid_cursor(given) from None
        page = wired().list_webhook_endpoints(
            given.caller.tenant_id, status=status, after=after, limit=limit
        )
        next_cursor = None
        if page.has_more and page.items:
            last = page.items[-1]
            next_cursor = encode_webhook_endpoint_cursor(
                last.created_at, last.webhook_endpoint_id, status_value
            )
        response.headers["Cache-Control"] = _NO_STORE
        return WebhookEndpointListResponse(
            data=[WebhookEndpointResponse.of(item) for item in page.items], next_cursor=next_cursor
        )

    @router.get(
        "/{webhook_endpoint_id}",
        summary="One webhook endpoint of the caller's tenant (never its secret).",
        responses={**_AUTH_ERRORS, **_NOT_FOUND},
    )
    def get_webhook_endpoint(
        webhook_endpoint_id: str,
        given: Annotated[AdminRequest[AdminContext], Depends(read_input)],
        response: Response,
    ) -> WebhookEndpointResponse:
        target = endpoint_id_of(given, webhook_endpoint_id)
        try:
            view = wired().get_webhook_endpoint(given.caller.tenant_id, target)
        except WebhookEndpointNotFoundError:
            not_found(given, webhook_endpoint_id)
        response.headers["Cache-Control"] = _NO_STORE
        return WebhookEndpointResponse.of(view)

    @router.get(
        "/{webhook_endpoint_id}/deliveries",
        summary="Delivery attempts of one webhook endpoint, newest first.",
        responses={**_AUTH_ERRORS, **_NOT_FOUND, **_BAD_CURSOR},
        openapi_extra=_DELIVERY_LIST_DOCS,
    )
    def list_webhook_deliveries(
        webhook_endpoint_id: str,
        given: Annotated[AdminRequest[AdminContext], Depends(deliveries_input)],
        response: Response,
    ) -> WebhookDeliveryListResponse:
        errors: list[dict[str, Any]] = []
        status = _enum_filter(DeliveryStatus, given, "status", errors)
        event_type = given.query.get("event_type")
        if event_type is not None and event_type not in _EVENT_TYPE_VALUES:
            errors.append(
                error_item(
                    ["query", "event_type"], "Must be an event type of API_SPEC §21.6.1.", "enum"
                )
            )
        limit = _limit(given, errors)
        if errors:
            raise validation_error(given.origin, errors)
        status_value = None if status is None else status.value
        after = None
        cursor = given.query.get("cursor")
        if cursor is not None:
            try:
                after = decode_webhook_delivery_cursor(cursor, status_value, event_type)
            except InvalidCursorError:
                raise _invalid_cursor(given) from None
        target = endpoint_id_of(given, webhook_endpoint_id)
        try:
            page = wired().list_webhook_deliveries(
                given.caller.tenant_id,
                target,
                status=status,
                event_type=event_type,
                after=after,
                limit=limit,
            )
        except WebhookEndpointNotFoundError:
            not_found(given, webhook_endpoint_id)
        next_cursor = None
        if page.has_more and page.items:
            last = page.items[-1]
            next_cursor = encode_webhook_delivery_cursor(
                last.created_at, last.delivery_id, status_value, event_type
            )
        response.headers["Cache-Control"] = _NO_STORE
        return WebhookDeliveryListResponse(
            data=[WebhookDeliveryResponse.of(item) for item in page.items], next_cursor=next_cursor
        )

    @router.post(
        "/{webhook_endpoint_id}/disable",
        summary="Disable a webhook endpoint (terminal); pending deliveries are cancelled.",
        responses={**_WRITE_ERRORS, **_NOT_FOUND},
    )
    def disable_webhook_endpoint(
        webhook_endpoint_id: str,
        given: Annotated[AdminRequest[AdminContext], Depends(disable_input)],
        response: Response,
    ) -> WebhookEndpointResponse:
        target = endpoint_id_of(given, webhook_endpoint_id)
        try:
            view = wired().disable_webhook_endpoint(given.caller, target)
        except WebhookEndpointNotFoundError:
            not_found(given, webhook_endpoint_id)
        response.headers["Cache-Control"] = _NO_STORE
        return WebhookEndpointResponse.of(view)

    @router.post(
        "/{webhook_endpoint_id}/rotate-secret",
        status_code=201,
        summary="Issue a new signing secret (shown once); the old one signs for one more hour.",
        responses={**_WRITE_ERRORS, **_NOT_FOUND, **_CONFLICT},
        openapi_extra=_ROTATE_DOCS,
    )
    def rotate_webhook_secret(
        webhook_endpoint_id: str,
        given: Annotated[AdminRequest[AdminContext], Depends(rotate_input)],
        response: Response,
    ) -> IssuedWebhookEndpointResponse:
        body = validate_body(RotateWebhookSecretRequest, given.body, given.origin)
        current_secret_id = canonical_uuid(body.current_secret_id)
        if current_secret_id is None:
            raise validation_error(
                given.origin,
                [
                    error_item(
                        ["body", "current_secret_id"],
                        "Must be a lowercase hyphenated UUID.",
                        "uuid_parsing",
                    )
                ],
            )
        target = endpoint_id_of(given, webhook_endpoint_id)
        try:
            issued = wired().rotate_webhook_secret(
                given.caller, target, current_secret_id=current_secret_id
            )
        except WebhookEndpointNotFoundError:
            not_found(given, webhook_endpoint_id)
        except ApplicationError as error:
            raise _conflict(error, given) from None
        response.headers["Cache-Control"] = _NO_STORE
        return IssuedWebhookEndpointResponse.issued(issued)

    return router


def _check_registration_syntax(
    body: RegisterWebhookEndpointRequest, given: AdminRequest[AdminContext]
) -> None:
    """Step 6 ``validation_error`` for both members before the URL policy runs (§21.2)."""
    errors: list[dict[str, Any]] = []
    try:
        normalise_url(body.url)
    except InvalidWebhookUrl as error:
        errors.append(error_item(["body", "url"], str(error), "value_error"))
    try:
        normalise_event_types(body.event_types)
    except InvalidWebhookEventTypesError as error:
        errors.append(error_item(["body", "event_types"], str(error), "value_error"))
    if errors:
        raise validation_error(given.origin, errors)


def _url_not_allowed(
    refused: WebhookUrlNotAllowed, given: AdminRequest[AdminContext]
) -> ProblemError:
    return problem(
        ProblemCode.WEBHOOK_URL_NOT_ALLOWED,
        422,
        "The webhook URL is not allowed by the registration policy.",
        given.origin,
        url_rule=refused.rule.value,
    )


def _conflict(error: ApplicationError, given: AdminRequest[AdminContext]) -> ProblemError:
    """``409`` for a mapped webhook conflict. A bug or an unmapped error is re-raised so it
    becomes a ``500``, never a client error."""
    if isinstance(error, InvariantViolationError):
        raise error
    if isinstance(error, WebhookEndpointLimitReachedError):
        return problem(
            ProblemCode.WEBHOOK_ENDPOINT_LIMIT_REACHED,
            409,
            f"The tenant already has {MAX_ACTIVE_ENDPOINTS} active webhook endpoints.",
            given.origin,
            max_active_endpoints=MAX_ACTIVE_ENDPOINTS,
        )
    if isinstance(error, WebhookEndpointUrlConflictError):
        return problem(
            ProblemCode.WEBHOOK_ENDPOINT_URL_CONFLICT,
            409,
            "An active webhook endpoint of the tenant already has this URL.",
            given.origin,
        )
    if isinstance(error, WebhookEndpointDisabledError):
        return problem(
            ProblemCode.WEBHOOK_ENDPOINT_DISABLED,
            409,
            "The webhook endpoint is disabled.",
            given.origin,
        )
    if isinstance(error, WebhookSecretRotationConflictError):
        return problem(
            ProblemCode.WEBHOOK_SECRET_ROTATION_CONFLICT,
            409,
            "The secret named is not the endpoint's current secret.",
            given.origin,
        )
    raise error


def _invalid_cursor(given: AdminRequest[AdminContext]) -> ProblemError:
    return problem(
        ProblemCode.INVALID_CURSOR,
        400,
        "The cursor is malformed or was issued for different filters.",
        given.origin,
    )


def _enum_filter[E: StrEnum](
    kind: type[E], given: AdminRequest[AdminContext], name: str, errors: list[dict[str, Any]]
) -> E | None:
    raw = given.query.get(name)
    if raw is None:
        return None
    try:
        return kind(raw)
    except ValueError:
        allowed = ", ".join(member.value for member in kind)
        errors.append(error_item(["query", name], f"Must be one of {allowed}.", "enum"))
        return None


def _limit(given: AdminRequest[AdminContext], errors: list[dict[str, Any]]) -> int:
    raw = given.query.get("limit")
    if raw is None:
        return DEFAULT_PAGE_SIZE
    # Digits only: no sign, space, exponent or fraction; then the range.
    limit = int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 3 else 0
    if not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
        errors.append(
            error_item(
                ["query", "limit"],
                f"Must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}.",
                "range",
            )
        )
    return limit
