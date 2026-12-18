"""``POST /v1/purchase-requests`` (API_SPEC §5.2, §6.14).

For an agent with ``purchase:create`` only: a human gets ``403 principal_type_not_allowed`` and
a credential without the scope ``403 insufficient_scope``, both from the access dependency.
Tenant and agent always come from the credential (ADR-014). The checks then run in API_SPEC
§1.6 order: media type, ``Idempotency-Key``, server-owned fields, body shape (here), the
§6.14 rules (use case), and only then the transaction.

A policy decision, ``DENY`` included, is a ``201`` with the stored representation. The body is
the exact bytes the use case stored, so a replay is byte-identical and carries
``Idempotency-Replayed: true``.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response

from agentpay.application.context import AgentContext
from agentpay.application.create_purchase_request import PurchaseDraft
from agentpay.application.errors import (
    CredentialNoLongerValidError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvalidPurchaseRequestError,
)
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode, ProblemDetails
from apps.api.auth import WWW_AUTHENTICATE
from apps.api.errors import ProblemError
from apps.api.purchase_schemas import CreatePurchaseRequestBody, PurchaseRequestResponse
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
from apps.api.services import PurchaseServices

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}
_ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"description": "Idempotency-Key missing or invalid", **_PROBLEM},
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {"description": "Not an agent with purchase:create", **_PROBLEM},
    409: {"description": "Key reused with another payload, or still in progress", **_PROBLEM},
    413: {"description": "Body too large", **_PROBLEM},
    415: {"description": "Body is not application/json", **_PROBLEM},
    422: {"description": "Invalid input", **_PROBLEM},
    503: {"description": "Authentication cannot complete", **_PROBLEM},
}
_REVOKED_DETAIL = "The credential has been revoked."
_EXPIRED_DETAIL = "The credential has expired."


def purchase_requests_router(
    agent_access: Callable[..., AgentContext], services: PurchaseServices | None
) -> APIRouter:
    """``services`` is ``None`` only in an application built without purchase wiring, whose
    ``agent_access`` dependency fails closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/purchase-requests", tags=["purchase-requests"])
    record = None if services is None else services.record_rejection

    def wired() -> PurchaseServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("purchase requests are not wired")
        return services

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

    return router
