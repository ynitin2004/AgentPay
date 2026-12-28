"""``POST /v1/authorizations/{grant_id}/execute`` and ``/revoke`` (API_SPEC §17.4, §17.6, §17.8;
DATA_MODEL §19.9.2, §19.9.3).

Execute is for the agent the grant is bound to, with ``execution:create``: a human is ``403
principal_type_not_allowed``, a missing scope ``403 insufficient_scope``. Then, in API_SPEC §1.6
order: media type, ``Idempotency-Key`` (required: ``400 idempotency_key_required`` /
``invalid_idempotency_key``), server-owned members (``422 forbidden_field``; ``grant_token`` is
allowed here and nowhere else), the body's shape (here) and rules (use case), and only then the
grant (``404``). A ``202`` carries the Execution representation with ``status: PENDING`` and
``Location: /v1/executions/{execution_id}``; the body is the bytes the use case stored, so a
replay is byte-identical and carries ``Idempotency-Replayed: true``. The token is never echoed,
logged or stored: it reaches the use case wrapped in ``Secret``.

Revoke is for the bound agent with ``execution:create`` or a human ``tenant_admin`` or
``approver`` of the grant's tenant (ADR-115). No body, no ``Idempotency-Key``; revoking a
``REVOKED`` grant is ``200`` with the current representation.

For both, another agent's grant, another tenant's, an unknown ID and a non-UUID path are one
``404`` with an R17 record naming ``authorization_grant`` and, when the path holds a canonical
UUID, that ID (ADR-137, DATA_MODEL §9.8). Tenant and agent always come from the credential or
token.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response

from agentpay.application.context import AdminContext, AgentContext, RequestOrigin
from agentpay.application.errors import (
    ApplicationError,
    GrantNotFoundError,
    InvalidExecutionRequestError,
)
from agentpay.application.execute_grant import ExecutionDraft, build_execution_input
from agentpay.application.record_rejection import canonical_uuid
from agentpay.application.revoke_grant import RevokerContext
from agentpay.audit.actions import ResourceType
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE
from agentpay.domain.secret import Secret
from apps.api.errors import ProblemError
from apps.api.grant_schemas import ExecuteGrantBody, ExecutionResponse, GrantResponse, render_grant
from apps.api.openapi_docs import idempotency_key_header, json_request_body, openapi_input
from apps.api.request_input import (
    AdminRequest,
    BodyRule,
    InputRules,
    admin_input,
    error_item,
    validate_body,
    validation_error,
)
from apps.api.services import GrantServices
from apps.api.use_case_errors import grant_refusal_problem, not_found_problem

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}
_EXECUTE_ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"description": "Idempotency-Key missing or invalid", **_PROBLEM},
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {
        "description": "Not an agent with execution:create, or the grant token does not match",
        **_PROBLEM,
    },
    404: {"description": "No such grant of this agent", **_PROBLEM},
    409: {
        "description": "Key reused or in progress, binding mismatch, grant not usable"
        " (grant_status), or denied or cancelled by re-evaluation",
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
_EXECUTE_DOCS = openapi_input(
    parameters=[idempotency_key_header()],
    request_body=json_request_body(ExecuteGrantBody, required=True),
)
_REVOKE_ERRORS: dict[int | str, dict[str, Any]] = {
    400: {"description": "Idempotency-Key sent (not accepted here)", **_PROBLEM},
    401: {"description": "Missing or unusable credential", **_PROBLEM},
    403: {
        "description": "Agent without execution:create, or human without tenant_admin or approver",
        **_PROBLEM,
    },
    404: {"description": "No such grant visible to the caller", **_PROBLEM},
    409: {
        "description": "Claimed, consumed or expired (grant_status, request_status)",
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


def authorizations_router(
    execute_access: Callable[..., AgentContext],
    revoke_access: Callable[..., AgentContext | AdminContext],
    services: GrantServices | None,
) -> APIRouter:
    """``services`` is ``None`` only in an application built without grant wiring, whose access
    dependencies fail closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/authorizations", tags=["authorizations"])
    record = None if services is None else services.record_rejection

    def wired() -> GrantServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("grants are not wired")
        return services

    def grant_not_found(
        caller: AgentContext | AdminContext, grant_id: str, origin: RequestOrigin
    ) -> ProblemError:
        wired().record_rejection.not_found(
            caller.tenant_id, caller.actor, grant_id, origin, ResourceType.AUTHORIZATION_GRANT
        )
        return not_found_problem(origin)

    execute_input = admin_input(
        execute_access,
        InputRules(
            BodyRule.JSON_OBJECT,
            allowed_owned_fields=frozenset({"grant_token"}),
            idempotency_key_required=True,
        ),
        record,
    )

    @router.post(
        "/{grant_id}/execute",
        status_code=202,
        summary="Claim execution with a grant; the worker calls the merchant later.",
        responses={
            202: {"model": ExecutionResponse, "description": "Claimed; status PENDING"},
            **_EXECUTE_ERRORS,
        },
        openapi_extra=_EXECUTE_DOCS,
    )
    def execute_grant(
        grant_id: str, given: Annotated[AdminRequest[AgentContext], Depends(execute_input)]
    ) -> Response:
        origin = given.origin
        body = validate_body(ExecuteGrantBody, given.body, origin)
        if given.idempotency_key is None:  # pragma: no cover - the input rules require it
            raise RuntimeError("the idempotency key was not checked")
        draft = ExecutionDraft(
            grant_token=Secret(body.grant_token),
            merchant_id=body.merchant_id,
            amount_minor=body.amount_minor,
            currency=body.currency,
        )
        parsed = canonical_uuid(grant_id)
        try:
            if parsed is None:
                # Body rules come before the lookup (API_SPEC §1.6 step 6 before step 7).
                build_execution_input(draft)
                raise GrantNotFoundError()
            claim = wired().execute_grant(given.caller, parsed, given.idempotency_key, draft)
        except InvalidExecutionRequestError as error:
            # error.message names the broken rule and never quotes the value.
            raise validation_error(
                origin, [error_item(["body", error.field], str(error), "value_error")]
            ) from None
        except GrantNotFoundError:
            raise grant_not_found(given.caller, grant_id, origin) from None
        except ApplicationError as error:
            raise grant_refusal_problem(error, origin) from None
        headers = {"Location": f"/v1/executions/{claim.execution_id}"}
        if claim.replayed:
            headers["Idempotency-Replayed"] = "true"
        return Response(
            content=claim.body, status_code=202, media_type="application/json", headers=headers
        )

    revoke_input = admin_input(revoke_access, InputRules(BodyRule.EMPTY), record)

    @router.post(
        "/{grant_id}/revoke",
        summary="Revoke an unused grant: the purchase is cancelled and its budget hold released.",
        responses={
            200: {"model": GrantResponse, "description": "Revoked (or already revoked)"},
            **_REVOKE_ERRORS,
        },
    )
    def revoke_grant(
        grant_id: str,
        given: Annotated[AdminRequest[AgentContext | AdminContext], Depends(revoke_input)],
    ) -> Response:
        origin = given.origin
        caller = given.caller
        if isinstance(caller, AgentContext):
            revoker = RevokerContext.of_agent(caller)
        else:
            # The access dependency allowed tenant_admin or approver in this tenant (ADR-115).
            revoker = RevokerContext(
                tenant_id=caller.tenant_id,
                actor=caller.actor,
                agent_id=None,
                correlation_id=caller.correlation_id,
            )
        parsed = canonical_uuid(grant_id)
        try:
            if parsed is None:
                raise GrantNotFoundError()
            view = wired().revoke_grant(revoker, parsed)
        except GrantNotFoundError:
            raise grant_not_found(caller, grant_id, origin) from None
        except ApplicationError as error:
            raise grant_refusal_problem(error, origin) from None
        return Response(content=render_grant(view), status_code=200, media_type="application/json")

    return router
