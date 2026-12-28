"""``POST /v1/tenants`` (API_SPEC §6.3): a human with the ``platform_admin`` flag creates a
tenant. No read endpoint exists in M1, so there is no ``Location`` header.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time, and it refers to the dependency passed to ``tenants_router``.
"""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends

from agentpay.application.context import PlatformAdminContext
from agentpay.application.errors import ApplicationError
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE
from apps.api.openapi_docs import json_request_body, openapi_input
from apps.api.request_input import AdminRequest, BodyRule, InputRules, admin_input, validate_body
from apps.api.schemas import CreateTenantRequest, TenantResponse
from apps.api.services import IdentityAdminServices
from apps.api.use_case_errors import INPUT_RULE_ERRORS, conflict_problem, input_rule_problem

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}


def tenants_router(
    platform_admin: Callable[..., PlatformAdminContext], services: IdentityAdminServices | None
) -> APIRouter:
    """``services`` is ``None`` only in an application built without identity wiring, whose
    ``platform_admin`` dependency fails closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/tenants", tags=["tenants"])
    create_input = admin_input(
        platform_admin,
        InputRules(BodyRule.JSON_OBJECT),
        None if services is None else services.record_rejection,
    )

    @router.post(
        "",
        status_code=201,
        summary="Create a tenant (platform admin only).",
        responses={
            400: {"description": "Idempotency-Key is not accepted", **_PROBLEM},
            401: {"description": "Missing or unusable credential", **_PROBLEM},
            403: {"description": "Not a human with the platform_admin flag", **_PROBLEM},
            409: {"description": "Tenant name already in use", **_PROBLEM},
            413: {"description": "Body too large", **_PROBLEM},
            415: {"description": "Body is not application/json", **_PROBLEM},
            422: {"description": "Server-owned field or invalid input", **_PROBLEM},
            503: {"description": "Authentication cannot complete", **_PROBLEM},
        },
        openapi_extra=openapi_input(
            request_body=json_request_body(CreateTenantRequest, required=True)
        ),
    )
    def create_tenant(
        given: Annotated[AdminRequest[PlatformAdminContext], Depends(create_input)],
    ) -> TenantResponse:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("identity administration is not wired")
        body = validate_body(CreateTenantRequest, given.body, given.origin)
        try:
            tenant = services.create_tenant(given.caller, name=body.name)
        except INPUT_RULE_ERRORS as error:
            raise input_rule_problem(error, given.origin) from None
        except ApplicationError as error:
            raise conflict_problem(error, given.origin) from None
        return TenantResponse.of(tenant)

    return router
