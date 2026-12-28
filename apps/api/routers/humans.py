"""``GET /v1/humans/me``: the calling human's identity and server-side roles (API_SPEC
§19.10; ADR-168).

Any verified human with a principal row gets ``200``, whatever its roles; a token whose
subject the CLI never seeded is ``403 insufficient_role`` (``required_role: approver``,
recorded as a tenantless security event), and any agent credential is ``403
principal_type_not_allowed`` (R12), both from the access dependency. No query parameter is
accepted: a server-owned name is ``422 forbidden_field`` (R18), any other ``422
validation_error``. The body is read from the principal authentication resolved from
PostgreSQL on this request, never from token claims, and is sent with ``Cache-Control:
no-store``. It describes the caller and authorizes nothing.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response

from agentpay.application.get_current_human import CurrentHumanContext, get_current_human
from agentpay.application.record_rejection import RecordRejection
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE
from apps.api.audit_schemas import CurrentHumanResponse
from apps.api.request_input import AdminRequest, BodyRule, InputRules, admin_input

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}


def humans_router(
    current_human_access: Callable[..., CurrentHumanContext], record: RecordRejection | None
) -> APIRouter:
    """``record`` is ``None`` only in an application built without identity wiring, whose
    access dependency fails closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/humans", tags=["humans"])
    me_input = admin_input(current_human_access, InputRules(BodyRule.IGNORED), record)

    @router.get(
        "/me",
        summary="The calling human: principal ID, subject, tenant and server-side roles.",
        responses={
            200: {"model": CurrentHumanResponse, "description": "The caller"},
            401: {"description": "Missing or unusable credential", **_PROBLEM},
            403: {"description": "An agent, or a person with no principal row", **_PROBLEM},
            422: {"description": "A query parameter was sent", **_PROBLEM},
            503: {"description": "Authentication cannot complete", **_PROBLEM},
        },
    )
    def get_me(
        given: Annotated[AdminRequest[CurrentHumanContext], Depends(me_input)],
    ) -> Response:
        body = CurrentHumanResponse.of(get_current_human(given.caller))
        return Response(
            content=body.model_dump_json(),
            status_code=200,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    return router
