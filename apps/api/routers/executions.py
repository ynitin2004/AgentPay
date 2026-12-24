"""``GET /v1/executions/{execution_id}``: one execution's durable status (API_SPEC §17.5;
DATA_MODEL §19.9.4; ADR-125).

An agent with ``execution:read`` sees only the executions of its own requests (the use case
confines it from the credential); a human with ``tenant_admin`` or ``approver`` sees every
execution of its tenant. A missing scope is ``403 insufficient_scope``, a human without either
role ``403 insufficient_role``. Any query parameter is ``422``. Another agent's execution,
another tenant's, an unknown ID and a non-UUID path are one ``404`` with an R17 record naming
``execution_attempt`` and, when the path holds a canonical UUID, that ID (ADR-137, DATA_MODEL
§9.8).
A successful read writes nothing. There is no list endpoint (§17.5).

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time.
"""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Response

from agentpay.application.context import AdminContext, AgentContext
from agentpay.application.errors import ExecutionNotFoundError
from agentpay.application.record_rejection import canonical_uuid
from agentpay.audit.actions import ResourceType
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE
from apps.api.grant_schemas import ExecutionResponse, render_execution
from apps.api.request_input import AdminRequest, BodyRule, InputRules, admin_input
from apps.api.services import GrantServices
from apps.api.use_case_errors import not_found_problem

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}


def executions_router(
    reader_access: Callable[..., AgentContext | AdminContext], services: GrantServices | None
) -> APIRouter:
    """``services`` is ``None`` only in an application built without grant wiring, whose access
    dependency fails closed (``503``) before any handler runs."""
    router = APIRouter(prefix="/v1/executions", tags=["executions"])
    record = None if services is None else services.record_rejection

    def wired() -> GrantServices:
        if services is None:  # pragma: no cover - unreachable behind the fail-closed access
            raise RuntimeError("executions are not wired")
        return services

    read_input = admin_input(reader_access, InputRules(BodyRule.IGNORED), record)

    @router.get(
        "/{execution_id}",
        summary="One execution visible to the caller, in its current state.",
        responses={
            200: {"model": ExecutionResponse, "description": "The execution"},
            401: {"description": "Missing or unusable credential", **_PROBLEM},
            403: {
                "description": "Agent without execution:read, or human without a role",
                **_PROBLEM,
            },
            404: {"description": "No such execution visible to the caller", **_PROBLEM},
            422: {"description": "Unknown or forbidden query parameter", **_PROBLEM},
            503: {"description": "Authentication cannot complete", **_PROBLEM},
        },
    )
    def get_execution(
        execution_id: str,
        given: Annotated[AdminRequest[AgentContext | AdminContext], Depends(read_input)],
    ) -> Response:
        parsed = canonical_uuid(execution_id)
        view = None
        if parsed is not None:
            try:
                view = wired().get_execution(given.caller, parsed)
            except ExecutionNotFoundError:
                view = None
        if view is None:
            caller = given.caller
            wired().record_rejection.not_found(
                caller.tenant_id,
                caller.actor,
                execution_id,
                given.origin,
                ResourceType.EXECUTION_ATTEMPT,
            )
            raise not_found_problem(given.origin)
        return Response(
            content=render_execution(view), status_code=200, media_type="application/json"
        )

    return router
