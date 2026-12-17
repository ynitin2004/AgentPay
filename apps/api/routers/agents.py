"""Agent endpoints under ``/v1/agents``.

M1-05: ``GET /v1/agents/me`` (API_SPEC §6.10). Task M1-06 adds the tenant-admin endpoints to
this router; ``/me`` stays declared before ``/{agent_id}`` so it is never read as an agent ID.

No ``from __future__ import annotations``: FastAPI reads the ``Depends`` inside ``Annotated``
at definition time, and it refers to the dependency passed to ``agents_router``.
"""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from agentpay.audit.records import audit_timestamp
from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE
from agentpay.identity.principals import AgentPrincipal

_PROBLEM: dict[str, Any] = {"content": {PROBLEM_MEDIA_TYPE: {}}}


class PresentedCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    credential_id: str
    scopes: list[str]
    expires_at: str


class AgentIdentity(BaseModel):
    """What the credential holder already knows, plus its scopes. No ``last_used_at``, no
    secret, nothing about other credentials or agents."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str
    tenant_id: str
    name: str
    status: str
    credential: PresentedCredential


def agents_router(authenticated_agent: Callable[..., AgentPrincipal]) -> APIRouter:
    router = APIRouter(prefix="/v1/agents", tags=["agents"])

    @router.get(
        "/me",
        summary="The calling agent's identity and the presented credential's scopes.",
        responses={
            401: {"description": "Missing or unusable credential", **_PROBLEM},
            503: {"description": "Authentication cannot complete", **_PROBLEM},
        },
    )
    def get_me(principal: Annotated[AgentPrincipal, Depends(authenticated_agent)]) -> AgentIdentity:
        # Answered from the authentication read alone (DATA_MODEL §9.6); no further query.
        return AgentIdentity(
            agent_id=str(principal.agent_id),
            tenant_id=str(principal.tenant_id),
            name=principal.agent_name,
            status=principal.agent_status.value,
            credential=PresentedCredential(
                credential_id=str(principal.credential_id),
                scopes=[scope.value for scope in principal.scopes],
                expires_at=audit_timestamp(principal.expires_at),
            ),
        )

    return router
