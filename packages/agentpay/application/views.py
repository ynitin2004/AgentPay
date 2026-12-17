"""What the identity use cases return: the Tenant (API_SPEC §6.3) and Agent (§6.7)
representations."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from agentpay.application.repositories import AgentRow, CredentialRow
from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import CredentialStatus, credential_status
from agentpay.identity.scopes import Scope
from agentpay.identity.tenants import TenantStatus


@dataclass(frozen=True, slots=True)
class TenantView:
    """The ``201`` body of API_SPEC §6.3."""

    tenant_id: uuid.UUID
    name: str
    status: TenantStatus
    created_at: datetime


@dataclass(frozen=True, slots=True)
class CredentialView:
    credential_id: uuid.UUID
    status: CredentialStatus
    scopes: tuple[Scope, ...]
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None


@dataclass(frozen=True, slots=True)
class AgentView:
    agent_id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    status: AgentStatus
    created_at: datetime
    updated_at: datetime
    revoked_at: datetime | None
    credential: CredentialView
    """The agent's current credential (the one not rotated out)."""


@dataclass(frozen=True, slots=True, eq=False)
class IssuedCredential:
    """A newly issued credential. ``credential`` is the full ``agp_`` value, returned once
    (API_SPEC §3.2); it is never stored and never logged."""

    agent: AgentView
    credential: Secret
    replaced_credential_id: uuid.UUID | None


@dataclass(frozen=True, slots=True)
class AgentPage:
    items: tuple[AgentView, ...]
    has_more: bool


def agent_view(agent: AgentRow, credential: CredentialRow, now: datetime) -> AgentView:
    return AgentView(
        agent_id=agent.id,
        tenant_id=agent.tenant_id,
        name=agent.name,
        status=agent.status,
        created_at=agent.created_at,
        updated_at=agent.updated_at,
        revoked_at=agent.revoked_at,
        credential=CredentialView(
            credential_id=credential.id,
            status=credential_status(credential.revoked_at, credential.expires_at, now),
            scopes=credential.scopes,
            created_at=credential.created_at,
            expires_at=credential.expires_at,
            last_used_at=credential.last_used_at,
        ),
    )
