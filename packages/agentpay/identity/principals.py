"""Authenticated principals: an agent proven by its credential, a human by a verified JWT."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from agentpay.identity.agents import AgentStatus
from agentpay.identity.human_tokens import check_human_identifier
from agentpay.identity.scopes import Scope


class Role(StrEnum):
    """Per-tenant human roles, stored as ``tenant_memberships`` columns (ADR-056)."""

    TENANT_ADMIN = "tenant_admin"
    APPROVER = "approver"


@dataclass(frozen=True, slots=True)
class HumanPrincipal:
    """A human proven by a verified JWT (DATA_MODEL §6 "Principal resolution").

    ``issuer`` and ``subject`` come from the verified token; everything else comes from
    ``human_principals`` and ``tenant_memberships``, read on every request, never from a claim
    (ADR-056, ADR-057). A subject with no row is authenticated and holds nothing.
    """

    issuer: str
    subject: str
    human_principal_id: uuid.UUID | None
    tenant_id: uuid.UUID | None
    roles: frozenset[Role]
    platform_admin: bool

    def __post_init__(self) -> None:
        check_human_identifier(self.issuer, "iss")
        check_human_identifier(self.subject, "sub")
        if self.human_principal_id is None and (
            self.tenant_id is not None or self.roles or self.platform_admin
        ):
            raise ValueError("a human with no principal row holds no tenant, role, or flag")
        # tenant_memberships_has_role: a membership row always carries at least one role.
        if (self.tenant_id is None) != (not self.roles):
            raise ValueError("roles are held in a tenant, and a tenant membership has a role")


@dataclass(frozen=True, slots=True)
class AgentPrincipal:
    """An agent proven by its credential. Tenant and agent come from the stored row (ADR-014)."""

    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    credential_id: uuid.UUID
    scopes: tuple[Scope, ...]
    agent_name: str
    agent_status: AgentStatus
    expires_at: datetime
