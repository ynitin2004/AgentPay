"""Authenticated principals. ``HumanPrincipal`` and roles arrive with human auth (M1-16)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from agentpay.identity.agents import AgentStatus
from agentpay.identity.scopes import Scope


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
