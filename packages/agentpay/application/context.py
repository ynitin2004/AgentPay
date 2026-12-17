"""Who is calling an administrative use case. Built from the authenticated principal only."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from agentpay.audit.records import Actor


@dataclass(frozen=True, slots=True)
class AdminContext:
    """The caller's tenant (from its server-side membership), its audit actor, and the request's
    correlation ID. Never built from request-body fields (ADR-014, ADR-056)."""

    tenant_id: uuid.UUID
    actor: Actor
    correlation_id: str
