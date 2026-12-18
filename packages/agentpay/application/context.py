"""Who is calling a use case, and from which HTTP request. Built from the authenticated
principal and the server-reported request, never from request-body fields."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from agentpay.audit.records import Actor
from agentpay.domain.principals import ActorType
from agentpay.identity.principals import HumanPrincipal, Role


@dataclass(frozen=True, slots=True)
class RequestOrigin:
    """The HTTP request columns of a rejection record (DATA_MODEL §3.7, §11.2).

    The API builds it from the ASGI scope: ``path`` already normalised by
    ``agentpay.audit.records.normalise_request_path`` and ``client_address`` by
    ``client_address_from_peer`` (ADR-068), so neither can stop the record; ``route`` is the
    matched route template, which ``access.denied`` stores as ``path`` (DATA_MODEL §11.1).
    """

    method: str
    path: str
    route: str
    client_address: str | None
    correlation_id: str


@dataclass(frozen=True, slots=True)
class AdminContext:
    """The caller's tenant (from its server-side membership), its audit actor, and the request's
    correlation ID. Never built from request-body fields (ADR-014, ADR-056)."""

    tenant_id: uuid.UUID
    actor: Actor
    correlation_id: str


@dataclass(frozen=True, slots=True)
class AgentContext:
    """An authenticated agent: tenant, agent and the credential it presented, all from the
    verified credential and its stored row (ADR-014), never from the request body."""

    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    credential_id: uuid.UUID
    correlation_id: str

    @property
    def actor(self) -> Actor:
        return Actor.agent(self.agent_id)


@dataclass(frozen=True, slots=True)
class ApproverContext:
    """A human holding ``approver`` in its own tenant (API_SPEC §16.3), from the verified
    principal and its server-side membership only (ADR-056); never from the request body. Build
    it with ``of``, which refuses any principal without the role."""

    tenant_id: uuid.UUID
    human_principal_id: uuid.UUID
    correlation_id: str

    @classmethod
    def of(cls, principal: HumanPrincipal, correlation_id: str) -> ApproverContext:
        """``ValueError`` unless the principal has a row, a tenant and ``approver`` there; the
        API refuses such a caller first (R12, R14) and records it."""
        if (
            principal.human_principal_id is None
            or principal.tenant_id is None
            or Role.APPROVER not in principal.roles
        ):
            raise ValueError("an approver context needs the approver role in a tenant")
        return cls(
            tenant_id=principal.tenant_id,
            human_principal_id=principal.human_principal_id,
            correlation_id=correlation_id,
        )

    @property
    def actor(self) -> Actor:
        return Actor.human(self.human_principal_id)


@dataclass(frozen=True, slots=True)
class PlatformAdminContext:
    """A human holding the server-side ``platform_admin`` flag (ADR-057), its audit actor, and
    the request's correlation ID.

    The flag gives no tenant (API_SPEC §3.1). ``tenant_id`` is the human's own membership
    tenant if it has one, used only to record a rejection of this caller's request (R18);
    it grants nothing there. ``principal`` is the verified human, whose issuer and subject name
    it in a ``security_events`` row when it has no tenant (R18, ADR-073).
    """

    actor: Actor
    correlation_id: str
    tenant_id: uuid.UUID | None
    principal: HumanPrincipal

    def __post_init__(self) -> None:
        if self.actor.actor_type is not ActorType.HUMAN:
            raise ValueError("a platform admin is a human principal")
        if (
            self.actor.actor_id != self.principal.human_principal_id
            or self.tenant_id != self.principal.tenant_id
        ):
            raise ValueError("a platform admin context describes its own principal")
