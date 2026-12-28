"""The calling human's identity and server-side roles (API_SPEC §19.10, ADR-168; DATA_MODEL
§21.3).

Built from the ``HumanPrincipal`` that authentication already resolved from
``human_principals`` and ``tenant_memberships`` on this request: no new read, so the answer
cannot disagree with what any other route checks in the same request. Never from a token claim
(ADR-056), never cached, and it never creates a principal row (ADR-061). It describes the
caller and authorizes nothing.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from agentpay.audit.records import Actor
from agentpay.identity.principals import HumanPrincipal, Role

ROLE_ORDER: tuple[Role, ...] = (Role.TENANT_ADMIN, Role.APPROVER)
"""The fixed order of ``roles`` in the response (API_SPEC §19.10)."""


@dataclass(frozen=True, slots=True)
class CurrentHumanContext:
    """A verified human with a principal row; tenant and roles may be empty. Build it with
    ``of``. ``tenant_id`` names where a rejection of this caller's request is recorded (R18)
    and grants nothing; ``principal`` names the human in a ``security_events`` row when it has
    no tenant (ADR-073)."""

    human_principal_id: uuid.UUID
    tenant_id: uuid.UUID | None
    correlation_id: str
    principal: HumanPrincipal

    @classmethod
    def of(cls, principal: HumanPrincipal, correlation_id: str) -> CurrentHumanContext:
        """``ValueError`` for a human with no principal row; the API refuses that caller
        first (``403 insufficient_role``, ADR-156 (1)) and records it."""
        if principal.human_principal_id is None:
            raise ValueError("the current human needs a principal row")
        return cls(
            human_principal_id=principal.human_principal_id,
            tenant_id=principal.tenant_id,
            correlation_id=correlation_id,
            principal=principal,
        )

    @property
    def actor(self) -> Actor:
        return Actor.human(self.human_principal_id)


@dataclass(frozen=True, slots=True)
class CurrentHumanView:
    human_principal_id: uuid.UUID
    subject: str
    tenant_id: uuid.UUID | None
    roles: tuple[Role, ...]
    platform_admin: bool


def get_current_human(caller: CurrentHumanContext) -> CurrentHumanView:
    principal = caller.principal
    return CurrentHumanView(
        human_principal_id=caller.human_principal_id,
        subject=principal.subject,
        tenant_id=principal.tenant_id,
        roles=tuple(role for role in ROLE_ORDER if role in principal.roles),
        platform_admin=principal.platform_admin,
    )
