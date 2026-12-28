"""Transport schemas of ``GET /v1/audit-events`` (API_SPEC §19.3) and ``GET /v1/humans/me``
(§19.10). Responses only: neither route takes a body.

No ``tenant_id`` on an audit event (always the caller's own), and ``metadata`` is the object the
use case already reduced to the read allow-list. The humans/me body is the caller's own
server-side state; it authorizes nothing.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict

from agentpay.application.get_current_human import CurrentHumanView
from agentpay.application.list_audit_events import AuditEventView
from agentpay.audit.records import audit_timestamp


class _Response(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AuditActorResponse(_Response):
    """``actor_id`` is ``null`` exactly for ``operator`` and ``system``. Clients tolerate actor
    types added later."""

    actor_type: str
    actor_id: str | None


class AuditEventResponse(_Response):
    audit_event_id: str
    occurred_at: str
    actor: AuditActorResponse
    action: str
    resource_type: str | None
    resource_id: str | None
    correlation_id: str
    metadata: dict[str, Any]

    @classmethod
    def of(cls, view: AuditEventView) -> AuditEventResponse:
        return cls(
            audit_event_id=str(view.audit_event_id),
            occurred_at=audit_timestamp(view.occurred_at),
            actor=AuditActorResponse(
                actor_type=view.actor_type,
                actor_id=None if view.actor_id is None else str(view.actor_id),
            ),
            action=view.action,
            resource_type=view.resource_type,
            resource_id=None if view.resource_id is None else str(view.resource_id),
            correlation_id=view.correlation_id,
            metadata=dict(view.metadata),
        )


class AuditEventListResponse(_Response):
    """API_SPEC §1.5 envelope of §19.1."""

    data: list[AuditEventResponse]
    next_cursor: str | None


class CurrentHumanResponse(_Response):
    """API_SPEC §19.10. Not the issuer, any token claim, membership IDs or timestamps."""

    human_principal_id: str
    subject: str
    tenant_id: str | None
    roles: list[str]
    platform_admin: bool

    @classmethod
    def of(cls, view: CurrentHumanView) -> CurrentHumanResponse:
        return cls(
            human_principal_id=str(view.human_principal_id),
            subject=view.subject,
            tenant_id=None if view.tenant_id is None else str(view.tenant_id),
            roles=[role.value for role in view.roles],
            platform_admin=view.platform_admin,
        )
