"""Revoke an agent and its credentials (DATA_MODEL §9.5, API_SPEC §6.9)."""

from __future__ import annotations

import uuid
from dataclasses import replace

from agentpay.application.context import AdminContext
from agentpay.application.errors import AgentNotFoundError, InvariantViolationError
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.views import AgentView, agent_view
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.identity.agents import AgentStatus, require_transition
from agentpay.identity.credentials import RevocationReason


class RevokeAgent:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock, ids: IdGenerator) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids

    def __call__(self, context: AdminContext, agent_id: uuid.UUID) -> AgentView:
        """Revoke under the agent-row lock. Already revoked: no write, no audit row."""
        tenant_id = context.tenant_id
        now = self._clock.now()
        with self._uow_factory() as uow:
            agent = uow.agents.lock(tenant_id, agent_id)
            if agent is None:
                raise AgentNotFoundError()
            if agent.status is AgentStatus.REVOKED:
                found = uow.agents.get_with_current_credential(tenant_id, agent_id)
                if found is None:
                    raise InvariantViolationError("a locked agent has no current credential")
                uow.commit()
                return agent_view(*found, now)
            require_transition(agent.status, AgentStatus.REVOKED)
            # A non-revoked agent has exactly one non-revoked credential, its current one
            # (ID-2, ID-3): rotation marks the old row ROTATED, so it is no longer current.
            locked = uow.credentials.lock_unrevoked(tenant_id, agent_id)
            if len(locked) != 1:
                raise InvariantViolationError("a non-revoked agent must have one live credential")
            (current,) = locked
            if not uow.agents.revoke(tenant_id, agent_id, now):
                raise InvariantViolationError("the locked agent was not revoked")
            revoked_ids = uow.credentials.revoke_for_agent(tenant_id, agent_id, now)
            if revoked_ids != [current.id]:
                raise InvariantViolationError("revoked credentials differ from the locked set")
            uow.audit_events.add(
                AuditRecord(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=context.actor,
                    action=AuditAction.AGENT_REVOKED,
                    resource_type=ResourceType.AGENT,
                    resource_id=agent_id,
                    correlation_id=context.correlation_id,
                    metadata={"revoked_credential_ids": [str(current.id)]},
                )
            )
            uow.commit()
        revoked_agent = replace(agent, status=AgentStatus.REVOKED, revoked_at=now, updated_at=now)
        revoked_current = replace(
            current, revoked_at=now, revocation_reason=RevocationReason.AGENT_REVOKED
        )
        return agent_view(revoked_agent, revoked_current, now)
