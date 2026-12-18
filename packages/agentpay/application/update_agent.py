"""Update an agent's name or status (DATA_MODEL §9.4, API_SPEC §6.8)."""

from __future__ import annotations

import uuid
from dataclasses import replace

from agentpay.application.context import AdminContext
from agentpay.application.errors import (
    AgentNotFoundError,
    AgentRevokedError,
    InvariantViolationError,
)
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.views import AgentView, agent_view
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.identity.agents import AgentStatus, compute_agent_changes, validate_patch


class UpdateAgent:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock, ids: IdGenerator) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids

    def __call__(
        self,
        context: AdminContext,
        agent_id: uuid.UUID,
        *,
        name: str | None = None,
        status: AgentStatus | None = None,
    ) -> AgentView:
        """Apply the changed fields under the agent-row lock; no change means no write.

        Input is checked before any read (``ValueError``, ``InvalidNameError``,
        ``IllegalAgentTransitionError``); then ``AgentNotFoundError``, ``AgentRevokedError``,
        ``AgentNameConflictError``.
        """
        validate_patch(name, status)
        tenant_id = context.tenant_id
        now = self._clock.now()
        with self._uow_factory() as uow:
            agent = uow.agents.lock(tenant_id, agent_id)
            if agent is None:
                raise AgentNotFoundError()
            if agent.status is AgentStatus.REVOKED:
                raise AgentRevokedError()
            changes = compute_agent_changes(agent.name, agent.status, name=name, status=status)
            if not changes.is_empty:
                updated = uow.agents.update(
                    tenant_id,
                    agent_id,
                    expected_status=agent.status,
                    name=changes.name,
                    status=changes.status,
                    updated_at=now,
                )
                if not updated:
                    raise InvariantViolationError("the locked agent was not updated")
                agent = replace(agent, name=changes.name, status=changes.status, updated_at=now)
                uow.audit_events.add(
                    AuditRecord(
                        id=self._ids.new_id(),
                        tenant_id=tenant_id,
                        created_at=now,
                        actor=context.actor,
                        action=AuditAction.AGENT_UPDATED,
                        resource_type=ResourceType.AGENT,
                        resource_id=agent_id,
                        correlation_id=context.correlation_id,
                        metadata={"changes": changes.as_audit_changes()},
                    )
                )
            # Read under the agent lock, which rotation also takes, so it is the current one.
            found = uow.agents.get_with_current_credential(tenant_id, agent_id)
            if found is None:
                raise InvariantViolationError("a locked agent has no current credential")
            uow.commit()
        return agent_view(agent, found[1], now)
