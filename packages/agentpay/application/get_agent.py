"""Read one agent in the caller's tenant (DATA_MODEL §9.9, API_SPEC §6.7)."""

from __future__ import annotations

import uuid

from agentpay.application.errors import AgentNotFoundError
from agentpay.application.ports import Clock
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.views import AgentView, agent_view


class GetAgent:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentView:
        """Raises ``AgentNotFoundError`` for an unknown ID or another tenant's agent alike."""
        with self._uow_factory() as uow:
            found = uow.agents.get_with_current_credential(tenant_id, agent_id)
            uow.commit()
        if found is None:
            raise AgentNotFoundError()
        return agent_view(*found, self._clock.now())
