"""Read an agent's current policy version (API_SPEC §6.12).

An expired current version is still the current one and is returned with ``is_expired``.
A revoked agent's policy stays readable.
"""

from __future__ import annotations

import uuid

from agentpay.application.errors import AgentNotFoundError, PolicyNotFoundError
from agentpay.application.policy_views import PolicyVersionView, policy_version_view
from agentpay.application.ports import Clock
from agentpay.application.unit_of_work import UnitOfWorkFactory


class GetCurrentPolicy:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> PolicyVersionView:
        """Raises ``AgentNotFoundError`` for an unknown or other-tenant agent, and
        ``PolicyNotFoundError`` for an agent of the tenant with no version yet."""
        with self._uow_factory() as uow:
            agent = uow.agents.get(tenant_id, agent_id)
            current = None if agent is None else uow.policy_versions.current(tenant_id, agent_id)
            uow.commit()
        if agent is None:
            raise AgentNotFoundError()
        if current is None:
            raise PolicyNotFoundError()
        return policy_version_view(current, self._clock.now())
