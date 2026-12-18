"""List an agent's policy versions, newest first, by keyset on ``version`` (API_SPEC §6.13).

``version`` is unique per agent, so it alone is the position; encoding it as the opaque
cursor belongs to the HTTP layer. An agent with no versions gives an empty page.
"""

from __future__ import annotations

import uuid

from agentpay.application.errors import AgentNotFoundError
from agentpay.application.list_agents import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, MIN_PAGE_SIZE
from agentpay.application.policy_views import PolicyVersionPage, policy_version_view
from agentpay.application.ports import Clock
from agentpay.application.unit_of_work import UnitOfWorkFactory


class ListPolicyVersions:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(
        self,
        tenant_id: uuid.UUID,
        agent_id: uuid.UUID,
        *,
        before_version: int | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> PolicyVersionPage:
        """Raises ``AgentNotFoundError`` for an unknown or other-tenant agent."""
        if type(limit) is not int or not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
            raise ValueError(f"limit must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}")
        with self._uow_factory() as uow:
            agent = uow.agents.get(tenant_id, agent_id)
            # One extra row decides whether there is a next page.
            rows = (
                []
                if agent is None
                else uow.policy_versions.list_versions(
                    tenant_id, agent_id, before_version=before_version, limit=limit + 1
                )
            )
            uow.commit()
        if agent is None:
            raise AgentNotFoundError()
        now = self._clock.now()
        return PolicyVersionPage(
            items=tuple(policy_version_view(row, now) for row in rows[:limit]),
            has_more=len(rows) > limit,
        )
