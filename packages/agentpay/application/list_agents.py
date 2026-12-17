"""List the caller's tenant's agents, newest first, by keyset (DATA_MODEL §9.9, API_SPEC §6.5).

The position is a decoded ``(created_at, agent_id)`` pair; encoding it as the opaque cursor,
and checking that the cursor's filter matches the request, belong to the HTTP layer (M1-06).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from agentpay.application.ports import Clock
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.views import AgentPage, agent_view
from agentpay.identity.agents import AgentStatus

MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 50


class ListAgents:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(
        self,
        tenant_id: uuid.UUID,
        *,
        status: AgentStatus | None = None,
        after: tuple[datetime, uuid.UUID] | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> AgentPage:
        if type(limit) is not int or not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
            raise ValueError(f"limit must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}")
        with self._uow_factory() as uow:
            # One extra row decides whether there is a next page.
            rows = uow.agents.list_with_current_credential(
                tenant_id, status=status, after=after, limit=limit + 1
            )
            uow.commit()
        now = self._clock.now()
        return AgentPage(
            items=tuple(agent_view(agent, credential, now) for agent, credential in rows[:limit]),
            has_more=len(rows) > limit,
        )
