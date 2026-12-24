"""List purchase requests, newest first, by keyset (API_SPEC §6.15, ADR-065, ADR-083 (2)).

An agent's list is always its own: the agent filter comes from its credential and it may not
choose one (the API answers ``422 forbidden_field`` before this runs; the use case refuses it
too). A human sees its whole tenant and may narrow it with ``agent_id``; an ID that is not an
agent of the tenant simply matches nothing. The position is a decoded ``(created_at,
request_id)`` pair; the opaque cursor and its filter binding belong to the HTTP layer.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from agentpay.application.context import AgentContext
from agentpay.application.get_purchase_request import PurchaseReader, own_agent, seen_by
from agentpay.application.ports import Clock
from agentpay.application.purchase_views import PurchaseRequestPage
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.domain.purchase import Decision, PurchaseStatus

MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 50


class AgentFilterNotAllowedError(ValueError):
    """An agent asked for a chosen ``agent_id`` filter (ADR-083 (2))."""


class ListPurchaseRequests:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        """``clock`` gives the instant the ``grant`` members' effective status is judged at
        (API_SPEC §17.11), one read per page."""
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(
        self,
        reader: PurchaseReader,
        *,
        agent_id: uuid.UUID | None = None,
        status: PurchaseStatus | None = None,
        decision: Decision | None = None,
        after: tuple[datetime, uuid.UUID] | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> PurchaseRequestPage:
        if type(limit) is not int or not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
            raise ValueError(f"limit must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}")
        if isinstance(reader, AgentContext) and agent_id is not None:
            raise AgentFilterNotAllowedError("an agent's list is always its own")
        scope = own_agent(reader) if agent_id is None else agent_id
        with self._uow_factory() as uow:
            # One extra row decides whether there is a next page.
            rows = uow.purchase_requests.list_page(
                reader.tenant_id,
                agent_id=scope,
                status=status,
                decision=decision,
                after=after,
                limit=limit + 1,
            )
            uow.commit()
        now = self._clock.now()
        return PurchaseRequestPage(
            items=tuple(seen_by(reader, row, now) for row in rows[:limit]),
            has_more=len(rows) > limit,
        )
