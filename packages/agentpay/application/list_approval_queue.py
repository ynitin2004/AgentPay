"""The approver's queue (API_SPEC §16.1, §16.2; DATA_MODEL §18.3, the pending-queue index).

What it lists is what approve or deny could act on now: the tenant's ``PENDING_APPROVAL``
requests whose ``expires_at`` is still in the future, with one ``now`` per call. A pending
request past its deadline that the janitor has not reached yet is left out (§16.5), and reading
the queue never expires anything. Order is ``expires_at`` then ``request_id`` ascending, so the
request that lapses first comes first; the position is a decoded ``(expires_at, request_id)``
pair, the opaque cursor belongs to the HTTP layer.

Only an ``ApproverContext`` may call it (the API refuses agents and humans without
``approver`` first, R12, R14). The tenant is the approver's own; ``agent_id`` only narrows it,
and an ID that is not an agent of the tenant matches nothing.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from agentpay.application.context import ApproverContext
from agentpay.application.list_purchase_requests import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    MIN_PAGE_SIZE,
)
from agentpay.application.ports import Clock
from agentpay.application.purchase_views import PurchaseRequestPage
from agentpay.application.unit_of_work import UnitOfWorkFactory


class ListApprovalQueue:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(
        self,
        context: ApproverContext,
        *,
        agent_id: uuid.UUID | None = None,
        after: tuple[datetime, uuid.UUID] | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> PurchaseRequestPage:
        if not isinstance(context, ApproverContext):
            raise TypeError("the approval queue takes an ApproverContext")
        if type(limit) is not int or not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
            raise ValueError(f"limit must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}")
        now = self._clock.now()
        with self._uow_factory() as uow:
            # One extra row decides whether there is a next page.
            rows = uow.purchase_requests.pending_queue_page(
                context.tenant_id, agent_id=agent_id, now=now, after=after, limit=limit + 1
            )
            uow.commit()
        return PurchaseRequestPage(items=tuple(rows[:limit]), has_more=len(rows) > limit)
