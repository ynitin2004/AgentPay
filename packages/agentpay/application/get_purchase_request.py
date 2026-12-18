"""Read one purchase request (API_SPEC §6.16, ADR-083 (2)).

Who sees what: an agent sees only the requests it created, a human with ``tenant_admin`` or
``approver`` (the API's access check) sees every request of its tenant. The tenant and the
agent always come from the caller's context. Reads write no audit; the API records R17 for a
``404``. From M4 the view carries the request's approval; an agent reader gets it without the
approver and the note (``seen_by``).
"""

from __future__ import annotations

import uuid

from agentpay.application.context import AdminContext, AgentContext
from agentpay.application.errors import PurchaseRequestNotFoundError
from agentpay.application.purchase_views import PurchaseRequestView, as_seen_by_agent
from agentpay.application.unit_of_work import UnitOfWorkFactory

type PurchaseReader = AgentContext | AdminContext
"""An agent with ``purchase:read`` or a human allowed to read the tenant's requests."""


def own_agent(reader: PurchaseReader) -> uuid.UUID | None:
    """The agent the reader is confined to: itself for an agent, none for a human."""
    return reader.agent_id if isinstance(reader, AgentContext) else None


class GetPurchaseRequest:
    def __init__(self, uow_factory: UnitOfWorkFactory) -> None:
        self._uow_factory = uow_factory

    def __call__(self, reader: PurchaseReader, request_id: uuid.UUID) -> PurchaseRequestView:
        """Raises ``PurchaseRequestNotFoundError`` for an unknown ID, another tenant's request,
        and, for an agent, another agent's request alike."""
        with self._uow_factory() as uow:
            found = uow.purchase_requests.get(
                reader.tenant_id, request_id, agent_id=own_agent(reader)
            )
            uow.commit()
        if found is None:
            raise PurchaseRequestNotFoundError()
        return seen_by(reader, found)


def seen_by(reader: PurchaseReader, view: PurchaseRequestView) -> PurchaseRequestView:
    """``view`` as ``reader`` may receive it: an agent never gets the approver or the note
    (API_SPEC §16.2, ADR-099); a human gets the whole approval."""
    return as_seen_by_agent(view) if isinstance(reader, AgentContext) else view
