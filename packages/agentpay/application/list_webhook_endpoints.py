"""Read webhook endpoints of the caller's tenant (API_SPEC §21.4.1, §21.4.2; DATA_MODEL §22.6
W-L). Read-only, no lock, not audited. The keyset position is a decoded ``(created_at,
endpoint_id)`` pair; the opaque cursor belongs to the HTTP layer."""

from __future__ import annotations

import uuid
from datetime import datetime

from agentpay.application.errors import WebhookEndpointNotFoundError
from agentpay.application.ports import Clock
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.webhook_views import (
    DEFAULT_PAGE_SIZE,
    WebhookEndpointPage,
    WebhookEndpointView,
    check_page_size,
    webhook_endpoint_view,
)
from agentpay.events.webhook_delivery import EndpointStatus


class ListWebhookEndpoints:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(
        self,
        tenant_id: uuid.UUID,
        *,
        status: EndpointStatus | None = None,
        after: tuple[datetime, uuid.UUID] | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> WebhookEndpointPage:
        check_page_size(limit)
        with self._uow_factory() as uow:
            # One extra row decides whether there is a next page.
            rows = uow.webhook_endpoints.list_page(
                tenant_id, status=status, after=after, limit=limit + 1
            )
            uow.commit()
        now = self._clock.now()
        return WebhookEndpointPage(
            items=tuple(webhook_endpoint_view(row, now) for row in rows[:limit]),
            has_more=len(rows) > limit,
        )


class GetWebhookEndpoint:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID) -> WebhookEndpointView:
        """Raises ``WebhookEndpointNotFoundError`` for an unknown or another tenant's ID."""
        with self._uow_factory() as uow:
            row = uow.webhook_endpoints.get(tenant_id, endpoint_id)
            uow.commit()
        if row is None:
            raise WebhookEndpointNotFoundError()
        return webhook_endpoint_view(row, self._clock.now())
