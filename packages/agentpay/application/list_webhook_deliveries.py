"""Delivery attempts of one endpoint (API_SPEC §21.4.3; DATA_MODEL §22.6 W-L).

Works for ``ACTIVE`` and ``DISABLED`` endpoints. The endpoint is looked up by ``(tenant_id,
id)`` first, so another tenant's endpoint is a ``404`` and never an empty list. Read-only, no
lock, not audited.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from agentpay.application.errors import WebhookEndpointNotFoundError
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.webhook_views import (
    DEFAULT_PAGE_SIZE,
    WebhookDeliveryPage,
    check_page_size,
    webhook_delivery_view,
)
from agentpay.events.webhook_delivery import DeliveryStatus
from agentpay.events.webhooks import is_webhook_event_type


class ListWebhookDeliveries:
    def __init__(self, uow_factory: UnitOfWorkFactory) -> None:
        self._uow_factory = uow_factory

    def __call__(
        self,
        tenant_id: uuid.UUID,
        endpoint_id: uuid.UUID,
        *,
        status: DeliveryStatus | None = None,
        event_type: str | None = None,
        after: tuple[datetime, uuid.UUID] | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
    ) -> WebhookDeliveryPage:
        """Raises ``WebhookEndpointNotFoundError``; ``ValueError`` for a bad ``limit`` or an
        ``event_type`` outside API_SPEC §21.6.1 (the router refuses both first)."""
        check_page_size(limit)
        if event_type is not None and not is_webhook_event_type(event_type):
            raise ValueError("event_type must be one of API_SPEC §21.6.1")
        with self._uow_factory() as uow:
            if uow.webhook_endpoints.get(tenant_id, endpoint_id) is None:
                raise WebhookEndpointNotFoundError()
            rows = uow.webhook_endpoints.list_deliveries(
                tenant_id,
                endpoint_id,
                status=status,
                event_type=event_type,
                after=after,
                limit=limit + 1,
            )
            uow.commit()
        return WebhookDeliveryPage(
            items=tuple(webhook_delivery_view(row) for row in rows[:limit]),
            has_more=len(rows) > limit,
        )
