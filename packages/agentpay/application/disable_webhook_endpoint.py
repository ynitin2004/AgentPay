"""Disable a webhook endpoint (API_SPEC §21.5.1; DATA_MODEL §22.6 W-D).

One transaction under the endpoint-row lock: ``ACTIVE -> DISABLED``, both secrets cleared,
every ``PENDING`` delivery of the endpoint ``-> CANCELLED``, and the audit row. The fan-out
consumer takes ``FOR SHARE`` on the endpoint row, so a delivery committed before this lock is
cancelled here and none is created after it (WH-8). Already ``DISABLED``: ``200``, nothing
written, no audit row.
"""

from __future__ import annotations

import uuid
from dataclasses import replace

from agentpay.application.context import AdminContext
from agentpay.application.errors import InvariantViolationError, WebhookEndpointNotFoundError
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.register_webhook_endpoint import LOCK_TIMEOUT_MILLISECONDS
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.webhook_views import WebhookEndpointView, webhook_endpoint_view
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.events.webhook_delivery import ENDPOINT_TRANSITIONS, EndpointStatus


class DisableWebhookEndpoint:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock, ids: IdGenerator) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids

    def __call__(self, context: AdminContext, endpoint_id: uuid.UUID) -> WebhookEndpointView:
        """Raises ``WebhookEndpointNotFoundError``."""
        tenant_id = context.tenant_id
        now = self._clock.now()
        with self._uow_factory() as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            endpoint = uow.webhook_endpoints.lock(tenant_id, endpoint_id)
            if endpoint is None:
                raise WebhookEndpointNotFoundError()
            if endpoint.status is EndpointStatus.DISABLED:
                uow.commit()
                return webhook_endpoint_view(endpoint, now)
            if EndpointStatus.DISABLED not in ENDPOINT_TRANSITIONS[endpoint.status]:
                raise InvariantViolationError("an endpoint that is not DISABLED can be disabled")
            if not uow.webhook_endpoints.disable(tenant_id, endpoint_id, now):
                raise InvariantViolationError("the locked ACTIVE endpoint was not disabled")
            cancelled = uow.webhook_endpoints.cancel_pending_deliveries(tenant_id, endpoint_id, now)
            uow.audit_events.add(
                AuditRecord(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=context.actor,
                    action=AuditAction.WEBHOOK_ENDPOINT_DISABLED,
                    resource_type=ResourceType.WEBHOOK_ENDPOINT,
                    resource_id=endpoint_id,
                    correlation_id=context.correlation_id,
                    metadata={"cancelled_delivery_count": cancelled},
                )
            )
            uow.commit()
        disabled = replace(
            endpoint,
            status=EndpointStatus.DISABLED,
            disabled_at=now,
            updated_at=now,
            previous_secret_id=None,
            previous_secret_expires_at=None,
        )
        return webhook_endpoint_view(disabled, now)
