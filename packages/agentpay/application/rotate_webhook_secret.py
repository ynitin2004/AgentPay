"""Rotate a webhook endpoint's signing secret (API_SPEC §21.5.2; DATA_MODEL §22.6 W-R).

Under the endpoint-row lock: the current secret becomes the previous one until ``now +
SIGNING_OVERLAP_SECONDS``, the new secret becomes current, and a secret that was previous before
this call is discarded at once (at most two are ever valid, WH-4). Two rotations naming the same
``current_secret_id`` serialise on the row lock; the second sees a different current secret and
gets ``WebhookSecretRotationConflictError``.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from agentpay.application.context import AdminContext
from agentpay.application.errors import (
    InvariantViolationError,
    WebhookEndpointDisabledError,
    WebhookEndpointNotFoundError,
    WebhookSecretRotationConflictError,
)
from agentpay.application.ports import (
    Clock,
    IdGenerator,
    SigningSecretGenerator,
    WebhookSecretBox,
)
from agentpay.application.register_webhook_endpoint import LOCK_TIMEOUT_MILLISECONDS
from agentpay.application.repositories import WebhookEndpointRow, WebhookSecretRotation
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.webhook_views import IssuedWebhookEndpoint, webhook_endpoint_view
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord, audit_timestamp
from agentpay.events.webhook_delivery import EndpointStatus
from agentpay.events.webhooks import SIGNING_OVERLAP_SECONDS


class RotateWebhookSecret:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        secrets: SigningSecretGenerator,
        box: WebhookSecretBox,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._secrets = secrets
        self._box = box

    def __call__(
        self, context: AdminContext, endpoint_id: uuid.UUID, *, current_secret_id: uuid.UUID
    ) -> IssuedWebhookEndpoint:
        """Raises ``WebhookEndpointNotFoundError``, ``WebhookEndpointDisabledError`` and
        ``WebhookSecretRotationConflictError``."""
        tenant_id = context.tenant_id
        new_secret_id = self._ids.new_id()
        secret = self._secrets.new_signing_secret()
        sealed = self._box.seal(
            tenant_id=tenant_id, endpoint_id=endpoint_id, secret_id=new_secret_id, secret=secret
        )
        now = self._clock.now()
        rotation = WebhookSecretRotation(
            expected_secret_id=current_secret_id,
            new_secret_id=new_secret_id,
            new_secret_ciphertext=sealed.ciphertext,
            new_secret_key_id=sealed.key_id,
            previous_secret_expires_at=now + timedelta(seconds=SIGNING_OVERLAP_SECONDS),
            rotated_at=now,
        )
        with self._uow_factory() as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            endpoint = uow.webhook_endpoints.lock(tenant_id, endpoint_id)
            if endpoint is None:
                raise WebhookEndpointNotFoundError()
            if endpoint.status is not EndpointStatus.ACTIVE:
                raise WebhookEndpointDisabledError()
            if endpoint.secret_id != current_secret_id:
                raise WebhookSecretRotationConflictError()
            if not uow.webhook_endpoints.rotate_secret(tenant_id, endpoint_id, rotation):
                raise InvariantViolationError("the locked ACTIVE endpoint was not rotated")
            uow.audit_events.add(
                AuditRecord(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=context.actor,
                    action=AuditAction.WEBHOOK_ENDPOINT_SECRET_ROTATED,
                    resource_type=ResourceType.WEBHOOK_ENDPOINT,
                    resource_id=endpoint_id,
                    correlation_id=context.correlation_id,
                    metadata={
                        "secret_id": str(new_secret_id),
                        "previous_secret_id": str(endpoint.secret_id),
                        "previous_secret_expires_at": audit_timestamp(
                            rotation.previous_secret_expires_at
                        ),
                    },
                )
            )
            uow.commit()
        rotated = WebhookEndpointRow(
            id=endpoint.id,
            tenant_id=endpoint.tenant_id,
            url=endpoint.url,
            event_types=endpoint.event_types,
            status=EndpointStatus.ACTIVE,
            secret_id=new_secret_id,
            secret_created_at=now,
            previous_secret_id=endpoint.secret_id,
            previous_secret_expires_at=rotation.previous_secret_expires_at,
            created_at=endpoint.created_at,
            updated_at=now,
            disabled_at=None,
        )
        # Built only after the commit: the secret is never returned for work that rolled back.
        return IssuedWebhookEndpoint(endpoint=webhook_endpoint_view(rotated, now), secret=secret)
