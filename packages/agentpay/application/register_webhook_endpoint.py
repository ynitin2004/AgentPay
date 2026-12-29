"""Register a webhook endpoint (API_SPEC §21.3; DATA_MODEL §22.6 W-C; ADR-179, ADR-185, ADR-187).

The URL is checked by ``events.webhook_targets.check_url`` without any network call. The
endpoint ID, secret ID, the secret and its ciphertext are produced before ``BEGIN`` (CPU only).
The limit of 10 ``ACTIVE`` endpoints and the one-active-URL rule are partial unique indexes;
the repository takes the lowest free slot and retries under a savepoint when a concurrent
create took it, so no tenant-row lock is needed (ADR-159).
"""

from __future__ import annotations

from collections.abc import Sequence

from agentpay.application.context import AdminContext
from agentpay.application.errors import WebhookEndpointLimitReachedError
from agentpay.application.ports import (
    Clock,
    IdGenerator,
    SigningSecretGenerator,
    WebhookSecretBox,
)
from agentpay.application.repositories import NewWebhookEndpoint, WebhookEndpointRow
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.webhook_views import (
    IssuedWebhookEndpoint,
    normalise_event_types,
    webhook_endpoint_view,
)
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.events.webhook_delivery import EndpointStatus
from agentpay.events.webhook_targets import check_url

LOCK_TIMEOUT_MILLISECONDS = 2_000
"""DATA_MODEL §22.6: every webhook transaction sets ``lock_timeout = '2s'``."""


class RegisterWebhookEndpoint:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        secrets: SigningSecretGenerator,
        box: WebhookSecretBox,
        *,
        local_hosts: frozenset[str],
    ) -> None:
        """``local_hosts`` is the parsed ``AGENTPAY_WEBHOOK_LOCAL_HOSTS`` (empty when hosted)."""
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._secrets = secrets
        self._box = box
        self._local_hosts = local_hosts

    def __call__(
        self, context: AdminContext, *, url: str, event_types: Sequence[str]
    ) -> IssuedWebhookEndpoint:
        """Insert the endpoint and ``webhook_endpoint.created`` in one transaction.

        Raises, before any database work, ``InvalidWebhookEventTypesError`` and
        ``InvalidWebhookUrl`` (``422 validation_error``), then ``WebhookUrlNotAllowed`` (``422
        webhook_url_not_allowed``); then ``WebhookEndpointLimitReachedError`` or
        ``WebhookEndpointUrlConflictError``.
        """
        accepted_types = normalise_event_types(event_types)
        target = check_url(url, self._local_hosts)
        tenant_id = context.tenant_id
        endpoint_id = self._ids.new_id()
        secret_id = self._ids.new_id()
        secret = self._secrets.new_signing_secret()
        sealed = self._box.seal(
            tenant_id=tenant_id, endpoint_id=endpoint_id, secret_id=secret_id, secret=secret
        )
        now = self._clock.now()
        endpoint = NewWebhookEndpoint(
            id=endpoint_id,
            tenant_id=tenant_id,
            url=target.url,
            event_types=accepted_types,
            secret_id=secret_id,
            secret_ciphertext=sealed.ciphertext,
            secret_key_id=sealed.key_id,
            created_at=now,
        )
        audit = AuditRecord(
            id=self._ids.new_id(),
            tenant_id=tenant_id,
            created_at=now,
            actor=context.actor,
            action=AuditAction.WEBHOOK_ENDPOINT_CREATED,
            resource_type=ResourceType.WEBHOOK_ENDPOINT,
            resource_id=endpoint_id,
            correlation_id=context.correlation_id,
            metadata={
                "url_host": target.host,
                "event_types": list(accepted_types),
                "secret_id": str(secret_id),
            },
        )
        with self._uow_factory() as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            if uow.webhook_endpoints.add(endpoint) is None:
                raise WebhookEndpointLimitReachedError()
            uow.audit_events.add(audit)
            uow.commit()
        row = WebhookEndpointRow(
            id=endpoint_id,
            tenant_id=tenant_id,
            url=target.url,
            event_types=accepted_types,
            status=EndpointStatus.ACTIVE,
            secret_id=secret_id,
            secret_created_at=now,
            previous_secret_id=None,
            previous_secret_expires_at=None,
            created_at=now,
            updated_at=now,
            disabled_at=None,
        )
        # Built only after the commit: the secret is never returned for work that rolled back.
        return IssuedWebhookEndpoint(endpoint=webhook_endpoint_view(row, now), secret=secret)
