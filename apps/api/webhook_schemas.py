"""Transport schemas of the webhook-endpoint routes (API_SPEC §21.2-§21.5).

Request models check transport shape only (strict JSON types, no unknown member). The URL and
event-type rules run in the router before the use case (step 6) and again in the use case.
``secret`` appears only in ``IssuedWebhookEndpointResponse``, the ``201`` of create and rotate
(API_SPEC §21.9.1); no other model has the field. Timestamps are RFC 3339 UTC with microseconds
and ``Z`` (API_SPEC §1.1).
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, StrictStr

from agentpay.application.webhook_views import (
    IssuedWebhookEndpoint,
    WebhookDeliveryView,
    WebhookEndpointView,
)
from agentpay.audit.records import audit_timestamp


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _Response(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _optional_timestamp(value: datetime | None) -> str | None:
    return None if value is None else audit_timestamp(value)


class RegisterWebhookEndpointRequest(_Request):
    url: StrictStr
    event_types: list[StrictStr]


class RotateWebhookSecretRequest(_Request):
    current_secret_id: StrictStr


class WebhookEndpointResponse(_Response):
    """The endpoint representation without ``secret`` (API_SPEC §21.2)."""

    webhook_endpoint_id: str
    url: str
    event_types: list[str]
    status: str
    secret_id: str
    secret_created_at: str
    previous_secret_expires_at: str | None
    created_at: str
    disabled_at: str | None

    @classmethod
    def of(cls, view: WebhookEndpointView) -> WebhookEndpointResponse:
        return cls(
            webhook_endpoint_id=str(view.webhook_endpoint_id),
            url=view.url,
            event_types=list(view.event_types),
            status=view.status.value,
            secret_id=str(view.secret_id),
            secret_created_at=audit_timestamp(view.secret_created_at),
            previous_secret_expires_at=_optional_timestamp(view.previous_secret_expires_at),
            created_at=audit_timestamp(view.created_at),
            disabled_at=_optional_timestamp(view.disabled_at),
        )


class IssuedWebhookEndpointResponse(WebhookEndpointResponse):
    """The ``201`` of create (§21.3) and rotate (§21.5.2): the only place ``secret`` appears.
    Built only after the transaction committed; never logged or stored."""

    secret: str

    @classmethod
    def issued(cls, issued: IssuedWebhookEndpoint) -> IssuedWebhookEndpointResponse:
        secret = issued.secret.reveal()
        if not isinstance(secret, str):
            raise TypeError("a signing secret is text")
        return cls(**WebhookEndpointResponse.of(issued.endpoint).model_dump(), secret=secret)


class WebhookEndpointListResponse(_Response):
    data: list[WebhookEndpointResponse]
    next_cursor: str | None


class WebhookDeliveryResponse(_Response):
    """One delivery (API_SPEC §21.4.3): never a body, header, signature, timestamp sent,
    secret, resolved address or receiver text."""

    delivery_id: str
    event_id: str
    event_type: str
    status: str
    attempt_count: int
    created_at: str
    last_attempt_at: str | None
    next_attempt_at: str | None
    last_response_status: int | None
    last_failure: str | None
    completed_at: str | None

    @classmethod
    def of(cls, view: WebhookDeliveryView) -> WebhookDeliveryResponse:
        return cls(
            delivery_id=str(view.delivery_id),
            event_id=str(view.event_id),
            event_type=view.event_type,
            status=view.status.value,
            attempt_count=view.attempt_count,
            created_at=audit_timestamp(view.created_at),
            last_attempt_at=_optional_timestamp(view.last_attempt_at),
            next_attempt_at=_optional_timestamp(view.next_attempt_at),
            last_response_status=view.last_response_status,
            last_failure=view.last_failure,
            completed_at=_optional_timestamp(view.completed_at),
        )


class WebhookDeliveryListResponse(_Response):
    data: list[WebhookDeliveryResponse]
    next_cursor: str | None
