"""What the webhook-endpoint use cases return (API_SPEC §21.2, §21.4.3).

The representation never carries a ciphertext, a key ID, the previous secret's ID or the tenant.
``previous_secret_expires_at`` is projected as ``None`` once it has passed (DATA_MODEL §22.6):
the expired ciphertext stays in the row until the next rotate or disable but is never used.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from agentpay.application.errors import InvalidWebhookEventTypesError
from agentpay.application.repositories import WebhookDeliveryRow, WebhookEndpointRow
from agentpay.domain.secret import Secret
from agentpay.events.webhook_delivery import DeliveryStatus, EndpointStatus
from agentpay.events.webhooks import WEBHOOK_EVENT_TYPE_VALUES

MIN_EVENT_TYPES = 1
MAX_EVENT_TYPES = 10

MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 50


@dataclass(frozen=True, slots=True)
class WebhookEndpointView:
    webhook_endpoint_id: uuid.UUID
    url: str
    event_types: tuple[str, ...]
    status: EndpointStatus
    secret_id: uuid.UUID
    secret_created_at: datetime
    previous_secret_expires_at: datetime | None
    created_at: datetime
    disabled_at: datetime | None


@dataclass(frozen=True, slots=True, eq=False)
class IssuedWebhookEndpoint:
    """The ``201`` of create or rotate. ``secret`` is the full ``whsec_`` value, returned once
    (API_SPEC §21.9.1); it is never stored in plaintext and never logged."""

    endpoint: WebhookEndpointView
    secret: Secret


@dataclass(frozen=True, slots=True)
class WebhookEndpointPage:
    items: tuple[WebhookEndpointView, ...]
    has_more: bool


@dataclass(frozen=True, slots=True)
class WebhookDeliveryView:
    delivery_id: uuid.UUID
    event_id: uuid.UUID
    event_type: str
    status: DeliveryStatus
    attempt_count: int
    created_at: datetime
    last_attempt_at: datetime | None
    next_attempt_at: datetime | None
    last_response_status: int | None
    last_failure: str | None
    completed_at: datetime | None


@dataclass(frozen=True, slots=True)
class WebhookDeliveryPage:
    items: tuple[WebhookDeliveryView, ...]
    has_more: bool


def webhook_endpoint_view(row: WebhookEndpointRow, now: datetime) -> WebhookEndpointView:
    expires_at = row.previous_secret_expires_at
    return WebhookEndpointView(
        webhook_endpoint_id=row.id,
        url=row.url,
        event_types=row.event_types,
        status=row.status,
        secret_id=row.secret_id,
        secret_created_at=row.secret_created_at,
        previous_secret_expires_at=expires_at
        if expires_at is not None and expires_at > now
        else None,
        created_at=row.created_at,
        disabled_at=row.disabled_at,
    )


def webhook_delivery_view(row: WebhookDeliveryRow) -> WebhookDeliveryView:
    return WebhookDeliveryView(
        delivery_id=row.id,
        event_id=row.event_id,
        event_type=row.event_type,
        status=row.status,
        attempt_count=row.attempt_count,
        created_at=row.created_at,
        last_attempt_at=row.last_attempt_at,
        next_attempt_at=row.next_attempt_at,
        last_response_status=row.last_response_status,
        last_failure=row.last_failure,
        completed_at=row.completed_at,
    )


def normalise_event_types(values: Sequence[str]) -> tuple[str, ...]:
    """1 to 10 unique values from API_SPEC §21.6.1, sorted ascending; otherwise
    ``InvalidWebhookEventTypesError``. Duplicates are refused, not merged (§21.3)."""
    if isinstance(values, str) or not isinstance(values, Sequence):
        raise InvalidWebhookEventTypesError("event_types must be a list of event types")
    if not MIN_EVENT_TYPES <= len(values) <= MAX_EVENT_TYPES:
        raise InvalidWebhookEventTypesError(
            f"event_types must have {MIN_EVENT_TYPES} to {MAX_EVENT_TYPES} values"
        )
    if not all(isinstance(value, str) and value in WEBHOOK_EVENT_TYPE_VALUES for value in values):
        raise InvalidWebhookEventTypesError("each event type must be one of API_SPEC §21.6.1")
    if len(set(values)) != len(values):
        raise InvalidWebhookEventTypesError("event_types must not repeat a value")
    return tuple(sorted(values))


def check_page_size(limit: int) -> None:
    if type(limit) is not int or not MIN_PAGE_SIZE <= limit <= MAX_PAGE_SIZE:
        raise ValueError(f"limit must be an integer from {MIN_PAGE_SIZE} to {MAX_PAGE_SIZE}")
