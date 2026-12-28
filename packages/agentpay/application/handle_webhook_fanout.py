"""The ``webhook-fanout`` consumer's effect: one delivery row per subscribed endpoint, inside the
inbox transaction (ADR-182, ADR-186; DATA_MODEL §22.7 F; API_SPEC §21.8.1).

The consumer base (``consume_event``) has already inserted the inbox row, so a redelivered event
never reaches ``apply`` again (IN-1); ``webhook_deliveries_endpoint_event_key`` with
``ON CONFLICT DO NOTHING`` is the second guard (WH-5). Endpoints are selected by the envelope's
tenant only, ``ACTIVE``, subscribed to the type and created at or before ``occurred_at`` (no
backfill), and are locked ``FOR SHARE`` so a concurrent disable either sees the new rows and
cancels them or makes this read skip the endpoint (WH-8). The body is projected once per event by
``events.webhooks.build_body``; a projection failure is a bug and raises, so the consumer base
retries and then dead-letters the record (``handler_failed``). No network call.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Final, Protocol

from agentpay.application.consume_event import InboxTransaction
from agentpay.application.ports import Clock, IdGenerator
from agentpay.events.catalogue import EventType, Topic
from agentpay.events.envelope import Envelope
from agentpay.events.webhooks import WEBHOOK_EVENT_TYPES, build_body

WEBHOOK_FANOUT_CONSUMER: Final = "webhook-fanout"
"""The consumer name, its ``consumer_inbox.consumer_name`` and its consumer group (§22.7)."""
WEBHOOK_FANOUT_TOPICS: Final = (Topic.PURCHASE_REQUESTS, Topic.EXECUTIONS)
"""Every API_SPEC §21.6.1 type is published to one of these two topics."""


class WebhookFanoutTransaction(InboxTransaction, Protocol):
    """The inbox transaction, able to read endpoints and insert deliveries."""

    def lock_subscribed_endpoints(
        self, *, tenant_id: uuid.UUID, event_type: EventType, occurred_at: datetime
    ) -> Sequence[uuid.UUID]:
        """IDs of the tenant's ``ACTIVE`` endpoints subscribed to ``event_type`` with
        ``created_at <= occurred_at``, in ID order, each locked ``FOR SHARE``."""
        ...

    def insert_delivery(
        self,
        *,
        delivery_id: uuid.UUID,
        tenant_id: uuid.UUID,
        endpoint_id: uuid.UUID,
        event_id: uuid.UUID,
        event_type: EventType,
        body: str,
        now: datetime,
    ) -> bool:
        """A ``PENDING`` delivery due at ``now``; ``False`` when one already exists for
        ``(endpoint_id, event_id)``."""
        ...


class WebhookFanoutHandler:
    """Implements ``EventHandler[WebhookFanoutTransaction]``. Not thread-safe: one consumer loop
    uses it and reads ``take_created`` right after each poll."""

    def __init__(self, *, clock: Clock, ids: IdGenerator) -> None:
        self._clock = clock
        self._ids = ids
        self._created = 0

    @property
    def event_types(self) -> frozenset[EventType]:
        return frozenset(WEBHOOK_EVENT_TYPES)

    def apply(self, envelope: Envelope, tx: WebhookFanoutTransaction) -> None:
        # Reset first: a failed attempt's inserts were rolled back with its transaction.
        self._created = 0
        endpoint_ids = tx.lock_subscribed_endpoints(
            tenant_id=envelope.tenant_id,
            event_type=envelope.event_type,
            occurred_at=envelope.occurred_at,
        )
        if not endpoint_ids:
            return
        body = build_body(envelope)
        now = self._clock.now()
        created = 0
        for endpoint_id in endpoint_ids:
            if tx.insert_delivery(
                delivery_id=self._ids.new_id(),
                tenant_id=envelope.tenant_id,
                endpoint_id=endpoint_id,
                event_id=envelope.event_id,
                event_type=envelope.event_type,
                body=body,
                now=now,
            ):
                created += 1
        self._created = created

    def take_created(self) -> int:
        """Deliveries the last ``apply`` inserted, once. Meaningful only after a ``PROCESSED``
        outcome; after any other outcome nothing committed and the caller discards it."""
        created, self._created = self._created, 0
        return created
