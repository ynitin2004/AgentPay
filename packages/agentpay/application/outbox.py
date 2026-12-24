"""Recording a business transaction's event in the transactional outbox (DATA_MODEL §20.5;
ADR-138, ADR-140).

A use case of §20.5's table calls ``record_event`` once, through the same unit of work as its
audit rows, after them and before the stored-response update and ``COMMIT``; the event then
commits if and only if the change does (OB-1). A transaction that commits no status change
records none.

The row is the ``agentpay.events`` builder's draft plus what the transaction adds: the
``event_id`` generated before ``BEGIN``, the caller's correlation ID, the transaction's ``now``
(``created_at`` = ``next_attempt_at`` = the envelope's ``occurred_at``, the same instant as its
audit rows) and the current trace context. The draft is checked again as an ``Envelope`` here,
so a hand-built draft with an extra member, a float or a secret-shaped string is refused before
any insert; the database ``CHECK``s are the backstop.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Final

from agentpay.application.repositories import OutboxEventRow
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.events.envelope import Envelope, InvalidEnvelope
from agentpay.events.payloads import EventDraft

# outbox_events_trace_context_format: a W3C traceparent, version 00.
_TRACEPARENT: Final = re.compile(r"00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}", re.ASCII)
_ZERO_TRACE_ID: Final = "0" * 32
_ZERO_SPAN_ID: Final = "0" * 16


def _trace_context(candidate: str | None) -> str | None:
    """The traceparent to store, or ``None``. A value the column ``CHECK`` would refuse, or
    one W3C calls invalid (an all-zero trace or span ID), is dropped: losing the trace link is
    better than failing the business transaction over it."""
    if not isinstance(candidate, str) or _TRACEPARENT.fullmatch(candidate) is None:
        return None
    _, trace_id, span_id, _ = candidate.split("-")
    if trace_id == _ZERO_TRACE_ID or span_id == _ZERO_SPAN_ID:
        return None
    return candidate


def record_event(
    uow: UnitOfWork,
    draft: EventDraft,
    *,
    event_id: uuid.UUID,
    now: datetime,
    correlation_id: str,
) -> OutboxEventRow:
    """Insert ``draft`` as one unpublished, unclaimed outbox row of ``uow``'s transaction and
    return the row. Raises ``InvalidEnvelope`` (or ``UnsupportedSchemaVersion``) before the
    insert when the draft, ``event_id``, ``now`` or ``correlation_id`` is not a valid event;
    the caller's transaction then rolls back with its whole change (F-97)."""
    if not isinstance(draft, EventDraft):
        raise InvalidEnvelope("record_event takes an EventDraft")
    envelope = Envelope.from_draft(
        draft, event_id=event_id, occurred_at=now, correlation_id=correlation_id
    )
    if draft.topic is not envelope.topic:
        # The builders take the topic from the catalogue; only a hand-built draft can disagree,
        # and the database would refuse it (outbox_events_topic_matches_type).
        raise InvalidEnvelope("the draft's topic does not match its event type")
    created_at = envelope.occurred_at
    row = OutboxEventRow(
        event_id=envelope.event_id,
        tenant_id=envelope.tenant_id,
        aggregate_type=envelope.aggregate_type,
        aggregate_id=envelope.aggregate_id,
        event_type=envelope.event_type,
        schema_version=envelope.schema_version,
        topic=envelope.topic,
        correlation_id=envelope.correlation_id,
        trace_context=_trace_context(uow.outbox_events.current_trace_context()),
        payload=envelope.payload,
        created_at=created_at,
        next_attempt_at=created_at,
        attempt_count=0,
    )
    uow.outbox_events.add(row)
    return row
