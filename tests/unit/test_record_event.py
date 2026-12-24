"""``agentpay.application.outbox.record_event`` (M6-02c; DATA_MODEL §20.5; ADR-138, ADR-140).

The row is the builder's draft plus ``event_id``, correlation ID, trace context and the
transaction's ``now`` as both ``created_at`` and ``next_attempt_at``, with ``attempt_count = 0``.
A draft the envelope would refuse (extra member, float, secret-shaped text, wrong topic) never
reaches the repository. The trace context is the infrastructure's current traceparent when it
is a valid one, else ``None``.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any, cast
from uuid import UUID

import pytest
from opentelemetry.sdk.trace import TracerProvider

from agentpay.application.outbox import record_event
from agentpay.application.repositories import OutboxEventRow
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.domain.execution import FailureCode
from agentpay.events import payloads
from agentpay.events.catalogue import AggregateType, EventType, Topic
from agentpay.events.envelope import Envelope, InvalidEnvelope, decode, encode
from agentpay.events.payloads import EventDraft
from agentpay.infrastructure.db.repositories import SqlOutboxEventRepository

TENANT = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a20")
REQUEST = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a21")
AGENT = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a22")
GRANT = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a23")
EXECUTION = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a24")
RESERVATION = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a25")
EVENT_ID = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a26")
NOW = datetime(2026, 12, 24, 10, 21, 3, 123456, tzinfo=UTC)
CORRELATION = "corr-record-event"
TRACEPARENT = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
AGENT_CREDENTIAL = "agp_" + "A1b2C3d4" * 6
GRANT_TOKEN = "grt_" + "Z9y8X7w6" * 5 + "abc"


class _Outbox:
    def __init__(self, trace_context: str | None = None) -> None:
        self.rows: list[OutboxEventRow] = []
        self.trace_context = trace_context

    def add(self, event: OutboxEventRow) -> None:
        self.rows.append(event)

    def current_trace_context(self) -> str | None:
        return self.trace_context


class _UnitOfWork:
    """Only what ``record_event`` touches; any other attribute access fails the test."""

    def __init__(self, outbox: _Outbox) -> None:
        self.outbox_events = outbox


def _uow(trace_context: str | None = None) -> tuple[UnitOfWork, _Outbox]:
    outbox = _Outbox(trace_context)
    return cast(UnitOfWork, _UnitOfWork(outbox)), outbox


def _failed() -> EventDraft:
    return payloads.execution_failed(
        tenant_id=TENANT,
        purchase_request_id=REQUEST,
        agent_id=AGENT,
        execution_id=EXECUTION,
        grant_id=GRANT,
        attempt_count=3,
        failure_code=FailureCode.MERCHANT_DECLINED,
        reservation_id=RESERVATION,
        settled_by="operator",
    )


def _record(draft: EventDraft, uow: UnitOfWork, **overrides: Any) -> OutboxEventRow:
    arguments: dict[str, Any] = {"event_id": EVENT_ID, "now": NOW, "correlation_id": CORRELATION}
    arguments.update(overrides)
    return record_event(uow, draft, **arguments)


def test_the_row_is_the_draft_plus_the_transactions_identifiers_and_instant() -> None:
    uow, outbox = _uow()
    draft = _failed()
    row = _record(draft, uow)

    assert outbox.rows == [row]
    assert row.event_id == EVENT_ID
    assert row.tenant_id == TENANT
    assert row.aggregate_type is AggregateType.PURCHASE_REQUEST
    assert row.aggregate_id == REQUEST
    assert row.event_type is EventType.EXECUTION_FAILED
    assert row.schema_version == 1
    assert row.topic is Topic.EXECUTIONS
    assert row.correlation_id == CORRELATION
    assert row.trace_context is None
    assert dict(row.payload) == dict(draft.payload)
    assert row.created_at == NOW
    assert row.next_attempt_at == row.created_at
    assert row.attempt_count == 0


def test_the_row_round_trips_as_the_envelope_the_publisher_will_send() -> None:
    uow, _ = _uow()
    row = _record(_failed(), uow)
    envelope = Envelope(
        event_id=row.event_id,
        event_type=row.event_type,
        schema_version=row.schema_version,
        tenant_id=row.tenant_id,
        aggregate_type=row.aggregate_type,
        aggregate_id=row.aggregate_id,
        occurred_at=row.created_at,
        correlation_id=row.correlation_id,
        payload=row.payload,
    )
    assert decode(encode(envelope)) == envelope


def test_an_offset_now_is_stored_as_the_same_instant_in_utc() -> None:
    uow, _ = _uow()
    offset = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
    row = _record(_failed(), uow, now=offset)
    assert row.created_at == NOW
    assert row.created_at.utcoffset() == timedelta(0)
    assert row.next_attempt_at == row.created_at


def test_the_stored_payload_cannot_be_changed_through_the_row() -> None:
    uow, _ = _uow()
    row = _record(_failed(), uow)
    with pytest.raises(TypeError):
        cast(Any, row.payload)["attempt_count"] = 4


def test_a_payload_has_no_member_the_builder_did_not_list() -> None:
    uow, _ = _uow()
    row = _record(_failed(), uow)
    assert set(row.payload) == payloads.PAYLOAD_MEMBERS[EventType.EXECUTION_FAILED]


@pytest.mark.parametrize("secret", [AGENT_CREDENTIAL, GRANT_TOKEN, "AGP_" + "x" * 8])
def test_a_hand_built_draft_carrying_a_secret_is_refused_before_the_insert(secret: str) -> None:
    uow, outbox = _uow()
    draft = replace(
        _failed(), payload=MappingProxyType(dict(_failed().payload) | {"failure_code": secret})
    )
    with pytest.raises(InvalidEnvelope):
        _record(draft, uow)
    assert outbox.rows == []


def test_a_hand_built_draft_with_an_extra_member_is_refused_before_the_insert() -> None:
    uow, outbox = _uow()
    draft = replace(
        _failed(), payload=MappingProxyType(dict(_failed().payload) | {"purpose": "a note"})
    )
    with pytest.raises(InvalidEnvelope):
        _record(draft, uow)
    assert outbox.rows == []


def test_a_hand_built_draft_with_a_float_is_refused_before_the_insert() -> None:
    uow, outbox = _uow()
    draft = replace(
        _failed(), payload=MappingProxyType(dict(_failed().payload) | {"attempt_count": 3.0})
    )
    with pytest.raises(InvalidEnvelope):
        _record(draft, uow)
    assert outbox.rows == []


def test_a_hand_built_draft_on_the_wrong_topic_is_refused_before_the_insert() -> None:
    uow, outbox = _uow()
    with pytest.raises(InvalidEnvelope, match="topic"):
        _record(replace(_failed(), topic=Topic.PURCHASE_REQUESTS), uow)
    assert outbox.rows == []


def test_a_draft_that_is_not_an_event_draft_is_refused() -> None:
    uow, outbox = _uow()
    with pytest.raises(InvalidEnvelope):
        record_event(
            uow,
            cast(EventDraft, {"event_type": "execution.failed"}),
            event_id=EVENT_ID,
            now=NOW,
            correlation_id=CORRELATION,
        )
    assert outbox.rows == []


@pytest.mark.parametrize(
    "correlation_id", ["", "-starts-with-dash", "has space", "x" * 129, "corr-" + GRANT_TOKEN]
)
def test_a_correlation_id_the_column_would_refuse_is_refused(correlation_id: str) -> None:
    uow, outbox = _uow()
    with pytest.raises(InvalidEnvelope):
        _record(_failed(), uow, correlation_id=correlation_id)
    assert outbox.rows == []


def test_a_naive_now_is_refused() -> None:
    uow, outbox = _uow()
    with pytest.raises(InvalidEnvelope):
        _record(_failed(), uow, now=NOW.replace(tzinfo=None))
    assert outbox.rows == []


def test_an_event_id_that_is_not_a_uuid_is_refused() -> None:
    uow, outbox = _uow()
    with pytest.raises(InvalidEnvelope):
        _record(_failed(), uow, event_id=str(EVENT_ID))
    assert outbox.rows == []


def test_a_valid_current_traceparent_is_stored() -> None:
    uow, _ = _uow(TRACEPARENT)
    assert _record(_failed(), uow).trace_context == TRACEPARENT


@pytest.mark.parametrize(
    "candidate",
    [
        "",
        "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",  # not version 00
        "00-0AF7651916CD43DD8448EB211C80319C-B7AD6B7169203331-01",  # upper case
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331",  # no flags
        "00-" + "0" * 32 + "-b7ad6b7169203331-01",  # W3C invalid trace ID
        "00-0af7651916cd43dd8448eb211c80319c-" + "0" * 16 + "-01",  # W3C invalid span ID
        TRACEPARENT + "\n",
        "00-" + GRANT_TOKEN,
    ],
)
def test_a_trace_context_the_column_would_refuse_is_dropped_not_fatal(candidate: str) -> None:
    uow, outbox = _uow(candidate)
    row = _record(_failed(), uow)
    assert row.trace_context is None
    assert outbox.rows == [row]


def test_the_sql_repository_reads_no_trace_context_outside_a_recording_span() -> None:
    repository = SqlOutboxEventRepository(cast(Any, None))
    assert repository.current_trace_context() is None


def test_the_sql_repository_reads_the_current_spans_traceparent() -> None:
    # A local provider: the process-wide one is left to the tracing tests.
    tracer = TracerProvider().get_tracer("test-record-event")
    repository = SqlOutboxEventRepository(cast(Any, None))
    uow, outbox = _uow()
    with tracer.start_as_current_span("unit.record_event") as span:
        context = span.get_span_context()
        expected = f"00-{context.trace_id:032x}-{context.span_id:016x}-{context.trace_flags:02x}"
        assert repository.current_trace_context() == expected
        outbox.trace_context = repository.current_trace_context()
        assert _record(_failed(), uow).trace_context == expected
