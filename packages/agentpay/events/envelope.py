"""The event envelope and its strict JSON form (ADR-138 (2), (4); DATA_MODEL §20.4).

``encode`` writes UTF-8 JSON with sorted keys, compact separators and ``allow_nan=False``.
``decode`` accepts only that shape back: a UTF-8 JSON object with exactly the nine envelope
members, no float, no ``NaN``/``Infinity``, no duplicate key, a known event type and a valid
version-1 payload; anything else raises ``InvalidEnvelope``. A well-formed envelope of a known
type whose version this code does not support raises ``UnsupportedSchemaVersion`` instead, so a
consumer can dead-letter it as ``unsupported_schema_version`` and replay it after an upgrade
(ADR-142). Neither error carries a payload value in its message.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Final
from uuid import UUID

from agentpay.domain.credential_marker import contains_plain_secret_prefix
from agentpay.events.catalogue import (
    AGGREGATE_FOR,
    SUPPORTED_VERSIONS,
    TOPIC_FOR,
    AggregateType,
    EventType,
    Topic,
    partition_key,
)
from agentpay.events.payloads import (
    EventDraft,
    InvalidPayload,
    JsonValue,
    format_instant,
    parse_instant,
    validate_payload,
)

ENVELOPE_MEMBERS: Final = frozenset(
    {
        "event_id",
        "event_type",
        "schema_version",
        "tenant_id",
        "aggregate_type",
        "aggregate_id",
        "occurred_at",
        "correlation_id",
        "payload",
    }
)

_EVENT_TYPES: Final = frozenset(event_type.value for event_type in EventType)
_AGGREGATE_TYPES: Final = frozenset(aggregate.value for aggregate in AggregateType)

# outbox_events_correlation_id_format (ADR-069, ADR-120).
_CORRELATION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", re.ASCII)
_UUID_TEXT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII)
# outbox_events_trace_context_format: a W3C traceparent, version 00.
_TRACEPARENT = re.compile(r"00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}", re.ASCII)


class InvalidEnvelope(ValueError):
    """The bytes are not a valid event envelope (DLQ reason ``invalid_envelope``)."""


class UnsupportedSchemaVersion(ValueError):
    """A known event type at a version this code cannot read (DLQ reason
    ``unsupported_schema_version``). Not an ``InvalidEnvelope``: the record is replayable once a
    consumer that reads the version is deployed."""

    def __init__(self, event_type: EventType, schema_version: int) -> None:
        super().__init__(f"{event_type.value} version {schema_version} is not supported")
        self.event_type = event_type
        self.schema_version = schema_version


def _check_correlation_id(value: object) -> str:
    if (
        not isinstance(value, str)
        or _CORRELATION_ID.fullmatch(value) is None
        or contains_plain_secret_prefix(value)
    ):
        raise InvalidEnvelope("correlation_id does not have the correlation ID format")
    return value


@dataclass(frozen=True, slots=True)
class Envelope:
    """One event as it travels (ADR-138 (2)). Construction checks every member, so an
    ``Envelope`` is always one ``decode`` would accept."""

    event_id: UUID
    event_type: EventType
    schema_version: int
    tenant_id: UUID
    aggregate_type: AggregateType
    aggregate_id: UUID
    occurred_at: datetime
    correlation_id: str
    payload: Mapping[str, JsonValue]

    def __post_init__(self) -> None:
        for name in ("event_id", "tenant_id", "aggregate_id"):
            if not isinstance(getattr(self, name), UUID):
                raise InvalidEnvelope(f"{name} must be a UUID")
        if not isinstance(self.event_type, EventType):
            raise InvalidEnvelope("event_type is not in the catalogue")
        version = self.schema_version
        if type(version) is not int or version < 1:
            raise InvalidEnvelope("schema_version must be a positive integer")
        if version not in SUPPORTED_VERSIONS[self.event_type]:
            raise UnsupportedSchemaVersion(self.event_type, version)
        if self.aggregate_type is not AGGREGATE_FOR[self.event_type]:
            raise InvalidEnvelope("aggregate_type does not match the event type")
        if not isinstance(self.occurred_at, datetime) or self.occurred_at.utcoffset() is None:
            raise InvalidEnvelope("occurred_at must be a timezone-aware datetime")
        _check_correlation_id(self.correlation_id)
        try:
            validate_payload(self.event_type, self.payload)
        except InvalidPayload as error:
            raise InvalidEnvelope(f"payload: {error}") from None
        object.__setattr__(self, "occurred_at", self.occurred_at.astimezone(UTC))
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))

    @classmethod
    def from_draft(
        cls,
        draft: EventDraft,
        *,
        event_id: UUID,
        occurred_at: datetime,
        correlation_id: str,
    ) -> Envelope:
        """The envelope of an outbox row: the builder's draft plus the row's ``event_id``,
        ``created_at`` (``occurred_at``) and correlation ID."""
        return cls(
            event_id=event_id,
            event_type=draft.event_type,
            schema_version=draft.schema_version,
            tenant_id=draft.tenant_id,
            aggregate_type=draft.aggregate_type,
            aggregate_id=draft.aggregate_id,
            occurred_at=occurred_at,
            correlation_id=correlation_id,
            payload=draft.payload,
        )

    @property
    def topic(self) -> Topic:
        return TOPIC_FOR[self.event_type]

    @property
    def key(self) -> str:
        """The Kafka key (ADR-139)."""
        return partition_key(self.aggregate_id)


def _as_json(envelope: Envelope) -> dict[str, JsonValue]:
    return {
        "event_id": str(envelope.event_id),
        "event_type": envelope.event_type.value,
        "schema_version": envelope.schema_version,
        "tenant_id": str(envelope.tenant_id),
        "aggregate_type": envelope.aggregate_type.value,
        "aggregate_id": str(envelope.aggregate_id),
        "occurred_at": format_instant(envelope.occurred_at),
        "correlation_id": envelope.correlation_id,
        "payload": dict(envelope.payload),
    }


def encode(envelope: Envelope) -> bytes:
    """The Kafka message value."""
    if not isinstance(envelope, Envelope):
        raise TypeError("encode takes an Envelope")
    text = json.dumps(
        _as_json(envelope),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=False,
    )
    return text.encode("utf-8")


class _Refused(ValueError):
    pass


def _refuse_float(text: str) -> float:
    raise _Refused("a JSON number with a fraction or exponent")


def _refuse_constant(text: str) -> float:
    raise _Refused("NaN or Infinity")


def _refuse_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _Refused("a duplicate object key")
        result[key] = value
    return result


def _uuid(document: Mapping[str, object], name: str) -> UUID:
    value = document[name]
    if not isinstance(value, str) or _UUID_TEXT.fullmatch(value) is None:
        raise InvalidEnvelope(f"{name} must be a lower-case hyphenated UUID string")
    return UUID(value)


def decode(data: bytes) -> Envelope:
    """Parse a message value strictly (see the module docstring)."""
    if not isinstance(data, bytes | bytearray | memoryview):
        raise InvalidEnvelope("an envelope is bytes")
    try:
        text = bytes(data).decode("utf-8")
        document = json.loads(
            text,
            parse_float=_refuse_float,
            parse_constant=_refuse_constant,
            object_pairs_hook=_refuse_duplicates,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        # JSONDecodeError and _Refused are ValueErrors; only the class name is kept, since a
        # parser message can quote input text.
        raise InvalidEnvelope(f"not strict UTF-8 JSON ({type(error).__name__})") from None
    if not isinstance(document, dict):
        raise InvalidEnvelope("an envelope is a JSON object")
    members = frozenset(document)
    if members != ENVELOPE_MEMBERS:
        raise InvalidEnvelope(
            f"envelope members differ: missing {sorted(ENVELOPE_MEMBERS - members)}, "
            f"extra {len(members - ENVELOPE_MEMBERS)}"
        )
    raw_type = document["event_type"]
    if not isinstance(raw_type, str) or raw_type not in _EVENT_TYPES:
        raise InvalidEnvelope("event_type is not in the catalogue")
    event_type = EventType(raw_type)
    version = document["schema_version"]
    if type(version) is not int or version < 1:
        raise InvalidEnvelope("schema_version must be a positive integer")
    if version not in SUPPORTED_VERSIONS[event_type]:
        raise UnsupportedSchemaVersion(event_type, version)
    raw_aggregate = document["aggregate_type"]
    if not isinstance(raw_aggregate, str) or raw_aggregate not in _AGGREGATE_TYPES:
        raise InvalidEnvelope("aggregate_type is not in the catalogue")
    occurred_text = document["occurred_at"]
    if not isinstance(occurred_text, str):
        raise InvalidEnvelope("occurred_at must be an instant string")
    try:
        occurred_at = parse_instant(occurred_text)
    except InvalidPayload:
        raise InvalidEnvelope("occurred_at must be written YYYY-MM-DDTHH:MM:SS.ffffffZ") from None
    payload = document["payload"]
    if not isinstance(payload, dict):
        raise InvalidEnvelope("payload must be a JSON object")
    return Envelope(
        event_id=_uuid(document, "event_id"),
        event_type=event_type,
        schema_version=version,
        tenant_id=_uuid(document, "tenant_id"),
        aggregate_type=AggregateType(raw_aggregate),
        aggregate_id=_uuid(document, "aggregate_id"),
        occurred_at=occurred_at,
        correlation_id=_check_correlation_id(document["correlation_id"]),
        payload=payload,
    )


def kafka_headers(envelope: Envelope, *, traceparent: str | None) -> list[tuple[str, bytes]]:
    """ADR-138 (2): the headers repeat ``event_id``, ``event_type``, ``schema_version`` and
    ``correlation_id``, plus ``traceparent`` when the row has one."""
    headers = [
        ("event_id", str(envelope.event_id).encode("ascii")),
        ("event_type", envelope.event_type.value.encode("ascii")),
        ("schema_version", str(envelope.schema_version).encode("ascii")),
        ("correlation_id", envelope.correlation_id.encode("ascii")),
    ]
    if traceparent is not None:
        if not isinstance(traceparent, str) or _TRACEPARENT.fullmatch(traceparent) is None:
            raise ValueError("traceparent must be a W3C version-00 traceparent")
        headers.append(("traceparent", traceparent.encode("ascii")))
    return headers
