"""The agent-list keyset cursor (task M1-06; DATA_MODEL §9.9, API_SPEC §1.5, ADR-065).

Opaque but unsigned: strict structure, and the status filter it was issued for must match the
request. A well-formed edited cursor is just another position in the caller's tenant.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest

from agentpay.identity.agents import AgentStatus
from apps.api.pagination import (
    MAX_CURSOR_LENGTH,
    InvalidCursorError,
    decode_agent_cursor,
    encode_agent_cursor,
)

CREATED = datetime(2026, 12, 17, 9, 31, 0, 123456, tzinfo=UTC)
AGENT = uuid.UUID("8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24")


def _raw(payload: object) -> str:
    text = payload if isinstance(payload, str) else json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _valid_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "v": 1,
        "c": "2026-12-17T09:31:00.123456Z",
        "i": str(AGENT),
        "s": None,
    }
    payload.update(overrides)
    return payload


@pytest.mark.parametrize("status", [None, *AgentStatus])
def test_a_cursor_round_trips_for_its_own_filter(status: AgentStatus | None) -> None:
    cursor = encode_agent_cursor(CREATED, AGENT, status)

    assert decode_agent_cursor(cursor, status) == (CREATED, AGENT)


def test_the_encoding_is_the_documented_one() -> None:
    cursor = encode_agent_cursor(CREATED, AGENT, AgentStatus.SUSPENDED)

    assert "=" not in cursor
    decoded = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
    assert json.loads(decoded) == _valid_payload(s="SUSPENDED")
    assert decoded == json.dumps(_valid_payload(s="SUSPENDED"), separators=(",", ":")).encode()


def test_an_offset_timestamp_is_written_in_utc() -> None:
    local = CREATED.astimezone(timezone(timedelta(hours=5, minutes=30)))

    cursor = encode_agent_cursor(local, AGENT, None)

    assert decode_agent_cursor(cursor, None) == (CREATED, AGENT)


@pytest.mark.parametrize(
    ("issued", "requested"),
    [
        (None, AgentStatus.ACTIVE),
        (AgentStatus.ACTIVE, None),
        (AgentStatus.ACTIVE, AgentStatus.SUSPENDED),
    ],
)
def test_a_cursor_used_with_another_filter_is_refused(
    issued: AgentStatus | None, requested: AgentStatus | None
) -> None:
    with pytest.raises(InvalidCursorError):
        decode_agent_cursor(encode_agent_cursor(CREATED, AGENT, issued), requested)


def test_an_edited_but_well_formed_cursor_is_just_another_position() -> None:
    other = uuid.uuid4()
    cursor = _raw(_valid_payload(i=str(other), c="2020-01-01T00:00:00.000000Z"))

    assert decode_agent_cursor(cursor, None) == (datetime(2020, 1, 1, tzinfo=UTC), other)


@pytest.mark.parametrize(
    "cursor",
    [
        "",
        "!!!!",
        "a",
        "eyJ2IjoxfQ==",  # padding is not part of the encoding
        _raw(_valid_payload()) + " ",
        _raw(_valid_payload()) + "\n",
        "x" * (MAX_CURSOR_LENGTH + 1),
        _raw("not json"),
        _raw("[1,2]"),
        _raw("null"),
        _raw(_valid_payload(v=2)),
        _raw(_valid_payload(v="1")),
        _raw(_valid_payload(v=True)),
        _raw(_valid_payload(v=1.0)),
        _raw({k: v for k, v in _valid_payload().items() if k != "s"}),
        _raw(_valid_payload(extra=1)),
        _raw(_valid_payload(c="2026-12-17T09:31:00Z")),
        _raw(_valid_payload(c="2026-12-17T09:31:00.123456+00:00")),
        _raw(_valid_payload(c="2026-13-17T09:31:00.123456Z")),
        _raw(_valid_payload(c=1)),
        _raw(_valid_payload(i="not-a-uuid")),
        _raw(_valid_payload(i=str(AGENT).upper())),
        _raw(_valid_payload(i=AGENT.hex)),
        _raw(_valid_payload(i=None)),
        _raw(_valid_payload(s="active")),
        _raw(_valid_payload(s="DELETED")),
        _raw(_valid_payload(s=1)),
        _raw('{"v":1,"v":1,"c":"2026-12-17T09:31:00.123456Z","i":"' + str(AGENT) + '","s":null}'),
        _raw('{"v":NaN,"c":"2026-12-17T09:31:00.123456Z","i":"' + str(AGENT) + '","s":null}'),
        base64.urlsafe_b64encode(b"\xff\xfe").decode().rstrip("="),
    ],
)
def test_a_malformed_cursor_is_refused(cursor: str) -> None:
    with pytest.raises(InvalidCursorError):
        decode_agent_cursor(cursor, None)


def test_the_error_never_echoes_the_cursor() -> None:
    cursor = _raw(_valid_payload(i="agp_marker_value"))
    with pytest.raises(InvalidCursorError) as refused:
        decode_agent_cursor(cursor, None)
    assert cursor not in str(refused.value)
    assert "agp_marker_value" not in str(refused.value)


def test_a_naive_timestamp_cannot_be_encoded() -> None:
    with pytest.raises(ValueError, match="timezone"):
        encode_agent_cursor(CREATED.replace(tzinfo=None), AGENT, None)
