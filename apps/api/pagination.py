"""The agent-list, policy-history, purchase-list and approval-queue keyset cursors
(DATA_MODEL §9.9, API_SPEC §1.5, §6.13, §6.15, §16.1, ADR-065).

base64url without padding of the compact JSON
``{"v":1,"c":"<created_at, RFC 3339 UTC, microseconds, Z>","i":"<agent_id>","s":<status|null>}``.
Opaque but unsigned: decoding is strict (alphabet, version, keys, types, canonical spellings)
and the status filter must equal the request's. A well-formed edited cursor only moves the
position; the tenant is always re-applied from the principal, so it grants nothing.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, NoReturn

from agentpay.audit.records import audit_timestamp
from agentpay.domain.purchase import Decision, PurchaseStatus
from agentpay.identity.agents import AgentStatus

CURSOR_VERSION = 1
MAX_CURSOR_LENGTH = 256
"""Longer than any cursor this module writes (about 160 characters); refused before decoding."""

_ALPHABET = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
_KEYS = frozenset({"v", "c", "i", "s"})
_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_STATUSES = frozenset(status.value for status in AgentStatus)


class InvalidCursorError(ValueError):
    """``400 invalid_cursor``. The message never echoes the cursor."""


def encode_agent_cursor(
    created_at: datetime, agent_id: uuid.UUID, status: AgentStatus | None
) -> str:
    """The cursor that resumes strictly after ``(created_at, agent_id)`` for this filter."""
    payload = {
        "v": CURSOR_VERSION,
        "c": audit_timestamp(created_at),
        "i": str(agent_id),
        "s": None if status is None else status.value,
    }
    text = json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode("ascii")).decode("ascii").rstrip("=")


def decode_agent_cursor(cursor: str, status: AgentStatus | None) -> tuple[datetime, uuid.UUID]:
    """The ``(created_at, agent_id)`` position, or ``InvalidCursorError`` when the cursor is
    malformed or was issued for a different status filter."""
    payload = _payload(cursor)
    if set(payload) != _KEYS:
        _refuse("unexpected keys")
    version = payload["v"]
    if type(version) is not int or version != CURSOR_VERSION:
        _refuse("unsupported version")
    created_at = _timestamp(payload["c"])
    agent_id = _agent_id(payload["i"])
    issued_for = payload["s"]
    expected = None if status is None else status.value
    if issued_for is not None and (not isinstance(issued_for, str) or issued_for not in _STATUSES):
        _refuse("unknown status filter")
    if issued_for != expected:
        _refuse("issued for a different filter")
    return created_at, agent_id


_VERSION_KEYS = frozenset({"v", "n"})
_MAX_POLICY_VERSION = 2**31 - 1
"""``policy_versions.version`` is a PostgreSQL ``integer``."""


def encode_policy_version_cursor(version: int) -> str:
    """The policy-history cursor (API_SPEC §6.13) that resumes strictly below ``version``:
    base64url of ``{"v":1,"n":<version>}``. History has no filters, so none is bound."""
    text = json.dumps({"v": CURSOR_VERSION, "n": version}, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode("ascii")).decode("ascii").rstrip("=")


def decode_policy_version_cursor(cursor: str) -> int:
    """The version position, or ``InvalidCursorError``. An agent-list cursor has other keys
    and is refused."""
    payload = _payload(cursor)
    if set(payload) != _VERSION_KEYS:
        _refuse("unexpected keys")
    version = payload["v"]
    if type(version) is not int or version != CURSOR_VERSION:
        _refuse("unsupported version")
    position = payload["n"]
    if type(position) is not int or not 1 <= position <= _MAX_POLICY_VERSION:
        _refuse("bad position")
    return position


@dataclass(frozen=True, slots=True)
class PurchaseListFilters:
    """The §6.15 filters a purchase-list cursor is bound to. ``agent_id`` is the human's
    chosen filter; an agent's own scope comes from its credential and is not in the cursor."""

    status: PurchaseStatus | None
    decision: Decision | None
    agent_id: uuid.UUID | None


_PURCHASE_KEYS = frozenset({"v", "c", "i", "s", "d", "a"})
_PURCHASE_STATUSES = frozenset(status.value for status in PurchaseStatus)
_DECISIONS = frozenset(decision.value for decision in Decision)


def encode_purchase_cursor(
    created_at: datetime, request_id: uuid.UUID, filters: PurchaseListFilters
) -> str:
    """The purchase-list cursor (API_SPEC §6.15) that resumes strictly after
    ``(created_at, request_id)``: base64url of
    ``{"v":1,"c":"<created_at>","i":"<request_id>","s":<status|null>,"d":<decision|null>,
    "a":<agent_id|null>}``."""
    payload = {
        "v": CURSOR_VERSION,
        "c": audit_timestamp(created_at),
        "i": str(request_id),
        "s": None if filters.status is None else filters.status.value,
        "d": None if filters.decision is None else filters.decision.value,
        "a": None if filters.agent_id is None else str(filters.agent_id),
    }
    text = json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode("ascii")).decode("ascii").rstrip("=")


def decode_purchase_cursor(cursor: str, filters: PurchaseListFilters) -> tuple[datetime, uuid.UUID]:
    """The ``(created_at, request_id)`` position, or ``InvalidCursorError`` when the cursor is
    malformed or was issued for different filters. Agent-list and policy-history cursors have
    other keys and are refused."""
    payload = _payload(cursor)
    if set(payload) != _PURCHASE_KEYS:
        _refuse("unexpected keys")
    version = payload["v"]
    if type(version) is not int or version != CURSOR_VERSION:
        _refuse("unsupported version")
    created_at = _timestamp(payload["c"])
    request_id = _agent_id(payload["i"])
    status, decision, agent = payload["s"], payload["d"], payload["a"]
    if status is not None and (not isinstance(status, str) or status not in _PURCHASE_STATUSES):
        _refuse("unknown status filter")
    if decision is not None and (not isinstance(decision, str) or decision not in _DECISIONS):
        _refuse("unknown decision filter")
    if agent is not None:
        agent = str(_agent_id(agent))
    expected = (
        None if filters.status is None else filters.status.value,
        None if filters.decision is None else filters.decision.value,
        None if filters.agent_id is None else str(filters.agent_id),
    )
    if (status, decision, agent) != expected:
        _refuse("issued for a different filter")
    return created_at, request_id


_QUEUE_KEYS = frozenset({"v", "e", "i", "a"})


def encode_queue_cursor(
    expires_at: datetime, request_id: uuid.UUID, agent_id: uuid.UUID | None
) -> str:
    """The approval-queue cursor (API_SPEC §16.1) that resumes strictly after
    ``(expires_at, request_id)``: base64url of
    ``{"v":1,"e":"<expires_at>","i":"<request_id>","a":<agent_id|null>}``. Its keys differ from
    every other cursor's, so none is accepted in another list."""
    payload = {
        "v": CURSOR_VERSION,
        "e": audit_timestamp(expires_at),
        "i": str(request_id),
        "a": None if agent_id is None else str(agent_id),
    }
    text = json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode("ascii")).decode("ascii").rstrip("=")


def decode_queue_cursor(cursor: str, agent_id: uuid.UUID | None) -> tuple[datetime, uuid.UUID]:
    """The ``(expires_at, request_id)`` position, or ``InvalidCursorError`` when the cursor is
    malformed or was issued for a different ``agent_id`` filter."""
    payload = _payload(cursor)
    if set(payload) != _QUEUE_KEYS:
        _refuse("unexpected keys")
    version = payload["v"]
    if type(version) is not int or version != CURSOR_VERSION:
        _refuse("unsupported version")
    expires_at = _timestamp(payload["e"])
    request_id = _agent_id(payload["i"])
    issued_for = payload["a"]
    if issued_for is not None:
        issued_for = str(_agent_id(issued_for))
    if issued_for != (None if agent_id is None else str(agent_id)):
        _refuse("issued for a different filter")
    return expires_at, request_id


def _refuse(why: str) -> NoReturn:
    raise InvalidCursorError(f"the cursor is not valid: {why}")


def _reject_constant(_: str) -> NoReturn:
    _refuse("not plain JSON")


def _reject_float(_: str) -> NoReturn:
    _refuse("not plain JSON")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _refuse("duplicate key")
        result[key] = value
    return result


def _payload(cursor: object) -> dict[str, Any]:
    if not isinstance(cursor, str) or not 0 < len(cursor) <= MAX_CURSOR_LENGTH:
        _refuse("wrong length")
    if _ALPHABET.fullmatch(cursor) is None:
        _refuse("not base64url")
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
    except (binascii.Error, ValueError):
        _refuse("not base64url")
    # One spelling per payload: trailing bits that the decoder ignores are not accepted.
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != cursor:
        _refuse("not canonical base64url")
    try:
        text = raw.decode("utf-8")
        payload = json.loads(
            text,
            object_pairs_hook=_unique_keys,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        _refuse("not JSON")
    if not isinstance(payload, dict):
        _refuse("not an object")
    return payload


def _timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        _refuse("bad position")
    try:
        parsed = datetime.strptime(value, _TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        _refuse("bad position")
    if audit_timestamp(parsed) != value:
        _refuse("bad position")
    return parsed


def _agent_id(value: object) -> uuid.UUID:
    if not isinstance(value, str):
        _refuse("bad position")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        _refuse("bad position")
    if str(parsed) != value:
        _refuse("bad position")
    return parsed
