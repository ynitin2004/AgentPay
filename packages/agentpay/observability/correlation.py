"""Correlation IDs tie together every log line and event caused by one inbound request."""

from __future__ import annotations

import re
import uuid
from contextvars import ContextVar, Token

CORRELATION_ID_HEADER = "X-Correlation-ID"

# Caller-supplied IDs are untrusted and end up in logs, so only a conservative token shape
# is accepted; anything else is replaced rather than sanitised.
_ACCEPTED_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")

_current: ContextVar[str | None] = ContextVar("agentpay_correlation_id", default=None)


def new_correlation_id() -> str:
    return str(uuid.uuid4())


def accept_or_generate(candidate: str | None) -> str:
    if candidate is not None and _ACCEPTED_ID.fullmatch(candidate):
        return candidate
    return new_correlation_id()


def current_correlation_id() -> str | None:
    return _current.get()


def bind_correlation_id(correlation_id: str) -> Token[str | None]:
    return _current.set(correlation_id)


def reset_correlation_id(token: Token[str | None]) -> None:
    _current.reset(token)
