"""Correlation IDs tie together every log line and event caused by one inbound request."""

from __future__ import annotations

import re
import uuid
from contextvars import ContextVar, Token

from agentpay.domain.credential_marker import contains_plain_secret_prefix

CORRELATION_ID_HEADER = "X-Correlation-ID"

# Caller-supplied IDs are untrusted and end up in logs, so only a conservative token shape
# is accepted; anything else is replaced rather than sanitised.
_ACCEPTED_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", re.ASCII)
# ADR-069, ADR-120: an ID containing the agent-credential prefix ``agp_`` or the grant-token
# prefix ``grt_`` in any letter case is replaced, so a secret sent in the wrong header is never
# echoed, logged, or stored on a row.

_current: ContextVar[str | None] = ContextVar("agentpay_correlation_id", default=None)


def new_correlation_id() -> str:
    return str(uuid.uuid4())


def accept_or_generate(candidate: str | None) -> str:
    """The caller's ID if it is acceptable, otherwise a new UUID. A refused value is never
    logged (it may be a credential)."""
    if (
        candidate is not None
        and _ACCEPTED_ID.fullmatch(candidate)
        and not contains_plain_secret_prefix(candidate)
    ):
        return candidate
    return new_correlation_id()


def current_correlation_id() -> str | None:
    return _current.get()


def bind_correlation_id(correlation_id: str) -> Token[str | None]:
    return _current.set(correlation_id)


def reset_correlation_id(token: Token[str | None]) -> None:
    _current.reset(token)
