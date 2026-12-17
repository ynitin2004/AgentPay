"""UUIDv7 primary keys (RFC 9562, ADR-062).

Python 3.12's ``uuid`` module has no version 7 (it arrives in 3.14) and PostgreSQL 16 has no
generator, so it is built here from the standard library rather than adding a dependency for
a dozen lines: 48 bits of Unix milliseconds, version 7, 12 random bits, the RFC variant, then
62 random bits, all from ``secrets``. IDs from one millisecond are not ordered among
themselves; nothing relies on that, since every list orders by ``created_at`` first.
"""

from __future__ import annotations

import secrets
import time
import uuid
from collections.abc import Callable

_MAX_MILLISECONDS = (1 << 48) - 1


def uuid7(unix_ms: int) -> uuid.UUID:
    if not 0 <= unix_ms <= _MAX_MILLISECONDS:
        raise ValueError("a UUIDv7 timestamp must fit in 48 bits of milliseconds")
    value = (
        (unix_ms << 80)
        | (0x7 << 76)
        | (secrets.randbits(12) << 64)
        | (0b10 << 62)
        | secrets.randbits(62)
    )
    return uuid.UUID(int=value)


def _system_ms() -> int:
    return time.time_ns() // 1_000_000


class UuidV7Generator:
    """Implements ``agentpay.application.ports.IdGenerator``."""

    def __init__(self, time_ms: Callable[[], int] = _system_ms) -> None:
        self._time_ms = time_ms

    def new_id(self) -> uuid.UUID:
        return uuid7(self._time_ms())
