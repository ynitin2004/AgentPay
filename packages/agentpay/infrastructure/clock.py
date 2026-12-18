"""The process clock. Timestamps are written by the application, never by ``now()`` defaults."""

from __future__ import annotations

from datetime import UTC, datetime


class SystemClock:
    """Implements ``agentpay.application.ports.Clock``."""

    def now(self) -> datetime:
        return datetime.now(UTC)
