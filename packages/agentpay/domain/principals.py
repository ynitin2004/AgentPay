"""Principal kinds shared by ``identity`` and ``audit``, which may not import each other."""

from __future__ import annotations

from enum import StrEnum


class ActorType(StrEnum):
    """Who performed an audited action (DATA_MODEL §3.6)."""

    AGENT = "agent"
    HUMAN = "human"
    OPERATOR = "operator"
    """The admin CLI (ADR-064). Has no principal row, so an audit row carries no ``actor_id``."""
    SYSTEM = "system"
    """A background job with no human or agent behind it, first the reservation janitor
    (ADR-096). No ``actor_id``; never a security-event principal."""
