"""What the policy use cases return: the PolicyVersion representation (API_SPEC §6.11) and
the policy history page (§6.13)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from agentpay.application.repositories import PolicyLimitRow, PolicyVersionRow


@dataclass(frozen=True, slots=True)
class PolicyVersionView:
    policy_id: uuid.UUID
    policy_version_id: uuid.UUID
    agent_id: uuid.UUID
    version: int
    limits: tuple[PolicyLimitRow, ...]
    """Ordered by currency, as stored."""
    allowed_merchants: tuple[str, ...]
    blocked_merchants: tuple[str, ...]
    valid_until: datetime | None
    effective_at: datetime
    is_expired: bool
    """``now >= valid_until`` at read time; never stored."""
    created_by: uuid.UUID
    """The human principal that created the version."""
    created_at: datetime


@dataclass(frozen=True, slots=True)
class PolicyVersionPage:
    items: tuple[PolicyVersionView, ...]
    has_more: bool


def policy_version_view(row: PolicyVersionRow, now: datetime) -> PolicyVersionView:
    return PolicyVersionView(
        policy_id=row.policy_id,
        policy_version_id=row.id,
        agent_id=row.agent_id,
        version=row.version,
        limits=row.limits,
        allowed_merchants=row.allowed_merchants,
        blocked_merchants=row.blocked_merchants,
        valid_until=row.valid_until,
        effective_at=row.effective_at,
        is_expired=row.valid_until is not None and now >= row.valid_until,
        created_by=row.created_by,
        created_at=row.created_at,
    )
