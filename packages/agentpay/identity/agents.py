"""Agent status state machine and PATCH change computation (DATA_MODEL §8.1, API_SPEC §6.8)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from agentpay.identity.names import normalize_name


class AgentStatus(StrEnum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"
    """Terminal (ID-6)."""


_TRANSITIONS: dict[AgentStatus, frozenset[AgentStatus]] = {
    AgentStatus.ACTIVE: frozenset({AgentStatus.SUSPENDED, AgentStatus.REVOKED}),
    AgentStatus.SUSPENDED: frozenset({AgentStatus.ACTIVE, AgentStatus.REVOKED}),
    AgentStatus.REVOKED: frozenset(),
}

PATCHABLE_STATUSES = frozenset({AgentStatus.ACTIVE, AgentStatus.SUSPENDED})
"""``REVOKED`` is reached only through the revoke operation (API_SPEC §6.8, §6.9)."""


class IllegalAgentTransitionError(ValueError):
    """The requested status change is not in the transition table."""


def require_transition(current: AgentStatus, target: AgentStatus) -> None:
    """Raise unless ``current -> target`` is a legal transition. Same-state is not a transition."""
    if target not in _TRANSITIONS[current]:
        raise IllegalAgentTransitionError(f"an agent cannot go from {current} to {target}")


@dataclass(frozen=True, slots=True)
class AgentChanges:
    """What a PATCH changes; ``None`` means the field is unchanged."""

    old_name: str
    old_status: AgentStatus
    new_name: str | None
    new_status: AgentStatus | None

    @property
    def is_empty(self) -> bool:
        return self.new_name is None and self.new_status is None

    @property
    def name(self) -> str:
        return self.old_name if self.new_name is None else self.new_name

    @property
    def status(self) -> AgentStatus:
        return self.old_status if self.new_status is None else self.new_status

    def as_audit_changes(self) -> dict[str, list[str]]:
        """The ``agent.updated`` metadata value: ``{field: [old, new]}`` (DATA_MODEL §11.1)."""
        changes: dict[str, list[str]] = {}
        if self.new_name is not None:
            changes["name"] = [self.old_name, self.new_name]
        if self.new_status is not None:
            changes["status"] = [self.old_status.value, self.new_status.value]
        return changes


def validate_patch(
    name: str | None, status: AgentStatus | None
) -> tuple[str | None, AgentStatus | None]:
    """Check a PATCH before any read: at least one field, a valid name, a patchable status."""
    if name is None and status is None:
        raise ValueError("an update must change at least one field")
    normalized = None if name is None else normalize_name(name)
    if status is not None and status not in PATCHABLE_STATUSES:
        raise IllegalAgentTransitionError(f"status {status} cannot be set by an update")
    return normalized, status


def compute_agent_changes(
    current_name: str,
    current_status: AgentStatus,
    *,
    name: str | None,
    status: AgentStatus | None,
) -> AgentChanges:
    """Fields that differ from the current row. Setting the current value is not a change."""
    new_name, new_status = validate_patch(name, status)
    if current_status is AgentStatus.REVOKED:
        raise IllegalAgentTransitionError("a revoked agent cannot be updated")
    if new_name == current_name:
        new_name = None
    if new_status is current_status:
        new_status = None
    if new_status is not None:
        require_transition(current_status, new_status)
    return AgentChanges(current_name, current_status, new_name, new_status)
