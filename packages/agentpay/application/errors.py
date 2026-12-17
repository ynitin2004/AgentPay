"""Use-case outcomes that are not success. ``code`` is the API_SPEC §2.2 problem code.

Repositories raise the constraint-mapped errors (DATA_MODEL §12) so a use case never sees a
driver exception for an expected conflict. Input-rule failures are the ``ValueError``
subclasses in ``agentpay.identity`` (``422 validation_error``).
"""

from __future__ import annotations

from typing import ClassVar


class ApplicationError(Exception):
    code: ClassVar[str]


class AgentNotFoundError(ApplicationError):
    """No such agent in the caller's tenant: another tenant's agent is indistinguishable."""

    code = "not_found"


class AgentRevokedError(ApplicationError):
    code = "agent_revoked"


class AgentNameConflictError(ApplicationError):
    code = "agent_name_conflict"


class CredentialRotationConflictError(ApplicationError):
    """``replaces_credential_id`` is not the agent's current credential (lost race or stale)."""

    code = "credential_rotation_conflict"


class AuthenticationUnavailableError(ApplicationError):
    """Verification cannot complete; fail closed (``503``)."""

    code = "authentication_unavailable"


class InvariantViolationError(ApplicationError):
    """State the locks and constraints should make impossible. A bug; the transaction rolls back."""

    code = "internal_error"


class CredentialHashCollisionError(InvariantViolationError):
    """Two credentials hashed to the same value: the random source is broken (DATA_MODEL §12)."""


class RevokedRowUpdateError(AgentRevokedError):
    """The terminal-state trigger refused an update. Unreachable behind the agent-row lock, so
    the repository logs it at ERROR; mapped to ``409 agent_revoked`` (DATA_MODEL §12)."""
