"""Use-case outcomes that are not success. ``code`` is the API_SPEC §2.2 problem code.

Repositories raise the constraint-mapped errors (DATA_MODEL §12) so a use case never sees a
driver exception for an expected conflict. Input-rule failures are the ``ValueError``
subclasses in ``agentpay.identity`` (``422 validation_error``).
"""

from __future__ import annotations

from typing import ClassVar

from agentpay.application.ports import AuthenticationUnavailableCause
from agentpay.domain.principals import ActorType


class ApplicationError(Exception):
    code: ClassVar[str]


class AgentNotFoundError(ApplicationError):
    """No such agent in the caller's tenant: another tenant's agent is indistinguishable."""

    code = "not_found"


class AgentRevokedError(ApplicationError):
    code = "agent_revoked"


class AgentNameConflictError(ApplicationError):
    code = "agent_name_conflict"


class TenantNameConflictError(ApplicationError):
    """Another tenant already has the name, compared case-insensitively (DATA_MODEL §9.1)."""

    code = "tenant_name_conflict"


class CredentialRotationConflictError(ApplicationError):
    """``replaces_credential_id`` is not the agent's current credential (lost race or stale)."""

    code = "credential_rotation_conflict"


class AuthenticationUnavailableError(ApplicationError):
    """Verification cannot complete; fail closed (``503``).

    ``principal_type`` (from bearer routing) and ``cause`` are the labels of
    ``agentpay_authentication_unavailable_total`` (ADR-070), counted once by the outermost
    authentication use case.
    """

    code = "authentication_unavailable"

    def __init__(self, *, principal_type: ActorType, cause: AuthenticationUnavailableCause) -> None:
        super().__init__(f"authentication unavailable ({principal_type}, {cause})")
        self.principal_type = principal_type
        self.cause = cause


class InvariantViolationError(ApplicationError):
    """State the locks and constraints should make impossible. A bug; the transaction rolls back."""

    code = "internal_error"


class CredentialHashCollisionError(InvariantViolationError):
    """Two credentials hashed to the same value: the random source is broken (DATA_MODEL §12)."""


class RevokedRowUpdateError(AgentRevokedError):
    """The terminal-state trigger refused an update. Unreachable behind the agent-row lock, so
    the repository logs it at ERROR; mapped to ``409 agent_revoked`` (DATA_MODEL §12)."""
