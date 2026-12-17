"""Map use-case outcomes that are not success to problems (API_SPEC §2.2).

Input-rule failures from ``agentpay.identity`` are ``422 validation_error`` located at the field
they concern; their messages never echo caller input. Conflicts and terminal states are
``409`` with their own code. ``AgentNotFoundError`` is not mapped here: the router records R17
before answering ``404`` (``not_found_problem``). Anything else propagates to the ``500``
handler.
"""

from __future__ import annotations

from agentpay.application.context import RequestOrigin
from agentpay.application.errors import (
    AgentNameConflictError,
    AgentRevokedError,
    ApplicationError,
    CredentialRotationConflictError,
    InvariantViolationError,
    TenantNameConflictError,
)
from agentpay.domain.problem_details import ProblemCode
from agentpay.identity.agents import IllegalAgentTransitionError
from agentpay.identity.credentials import InvalidCredentialLifetimeError
from agentpay.identity.names import InvalidNameError
from agentpay.identity.scopes import InvalidScopesError
from apps.api.errors import ProblemError
from apps.api.request_input import error_item, problem, validation_error

INPUT_RULE_ERRORS: tuple[type[ValueError], ...] = (
    InvalidNameError,
    InvalidScopesError,
    InvalidCredentialLifetimeError,
    IllegalAgentTransitionError,
)

_FIELD_OF: dict[type[ValueError], str] = {
    InvalidNameError: "name",
    InvalidScopesError: "scopes",
    InvalidCredentialLifetimeError: "credential_expires_in_days",
    IllegalAgentTransitionError: "status",
}

_CONFLICTS: dict[type[ApplicationError], tuple[ProblemCode, str]] = {
    TenantNameConflictError: (
        ProblemCode.TENANT_NAME_CONFLICT,
        "A tenant with this name already exists.",
    ),
    AgentNameConflictError: (
        ProblemCode.AGENT_NAME_CONFLICT,
        "An agent with this name already exists in the tenant.",
    ),
    AgentRevokedError: (ProblemCode.AGENT_REVOKED, "The agent is revoked and cannot change."),
    CredentialRotationConflictError: (
        ProblemCode.CREDENTIAL_ROTATION_CONFLICT,
        "The credential named is not the agent's current credential.",
    ),
}

NOT_FOUND_DETAIL = "The resource was not found."


def input_rule_problem(error: ValueError, origin: RequestOrigin) -> ProblemError:
    field = next(
        (name for kind, name in _FIELD_OF.items() if isinstance(error, kind)),
        None,
    )
    location = ["body"] if field is None else ["body", field]
    return validation_error(origin, [error_item(location, str(error), "value_error")])


def conflict_problem(error: ApplicationError, origin: RequestOrigin) -> ProblemError:
    """``409`` for a mapped conflict. A bug (``InvariantViolationError``) or an unmapped error
    is re-raised so it becomes a ``500``, never a client error."""
    if isinstance(error, InvariantViolationError):
        raise error
    for kind, (code, detail) in _CONFLICTS.items():
        if isinstance(error, kind):
            return problem(code, 409, detail, origin)
    raise error


def not_found_problem(origin: RequestOrigin) -> ProblemError:
    """The same body for an unknown ID, another tenant's ID, and a malformed ID (API_SPEC §3.6)."""
    return problem(ProblemCode.NOT_FOUND, 404, NOT_FOUND_DETAIL, origin)
