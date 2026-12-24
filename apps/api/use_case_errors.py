"""Map use-case outcomes that are not success to problems (API_SPEC §2.2).

Input-rule failures from ``agentpay.identity`` are ``422 validation_error`` located at the field
they concern; their messages never echo caller input. Conflicts and terminal states are
``409`` with their own code. ``AgentNotFoundError`` is not mapped here: the router records R17
before answering ``404`` (``not_found_problem``). The M5 grant refusals are mapped by
``grant_refusal_problem`` (API_SPEC §17.13). Anything else propagates to the ``500`` handler.
"""

from __future__ import annotations

from agentpay.application.context import RequestOrigin
from agentpay.application.errors import (
    AgentNameConflictError,
    AgentRevokedError,
    ApplicationError,
    ApprovalRequiredError,
    CredentialNoLongerValidError,
    CredentialRotationConflictError,
    GrantBindingMismatchError,
    GrantNotRevocableError,
    GrantNotUsableError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvalidGrantError,
    InvariantViolationError,
    PurchaseRequestBusyError,
    PurchaseRequestNotApprovedError,
    PurchaseRequestRevalidationDeniedError,
    TenantNameConflictError,
)
from agentpay.domain.problem_details import ProblemCode, ProblemDetails
from agentpay.identity.agents import IllegalAgentTransitionError
from agentpay.identity.credentials import InvalidCredentialLifetimeError
from agentpay.identity.names import InvalidNameError
from agentpay.identity.scopes import InvalidScopesError
from apps.api.auth import WWW_AUTHENTICATE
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


def _retry_later(
    code: ProblemCode, status: int, detail: str, origin: RequestOrigin
) -> ProblemError:
    return ProblemError(
        ProblemDetails(
            code=code, status=status, detail=detail, correlation_id=origin.correlation_id
        ),
        headers={"Retry-After": "1"},
    )


def grant_refusal_problem(error: ApplicationError, origin: RequestOrigin) -> ProblemError:
    """The problem for a refusal of the grant use cases (API_SPEC §17.3-§17.6, §17.13).

    Status extensions are named ``request_status`` and ``grant_status``, never ``status``, which
    RFC 9457 reserves for the HTTP code (ADR-112). Details are fixed text: no asserted value,
    token, key or lock holder. A bug (``InvariantViolationError``, including an unloaded grant
    key) or an unmapped error is re-raised so it becomes a ``500``.
    """
    if isinstance(error, InvariantViolationError):
        raise error
    if isinstance(error, PurchaseRequestNotApprovedError):
        return problem(
            ProblemCode.PURCHASE_REQUEST_NOT_APPROVED,
            409,
            "The purchase request is not approved, so no grant can be issued.",
            origin,
            request_status=error.request_status.value,
        )
    if isinstance(error, PurchaseRequestRevalidationDeniedError):
        return problem(
            ProblemCode.PURCHASE_REQUEST_REVALIDATION_DENIED,
            409,
            "Re-evaluation against the current policy denied the purchase request; its budget"
            " hold was released.",
            origin,
            request_status=error.request_status.value,
            reason_codes=[code.value for code in error.reason_codes],
        )
    if isinstance(error, ApprovalRequiredError):
        return problem(
            ProblemCode.APPROVAL_REQUIRED,
            409,
            "The current policy requires a human approval the purchase request does not have;"
            " it was cancelled and its budget hold released.",
            origin,
            request_status=error.request_status.value,
        )
    if isinstance(error, GrantNotUsableError):
        return problem(
            ProblemCode.GRANT_NOT_USABLE,
            409,
            "The grant is not usable.",
            origin,
            grant_status=error.grant_status.value,
        )
    if isinstance(error, GrantBindingMismatchError):
        # The asserted values are not echoed, nor which members differ (API_SPEC §17.13).
        return problem(
            ProblemCode.GRANT_BINDING_MISMATCH,
            409,
            "The merchant, amount or currency does not match the grant.",
            origin,
        )
    if isinstance(error, GrantNotRevocableError):
        return problem(
            ProblemCode.GRANT_NOT_REVOCABLE,
            409,
            "The grant can no longer be revoked.",
            origin,
            grant_status=error.grant_status.value,
            request_status=error.request_status.value,
        )
    if isinstance(error, InvalidGrantError):
        return problem(
            ProblemCode.INVALID_GRANT, 403, "The grant token is not valid for this grant.", origin
        )
    if isinstance(error, IdempotencyKeyConflictError):
        return problem(
            ProblemCode.IDEMPOTENCY_KEY_CONFLICT,
            409,
            "This Idempotency-Key was already used with a different request.",
            origin,
        )
    if isinstance(error, IdempotencyInProgressError):
        return _retry_later(
            ProblemCode.IDEMPOTENCY_IN_PROGRESS,
            409,
            "A request with this Idempotency-Key is still in progress. Retry.",
            origin,
        )
    if isinstance(error, PurchaseRequestBusyError):
        return _retry_later(
            ProblemCode.PURCHASE_REQUEST_BUSY,
            503,
            "The purchase request is busy with another action. Nothing was changed. Retry.",
            origin,
        )
    if isinstance(error, CredentialNoLongerValidError):
        code = ProblemCode(error.reason.problem_code)
        expired = code is ProblemCode.CREDENTIAL_EXPIRED
        return ProblemError(
            ProblemDetails(
                code=code,
                status=401,
                detail=(
                    "The credential has expired." if expired else "The credential has been revoked."
                ),
                correlation_id=origin.correlation_id,
            ),
            headers={"WWW-Authenticate": WWW_AUTHENTICATE},
        )
    raise error
