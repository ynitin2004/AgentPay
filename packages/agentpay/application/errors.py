"""Use-case outcomes that are not success. ``code`` is the API_SPEC §2.2 problem code.

Repositories raise the constraint-mapped errors (DATA_MODEL §12) so a use case never sees a
driver exception for an expected conflict. Input-rule failures are the ``ValueError``
subclasses in ``agentpay.identity`` (``422 validation_error``).
"""

from __future__ import annotations

import uuid
from typing import ClassVar

from agentpay.application.ports import AuthenticationUnavailableCause
from agentpay.domain.grant import GrantStatus
from agentpay.domain.principals import ActorType
from agentpay.domain.purchase import PurchaseStatus, ReasonCode
from agentpay.identity.rejections import AuthFailureReason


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


class PolicyVersionConflictError(ApplicationError):
    """A policy ``PUT`` whose ``base_version`` is not the agent's current version and whose
    document differs from the current one (ADR-082). ``current_version`` is ``None`` when the
    agent has no policy; after a bypassed lock (``policy_versions_policy_version_key``) it is
    the version found to exist, a lower bound of the current one (DATA_MODEL §16.14)."""

    code = "policy_version_conflict"

    def __init__(self, current_version: int | None) -> None:
        super().__init__("policy version conflict")
        self.current_version = current_version


class PurchaseRequestNotFoundError(ApplicationError):
    """No such request visible to the caller: unknown, another tenant's, or (for an agent)
    another agent's request are indistinguishable (API_SPEC §6.16)."""

    code = "not_found"


class PolicyNotFoundError(ApplicationError):
    """The agent exists in the caller's tenant but has no policy version yet."""

    code = "policy_not_found"


class InvalidPolicyError(ValueError):
    """A policy document that breaks API_SPEC §13.1 (``422 validation_error``). ``field`` is
    the body field it concerns; the message never echoes caller input."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


class InvalidPurchaseRequestError(ValueError):
    """A purchase-request body that breaks API_SPEC §6.14 / §1.4 / §1.7 (``422
    validation_error``). ``field`` is the body field; the message never echoes caller input."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


class InvalidIdempotencyKeyError(ApplicationError):
    """``Idempotency-Key`` present but not 1-128 of ``[A-Za-z0-9._:-]``, or containing
    ``agp_`` (API_SPEC §5.2, ADR-084). The value is never echoed or logged."""

    code = "invalid_idempotency_key"


class IdempotencyKeyConflictError(ApplicationError):
    """Same idempotency scope, different canonical request hash (ADR-023). ``resource_id`` is
    the purchase request the key already created; it goes to the audit row, not the caller."""

    code = "idempotency_key_conflict"

    def __init__(self, resource_id: uuid.UUID) -> None:
        super().__init__("idempotency key conflict")
        self.resource_id = resource_id


class IdempotencyInProgressError(ApplicationError):
    """The first request with this key did not finish within the lock wait (DATA_MODEL §16.8
    step 3, §16.14). Nothing was created; the caller retries."""

    code = "idempotency_in_progress"


class BudgetBusyError(ApplicationError):
    """The agent's budget bucket could not be locked within the lock timeout (DATA_MODEL
    §17.5 steps 5a-5b, §17.13; ADR-095 (5)). Everything rolled back, the key is not consumed;
    the caller retries (``503``, ``Retry-After: 1``)."""

    code = "budget_busy"


class PurchaseRequestNotPendingError(ApplicationError):
    """Approve or deny on a request that is not ``PENDING_APPROVAL`` (DATA_MODEL §18.7 A2), or
    that was past its deadline and has just been expired in the same call (A3, ``status`` is
    ``EXPIRED``). ``409``; the idempotency key is not consumed (API_SPEC §16.7)."""

    code = "purchase_request_not_pending"

    def __init__(self, status: PurchaseStatus) -> None:
        super().__init__(f"purchase request is {status.value}")
        self.status = status


class PurchaseRequestBusyError(ApplicationError):
    """A row lock of an approve or deny (agent, request, reservation, bucket) was not granted
    within the lock timeout (DATA_MODEL §18.13, A15). Everything rolled back, the key is not
    consumed; ``503``, ``Retry-After: 1``."""

    code = "purchase_request_busy"


# ---- M5 grants (API_SPEC §17.13; DATA_MODEL §19.9) ----


class PurchaseRequestNotApprovedError(ApplicationError):
    """Issue on a request that is neither ``APPROVED`` nor ``AUTHORIZED`` with a grant, or
    that was past its deadline and has just been expired in the same call (``request_status``
    ``EXPIRED``, M5-00b). ``409``."""

    code = "purchase_request_not_approved"

    def __init__(self, request_status: PurchaseStatus) -> None:
        super().__init__(f"purchase request is {request_status.value}")
        self.request_status = request_status


class GrantNotUsableError(ApplicationError):
    """Re-issue (or execute, M5-05b) on a grant that is not stored ``ISSUED`` before its
    ``expires_at``. ``grant_status`` is the effective status (API_SPEC §17.2). ``409``."""

    code = "grant_not_usable"

    def __init__(self, grant_status: GrantStatus) -> None:
        super().__init__(f"grant is {grant_status.value}")
        self.grant_status = grant_status


class GrantNotRevocableError(ApplicationError):
    """Revoke on a ``CLAIMED``, ``CONSUMED`` or stored ``EXPIRED`` grant (nothing changed), or
    on an ``ISSUED`` grant whose request deadline had passed, after the expiry was committed
    (ADR-134). ``409``."""

    code = "grant_not_revocable"

    def __init__(self, grant_status: GrantStatus, request_status: PurchaseStatus) -> None:
        super().__init__(f"grant is {grant_status.value}")
        self.grant_status = grant_status
        self.request_status = request_status


class GrantNotFoundError(ApplicationError):
    """No such grant visible to the caller: unknown, another tenant's, or (for an agent)
    another agent's grant are indistinguishable (API_SPEC §17.1 "Holder"). ``404``."""

    code = "not_found"


class PurchaseRequestRevalidationDeniedError(ApplicationError):
    """Boundary re-evaluation B1/B2 (DATA_MODEL §19.7): the denial and release are committed.
    ``409`` with ``request_status: DENIED`` and the boundary's ``reason_codes``."""

    code = "purchase_request_revalidation_denied"
    request_status = PurchaseStatus.DENIED

    def __init__(self, reason_codes: tuple[ReasonCode, ...]) -> None:
        super().__init__("purchase request denied on re-evaluation")
        self.reason_codes = reason_codes


class ApprovalRequiredError(ApplicationError):
    """Boundary re-evaluation B4 (DATA_MODEL §19.7): an approval is now required and the
    request has none; cancellation and release are committed. ``409`` with
    ``request_status: CANCELLED``."""

    code = "approval_required"
    request_status = PurchaseStatus.CANCELLED


# M5-05b
class InvalidGrantError(ApplicationError):
    """Execute whose ``grant_token`` does not verify against the grant's current hash
    (DATA_MODEL §19.9.2 step 5). ``403``; ``grant.rejected`` (``token_mismatch``) is written in
    its own transaction; nothing claimed, the key not consumed."""

    code = "invalid_grant"


# M5-05b
class GrantBindingMismatchError(ApplicationError):
    """Execute whose ``merchant_id``, ``amount_minor`` or ``currency`` differs from the grant's
    binding (§19.9.2 step 6). ``fields`` names the differing members, in body order, for the
    audit row only; the asserted values are never kept. ``409``; nothing claimed."""

    code = "grant_binding_mismatch"

    def __init__(self, fields: tuple[str, ...]) -> None:
        super().__init__("grant binding mismatch")
        self.fields = fields


# M5-05b
class ExecutionNotFoundError(ApplicationError):
    """No such execution visible to the caller: unknown, another tenant's, or (for an agent)
    one of another agent's requests are indistinguishable (API_SPEC §17.5). ``404``."""

    code = "not_found"


# M5-05b
class InvalidExecutionRequestError(ValueError):
    """An execute body that breaks API_SPEC §17.4 (``422 validation_error``). ``field`` is the
    body member; the message never echoes caller input, and never the token."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


class CredentialNoLongerValidError(ApplicationError):
    """The identity re-check inside a create transaction (ADR-083) found the agent revoked or
    the presenting credential revoked or expired since authentication: ``401``. ``reason`` is
    the ``AuthFailureReason`` value recorded as ``auth.rejected`` (R6-R8)."""

    code = "credential_revoked"

    def __init__(self, reason: AuthFailureReason) -> None:
        super().__init__(f"credential no longer valid ({reason.value})")
        self.reason = reason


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


# M5-05b
class GrantKeyUnavailableError(InvariantViolationError):
    """The grant's ``hash_key_id`` is not in this process's keyring (DATA_MODEL §19.6, F-92):
    fail closed, ``500 internal_error``, rolled back, ERROR log ``grant.key_unavailable``."""


class AdminCommandRefusedError(Exception):
    """An admin CLI command was refused and its transaction rolled back (DATA_MODEL §9.10).

    Not an ``ApplicationError``: no HTTP endpoint runs these use cases in M1, so they have no
    problem code. The CLI prints the message and exits non-zero. Messages never echo input.
    """


class TenantNotFoundError(AdminCommandRefusedError):
    def __init__(self) -> None:
        super().__init__("no tenant has that ID")


class MembershipInOtherTenantError(AdminCommandRefusedError):
    """The human already belongs to another tenant; a human has at most one in M1 (ID-8,
    ADR-059 (1), DATA_MODEL §12 ``tenant_memberships_one_tenant_per_human``)."""

    def __init__(self) -> None:
        super().__init__("the human is already a member of another tenant")


class RevokedRowUpdateError(AgentRevokedError):
    """The terminal-state trigger refused an update. Unreachable behind the agent-row lock, so
    the repository logs it at ERROR; mapped to ``409 agent_revoked`` (DATA_MODEL §12)."""


# ---- M8 webhook endpoints (API_SPEC §21.3-§21.5, §21.11.1; DATA_MODEL §22.6) ----


class WebhookEndpointNotFoundError(ApplicationError):
    """No such endpoint in the caller's tenant: another tenant's endpoint is indistinguishable."""

    code = "not_found"


class WebhookEndpointUrlConflictError(ApplicationError):
    """An ``ACTIVE`` endpoint of the tenant already has this normalised URL (WH-2)."""

    code = "webhook_endpoint_url_conflict"


class WebhookEndpointLimitReachedError(ApplicationError):
    """The tenant already has ``MAX_ACTIVE_ENDPOINTS`` ``ACTIVE`` endpoints (WH-1)."""

    code = "webhook_endpoint_limit_reached"


class WebhookEndpointDisabledError(ApplicationError):
    """Rotate on a ``DISABLED`` endpoint (terminal, §21.1)."""

    code = "webhook_endpoint_disabled"


class WebhookSecretRotationConflictError(ApplicationError):
    """``current_secret_id`` is not the endpoint's current secret (stale or raced)."""

    code = "webhook_secret_rotation_conflict"


class InvalidWebhookEventTypesError(ValueError):
    """``event_types`` is not 1 to 10 unique values from API_SPEC §21.6.1 (``422
    validation_error``). The message never echoes a value."""
