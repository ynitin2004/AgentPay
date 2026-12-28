"""RFC 9457 problem details: the single error shape every AgentPay HTTP surface returns.

``type`` is a stable URN per error code, so clients branch on ``type`` or ``code`` and never
on ``title`` or ``detail`` text.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

PROBLEM_MEDIA_TYPE = "application/problem+json"
_TYPE_PREFIX = "urn:agentpay:problem:"


class ProblemCode(StrEnum):
    VALIDATION_ERROR = "validation_error"
    NOT_FOUND = "not_found"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    HTTP_ERROR = "http_error"
    INTERNAL_ERROR = "internal_error"
    SERVICE_NOT_READY = "service_not_ready"
    # M1 authentication and authorization (API_SPEC §2.2, §3.5).
    UNAUTHENTICATED = "unauthenticated"
    INVALID_CREDENTIAL = "invalid_credential"
    CREDENTIAL_EXPIRED = "credential_expired"
    CREDENTIAL_REVOKED = "credential_revoked"
    AUTHENTICATION_UNAVAILABLE = "authentication_unavailable"
    INSUFFICIENT_SCOPE = "insufficient_scope"
    INSUFFICIENT_ROLE = "insufficient_role"
    PRINCIPAL_TYPE_NOT_ALLOWED = "principal_type_not_allowed"
    # M1 tenant and agent endpoints (API_SPEC §2.2, §6.3-§6.9).
    FORBIDDEN_FIELD = "forbidden_field"
    UNSUPPORTED_MEDIA_TYPE = "unsupported_media_type"
    INVALID_CURSOR = "invalid_cursor"
    IDEMPOTENCY_NOT_SUPPORTED = "idempotency_not_supported"
    TENANT_NAME_CONFLICT = "tenant_name_conflict"
    AGENT_NAME_CONFLICT = "agent_name_conflict"
    AGENT_REVOKED = "agent_revoked"
    CREDENTIAL_ROTATION_CONFLICT = "credential_rotation_conflict"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    # M2 policy endpoints (API_SPEC §2.2, §6.11-§6.13).
    POLICY_NOT_FOUND = "policy_not_found"
    POLICY_VERSION_CONFLICT = "policy_version_conflict"
    # M2 purchase-request creation (API_SPEC §2.2, §5.2).
    IDEMPOTENCY_KEY_REQUIRED = "idempotency_key_required"
    INVALID_IDEMPOTENCY_KEY = "invalid_idempotency_key"
    IDEMPOTENCY_KEY_CONFLICT = "idempotency_key_conflict"
    IDEMPOTENCY_IN_PROGRESS = "idempotency_in_progress"
    # M3 budget step (API_SPEC §2.2 "Added in M3", ADR-095 (5)).
    BUDGET_BUSY = "budget_busy"
    # M4 approve and deny (API_SPEC §2.2 "Added in M4", §16.3).
    PURCHASE_REQUEST_NOT_PENDING = "purchase_request_not_pending"
    PURCHASE_REQUEST_BUSY = "purchase_request_busy"
    # M5 grants and execution (API_SPEC §17.13).
    PURCHASE_REQUEST_NOT_APPROVED = "purchase_request_not_approved"
    PURCHASE_REQUEST_REVALIDATION_DENIED = "purchase_request_revalidation_denied"
    APPROVAL_REQUIRED = "approval_required"
    GRANT_NOT_USABLE = "grant_not_usable"
    GRANT_BINDING_MISMATCH = "grant_binding_mismatch"
    GRANT_NOT_REVOCABLE = "grant_not_revocable"
    INVALID_GRANT = "invalid_grant"
    # M6 rate limits (API_SPEC §2.2 "Added in M6", §18).
    RATE_LIMITED = "rate_limited"
    RATE_LIMIT_UNAVAILABLE = "rate_limit_unavailable"
    # M8 webhook endpoints (API_SPEC §21.11.1).
    WEBHOOK_URL_NOT_ALLOWED = "webhook_url_not_allowed"
    WEBHOOK_ENDPOINT_URL_CONFLICT = "webhook_endpoint_url_conflict"
    WEBHOOK_ENDPOINT_LIMIT_REACHED = "webhook_endpoint_limit_reached"
    WEBHOOK_ENDPOINT_DISABLED = "webhook_endpoint_disabled"
    WEBHOOK_SECRET_ROTATION_CONFLICT = "webhook_secret_rotation_conflict"  # noqa: S105  # nosec B105 - a code


_TITLES: dict[ProblemCode, str] = {
    ProblemCode.VALIDATION_ERROR: "Request validation failed",
    ProblemCode.NOT_FOUND: "Resource not found",
    ProblemCode.METHOD_NOT_ALLOWED: "Method not allowed",
    ProblemCode.HTTP_ERROR: "HTTP error",
    ProblemCode.INTERNAL_ERROR: "Internal server error",
    ProblemCode.SERVICE_NOT_READY: "Service not ready",
    ProblemCode.UNAUTHENTICATED: "Authentication required",
    ProblemCode.INVALID_CREDENTIAL: "Invalid credential",
    ProblemCode.CREDENTIAL_EXPIRED: "Credential expired",
    ProblemCode.CREDENTIAL_REVOKED: "Credential revoked",
    ProblemCode.AUTHENTICATION_UNAVAILABLE: "Authentication unavailable",
    ProblemCode.INSUFFICIENT_SCOPE: "Insufficient scope",
    ProblemCode.INSUFFICIENT_ROLE: "Insufficient role",
    ProblemCode.PRINCIPAL_TYPE_NOT_ALLOWED: "Principal type not allowed",
    ProblemCode.FORBIDDEN_FIELD: "Field cannot be set",
    ProblemCode.UNSUPPORTED_MEDIA_TYPE: "Unsupported media type",
    ProblemCode.INVALID_CURSOR: "Invalid cursor",
    ProblemCode.IDEMPOTENCY_NOT_SUPPORTED: "Idempotency key not supported",
    ProblemCode.TENANT_NAME_CONFLICT: "Tenant name already in use",
    ProblemCode.AGENT_NAME_CONFLICT: "Agent name already in use",
    ProblemCode.AGENT_REVOKED: "Agent revoked",
    ProblemCode.CREDENTIAL_ROTATION_CONFLICT: "Credential rotation conflict",
    ProblemCode.PAYLOAD_TOO_LARGE: "Payload too large",
    ProblemCode.POLICY_NOT_FOUND: "Policy not found",
    ProblemCode.POLICY_VERSION_CONFLICT: "Policy version conflict",
    ProblemCode.IDEMPOTENCY_KEY_REQUIRED: "Idempotency key required",
    ProblemCode.INVALID_IDEMPOTENCY_KEY: "Invalid idempotency key",
    ProblemCode.IDEMPOTENCY_KEY_CONFLICT: "Idempotency key reused with a different request",
    ProblemCode.IDEMPOTENCY_IN_PROGRESS: "Idempotency key in use",
    ProblemCode.BUDGET_BUSY: "Budget busy",
    ProblemCode.PURCHASE_REQUEST_NOT_PENDING: "Purchase request not pending",
    ProblemCode.PURCHASE_REQUEST_BUSY: "Purchase request busy",
    ProblemCode.PURCHASE_REQUEST_NOT_APPROVED: "Purchase request not approved",
    ProblemCode.PURCHASE_REQUEST_REVALIDATION_DENIED: "Purchase request denied on re-evaluation",
    ProblemCode.APPROVAL_REQUIRED: "Approval required",
    ProblemCode.GRANT_NOT_USABLE: "Grant not usable",
    ProblemCode.GRANT_BINDING_MISMATCH: "Grant binding mismatch",
    ProblemCode.GRANT_NOT_REVOCABLE: "Grant not revocable",
    ProblemCode.INVALID_GRANT: "Invalid grant",
    ProblemCode.RATE_LIMITED: "Rate limited",
    ProblemCode.RATE_LIMIT_UNAVAILABLE: "Rate limiting unavailable",
    ProblemCode.WEBHOOK_URL_NOT_ALLOWED: "Webhook URL not allowed",
    ProblemCode.WEBHOOK_ENDPOINT_URL_CONFLICT: "Webhook endpoint URL already in use",
    ProblemCode.WEBHOOK_ENDPOINT_LIMIT_REACHED: "Webhook endpoint limit reached",
    ProblemCode.WEBHOOK_ENDPOINT_DISABLED: "Webhook endpoint disabled",
    ProblemCode.WEBHOOK_SECRET_ROTATION_CONFLICT: "Webhook secret rotation conflict",
}


def problem_type(code: ProblemCode) -> str:
    return f"{_TYPE_PREFIX}{code.value.replace('_', '-')}"


@dataclass(frozen=True, slots=True)
class ProblemDetails:
    code: ProblemCode
    status: int
    detail: str
    correlation_id: str | None = None
    extensions: dict[str, Any] = field(default_factory=dict)

    @property
    def type(self) -> str:
        return problem_type(self.code)

    @property
    def title(self) -> str:
        return _TITLES[self.code]

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            **self.extensions,
            "type": self.type,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "code": self.code.value,
        }
        if self.correlation_id is not None:
            body["correlation_id"] = self.correlation_id
        return body
