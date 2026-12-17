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
    PAYLOAD_TOO_LARGE = "payload_too_large"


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
    ProblemCode.PAYLOAD_TOO_LARGE: "Payload too large",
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
