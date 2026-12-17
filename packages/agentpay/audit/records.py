"""Audit and security-event records (DATA_MODEL §3.6, §3.7, §11).

Each record checks the rules the database also checks, plus the metadata allow-list, so a
programming error fails here, in a unit test, rather than as a constraint violation.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from agentpay.audit.actions import METADATA_KEYS, AuditAction, ResourceType
from agentpay.domain.principals import ActorType

_CORRELATION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", re.ASCII)


def _require_aware(value: datetime, what: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{what} must carry a timezone")


def _require_correlation_id(value: str) -> None:
    if not isinstance(value, str) or _CORRELATION_ID.fullmatch(value) is None:
        raise ValueError("correlation_id does not match the API pattern")


def audit_timestamp(value: datetime) -> str:
    """RFC 3339 in UTC with microseconds and ``Z``, as the API writes timestamps (API_SPEC §1.1)."""
    _require_aware(value, "timestamp")
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True, slots=True)
class Actor:
    """Who performed an action. Only the operator (the CLI) has no ID (ADR-064)."""

    actor_type: ActorType
    actor_id: uuid.UUID | None

    def __post_init__(self) -> None:
        if (self.actor_type is ActorType.OPERATOR) != (self.actor_id is None):
            raise ValueError("an actor ID is required exactly when the actor is not the operator")

    @classmethod
    def agent(cls, agent_id: uuid.UUID) -> Actor:
        return cls(ActorType.AGENT, agent_id)

    @classmethod
    def human(cls, human_principal_id: uuid.UUID) -> Actor:
        return cls(ActorType.HUMAN, human_principal_id)

    @classmethod
    def operator(cls) -> Actor:
        return cls(ActorType.OPERATOR, None)


def _require_plain_json(value: Any, path: str) -> None:
    """Allow only JSON values that round-trip exactly: no floats, bytes, or other objects.

    A ``Secret`` (or anything else not listed) is rejected, so a secret cannot reach an audit
    row even through a nested value.
    """
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, list | tuple):
        for index, item in enumerate(value):
            _require_plain_json(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"metadata {path} has a non-string key")
            _require_plain_json(item, f"{path}.{key}")
        return
    raise ValueError(f"metadata {path} is not a plain JSON value")


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """One ``audit_events`` row. Written in the same transaction as the change it describes."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    created_at: datetime
    actor: Actor
    action: AuditAction
    resource_type: ResourceType | None
    resource_id: uuid.UUID | None
    correlation_id: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_aware(self.created_at, "created_at")
        _require_correlation_id(self.correlation_id)
        unexpected = set(self.metadata) - METADATA_KEYS[self.action]
        if unexpected:
            raise ValueError(
                f"metadata keys {sorted(unexpected)} are not allowed for {self.action}"
            )
        _require_plain_json(dict(self.metadata), "metadata")


class SecurityEventReason(StrEnum):
    """Closed set, mirrored by ``security_events_reason_valid`` (DATA_MODEL §11.2)."""

    MISSING_AUTHORIZATION = "missing_authorization"
    MALFORMED_AUTHORIZATION = "malformed_authorization"
    MALFORMED_CREDENTIAL = "malformed_credential"
    UNKNOWN_CREDENTIAL = "unknown_credential"
    # S105/B105: reason codes whose names contain "secret", not secret values.
    SECRET_MISMATCH = "secret_mismatch"  # noqa: S105  # nosec B105
    SECRET_UNVERIFIABLE = "secret_unverifiable"  # noqa: S105  # nosec B105
    JWT_MALFORMED = "jwt_malformed"
    JWT_ALGORITHM = "jwt_algorithm"
    JWT_SIGNATURE = "jwt_signature"
    JWT_ISSUER = "jwt_issuer"
    JWT_AUDIENCE = "jwt_audience"
    JWT_NOT_YET_VALID = "jwt_not_yet_valid"
    JWT_CLAIMS = "jwt_claims"
    JWT_EXPIRED = "jwt_expired"
    PRINCIPAL_TYPE_NOT_ALLOWED = "principal_type_not_allowed"
    INSUFFICIENT_ROLE = "insufficient_role"
    PLATFORM_ADMIN_GRANTED = "platform_admin_granted"
    PLATFORM_ADMIN_REVOKED = "platform_admin_revoked"


@dataclass(frozen=True, slots=True)
class SecurityEventRecord:
    """One ``security_events`` row (ADR-058, ADR-064). The writer arrives with task M1-18."""

    id: uuid.UUID
    created_at: datetime
    reason: SecurityEventReason
    correlation_id: str
    principal_type: ActorType | None = None
    credential_id: uuid.UUID | None = None
    human_issuer: str | None = None
    human_subject: str | None = None
    request_method: str | None = None
    request_path: str | None = None
    client_address: str | None = None

    def __post_init__(self) -> None:
        _require_aware(self.created_at, "created_at")
        _require_correlation_id(self.correlation_id)
        if self.principal_type is ActorType.OPERATOR:
            raise ValueError("a security event principal is an agent or a human")
        if (self.human_issuer is None) != (self.human_subject is None):
            raise ValueError("human issuer and subject are recorded together or not at all")
