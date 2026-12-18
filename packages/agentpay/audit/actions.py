"""The audit action catalogue and its per-action metadata allow-lists (DATA_MODEL §11.1).

The database checks only the action's format; this enum is the catalogue (DATA_MODEL §3.6).
No metadata value is ever a secret, token, hash, or presented credential.
"""

from __future__ import annotations

from enum import StrEnum


class AuditAction(StrEnum):
    TENANT_CREATED = "tenant.created"
    AGENT_CREATED = "agent.created"
    AGENT_UPDATED = "agent.updated"
    AGENT_CREDENTIAL_ROTATED = "agent.credential_rotated"
    AGENT_REVOKED = "agent.revoked"
    AUTH_REJECTED = "auth.rejected"
    ACCESS_DENIED = "access.denied"
    RESOURCE_NOT_FOUND = "resource.not_found"
    REQUEST_REJECTED = "request.rejected"
    MEMBERSHIP_ROLE_GRANTED = "membership.role_granted"


class ResourceType(StrEnum):
    TENANT = "tenant"
    AGENT = "agent"
    AGENT_CREDENTIAL = "agent_credential"
    TENANT_MEMBERSHIP = "tenant_membership"


METADATA_KEYS: dict[AuditAction, frozenset[str]] = {
    AuditAction.TENANT_CREATED: frozenset({"name"}),
    AuditAction.AGENT_CREATED: frozenset({"name", "credential_id", "scopes", "expires_at"}),
    AuditAction.AGENT_UPDATED: frozenset({"changes"}),
    AuditAction.AGENT_CREDENTIAL_ROTATED: frozenset(
        {"old_credential_id", "new_credential_id", "scopes", "expires_at"}
    ),
    AuditAction.AGENT_REVOKED: frozenset({"revoked_credential_ids"}),
    AuditAction.AUTH_REJECTED: frozenset({"reason"}),
    AuditAction.ACCESS_DENIED: frozenset({"reason", "required", "method", "path"}),
    AuditAction.RESOURCE_NOT_FOUND: frozenset({"requested_id_valid", "method", "path"}),
    AuditAction.REQUEST_REJECTED: frozenset({"forbidden_fields", "method", "path"}),
    AuditAction.MEMBERSHIP_ROLE_GRANTED: frozenset({"human_principal_id", "role"}),
}

AUTH_REJECTED_REASONS = frozenset({"credential_expired", "credential_rotated", "agent_revoked"})
"""The only ``auth.rejected`` reasons: failures after possession was proven (DATA_MODEL §11.1).
Every other authentication failure has no proven tenant and is a security event (ADR-058,
ADR-059 (5)), so it cannot reach a tenant's audit even by mistake."""

ACCESS_DENIED_REASONS = frozenset(
    {"principal_type_not_allowed", "insufficient_role", "insufficient_scope"}
)
"""The only ``access.denied`` reasons: R12-R16 for a principal with a tenant (DATA_MODEL §11.1).
QA-M1-18-3: a tenant-less authentication failure is refused here as it is by ``auth.rejected``."""

SERVER_OWNED_FIELDS = frozenset(
    {
        "tenant_id",
        "agent_id",
        "id",
        "status",
        "created_at",
        "updated_at",
        "revoked_at",
        "expires_at",
        "last_used_at",
        "credential_id",
        "secret",
        "credential_hash",
        "scopes",
        "role",
        "roles",
        "platform_admin",
        "actor_type",
        "actor_id",
    }
)
"""API_SPEC §1.4: names a caller can never set, except where an endpoint allows one. The API
answers them with ``422 forbidden_field``; ``request.rejected`` stores only names from this set
(DATA_MODEL §9.8), so neither a value nor a caller-chosen name reaches the audit."""
