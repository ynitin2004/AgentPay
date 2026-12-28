"""The audit action catalogue and its per-action metadata allow-lists (DATA_MODEL §11.1).

The database checks only the action's format; this enum is the catalogue (DATA_MODEL §3.6).
No metadata value is ever a secret, token, credential or grant hash, or presented credential;
the only hash allowed is a non-secret content hash where DATA_MODEL §16.12 names one.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Final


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
    POLICY_VERSION_CREATED = "policy.version_created"
    PURCHASE_REQUEST_CREATED = "purchase_request.created"
    PURCHASE_REQUEST_IDEMPOTENCY_CONFLICT = "purchase_request.idempotency_conflict"
    PURCHASE_REQUEST_EXPIRED = "purchase_request.expired"
    RESERVATION_EXPIRED = "reservation.expired"
    APPROVAL_APPROVED = "approval.approved"
    APPROVAL_REVALIDATION_DENIED = "approval.revalidation_denied"
    APPROVAL_DENIED = "approval.denied"
    APPROVAL_IDEMPOTENCY_CONFLICT = "approval.idempotency_conflict"
    # M5 grants (DATA_MODEL §19.16), issue, re-issue, revoke and expiry (M5-05a).
    GRANT_ISSUED = "grant.issued"
    GRANT_REISSUED = "grant.reissued"
    GRANT_REVOKED = "grant.revoked"
    GRANT_EXPIRED = "grant.expired"
    PURCHASE_REQUEST_REVALIDATION_DENIED = "purchase_request.revalidation_denied"
    PURCHASE_REQUEST_CANCELLED = "purchase_request.cancelled"
    # M5-05b: execute claim.
    GRANT_REJECTED = "grant.rejected"
    EXECUTION_REQUESTED = "execution.requested"
    EXECUTION_IDEMPOTENCY_CONFLICT = "execution.idempotency_conflict"
    # M5-06: written by the execution worker's TX-B, actor system (DATA_MODEL §19.16).
    EXECUTION_SUCCEEDED = "execution.succeeded"
    EXECUTION_FAILED = "execution.failed"
    EXECUTION_RECONCILIATION_REQUIRED = "execution.reconciliation_required"
    # M6-00b: the platform operator's resolve-execution, actor operator (DATA_MODEL §20.15).
    EXECUTION_RECONCILIATION_RESOLVED = "execution.reconciliation_resolved"
    # M8 webhook endpoints, actor the tenant admin (DATA_MODEL §22.11, API_SPEC §21.11.2).
    WEBHOOK_ENDPOINT_CREATED = "webhook_endpoint.created"
    WEBHOOK_ENDPOINT_SECRET_ROTATED = "webhook_endpoint.secret_rotated"  # noqa: S105  # nosec B105 - an action name
    WEBHOOK_ENDPOINT_DISABLED = "webhook_endpoint.disabled"


class ResourceType(StrEnum):
    """Mirrors ``audit_events_resource_type_valid`` (DATA_MODEL §16.4, §17.3)."""

    TENANT = "tenant"
    AGENT = "agent"
    AGENT_CREDENTIAL = "agent_credential"
    TENANT_MEMBERSHIP = "tenant_membership"
    POLICY_VERSION = "policy_version"
    PURCHASE_REQUEST = "purchase_request"
    SPENDING_RESERVATION = "spending_reservation"
    # ADR-137: only R17 names these; every other M5 row is about the purchase request.
    AUTHORIZATION_GRANT = "authorization_grant"
    EXECUTION_ATTEMPT = "execution_attempt"
    # DATA_MODEL §22.10 step 4 (054dda388d6a).
    WEBHOOK_ENDPOINT = "webhook_endpoint"


_APPROVE_KEYS = frozenset(
    {
        "approval_id",
        "action",
        "outcome",
        "reservation_id",
        "reservation_status",
        "revalidation_decision",
        "revalidation_reason_codes",
        "revalidation_policy_version_id",
    }
)

_GRANT_ISSUE_KEYS = frozenset(
    {
        "grant_id",
        "expires_at",
        "reservation_id",
        "revalidation_decision",
        "revalidation_reason_codes",
        "revalidation_policy_version_id",
    }
)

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
    # content_hash is the policy document's content hash (hex), not a credential or grant
    # hash; DATA_MODEL §16.12 allows it for this action only.
    AuditAction.POLICY_VERSION_CREATED: frozenset(
        {"agent_id", "policy_id", "version", "content_hash"}
    ),
    # Never purpose or description: caller (LLM) text stays out of the audit (§16.12).
    # reservation_id and budget_period from M3, null when no reservation (DATA_MODEL §17.11).
    AuditAction.PURCHASE_REQUEST_CREATED: frozenset(
        {
            "decision",
            "reason_codes",
            "policy_version_id",
            "merchant_id",
            "amount_minor",
            "currency",
            "reservation_id",
            "budget_period",
        }
    ),
    # A SHA-256 of the key, never the key (ADR-084).
    AuditAction.PURCHASE_REQUEST_IDEMPOTENCY_CONFLICT: frozenset({"idempotency_key_sha256"}),
    # Written by the expiry operation (janitor or a past-deadline approve/deny), actor system
    # (DATA_MODEL §18.11, ADR-096, ADR-109). reservation_id and reservation_status are null when
    # the request has no reservation (an M2-era row).
    # grant_id from M5 (DATA_MODEL §19.12 E4): the grant G1 expired, or null.
    AuditAction.PURCHASE_REQUEST_EXPIRED: frozenset(
        {"from_status", "expires_at", "reservation_id", "reservation_status", "source", "grant_id"}
    ),
    # Written beside purchase_request.expired when the hold moved, actor system (§17.11).
    AuditAction.RESERVATION_EXPIRED: frozenset(
        {"purchase_request_id", "agent_id", "amount_minor", "currency", "budget_period"}
    ),
    # Approve and deny, actor the human approver, resource the purchase request (DATA_MODEL
    # §18.11). Never the note, purpose, description, a key or a request hash (ADR-104).
    AuditAction.APPROVAL_APPROVED: _APPROVE_KEYS,
    AuditAction.APPROVAL_REVALIDATION_DENIED: _APPROVE_KEYS,
    AuditAction.APPROVAL_DENIED: frozenset(
        {"approval_id", "action", "outcome", "reservation_id", "reservation_status"}
    ),
    # A SHA-256 of the key, never the key (ADR-084); resource: the stored record's request.
    AuditAction.APPROVAL_IDEMPOTENCY_CONFLICT: frozenset({"operation", "idempotency_key_sha256"}),
    # ---- M5 grants (DATA_MODEL §19.16). Resource: the purchase request. Never the token, the
    # hash or its key ID.
    AuditAction.GRANT_ISSUED: _GRANT_ISSUE_KEYS,
    AuditAction.GRANT_REISSUED: _GRANT_ISSUE_KEYS,
    AuditAction.GRANT_REVOKED: frozenset(
        {"grant_id", "reservation_id", "reservation_status", "request_status"}
    ),
    # Actor system: the expiry operation's step G1 (janitor or a late revoke, ADR-134).
    AuditAction.GRANT_EXPIRED: frozenset({"grant_id", "expires_at"}),
    AuditAction.PURCHASE_REQUEST_REVALIDATION_DENIED: frozenset(
        {
            "boundary",
            "grant_id",
            "reservation_id",
            "policy_version_id",
            "decision",
            "reason_codes",
        }
    ),
    AuditAction.PURCHASE_REQUEST_CANCELLED: frozenset(
        {"boundary", "reason", "grant_id", "reservation_id"}
    ),
    # M5-05b. grant.rejected: own transaction; ``fields`` names the differing binding members
    # (binding_mismatch only), never the asserted values or the token.
    AuditAction.GRANT_REJECTED: frozenset({"grant_id", "reason", "fields"}),
    AuditAction.EXECUTION_REQUESTED: frozenset(
        {
            "execution_id",
            "grant_id",
            "revalidation_decision",
            "revalidation_reason_codes",
            "revalidation_policy_version_id",
        }
    ),
    # A SHA-256 of the key, never the key (ADR-084); own transaction.
    AuditAction.EXECUTION_IDEMPOTENCY_CONFLICT: frozenset({"operation", "idempotency_key_sha256"}),
    # M5-06: execution settlement, actor system, resource the purchase request (§19.16). Never
    # the grant token, hash, key ID or any simulator text.
    AuditAction.EXECUTION_SUCCEEDED: frozenset(
        {
            "execution_id",
            "grant_id",
            "attempt_count",
            "simulator_reference",
            "reservation_id",
            "reservation_status",
        }
    ),
    AuditAction.EXECUTION_FAILED: frozenset(
        {
            "execution_id",
            "grant_id",
            "attempt_count",
            "failure_code",
            "reservation_id",
            "reservation_status",
        }
    ),
    AuditAction.EXECUTION_RECONCILIATION_REQUIRED: frozenset(
        {"execution_id", "grant_id", "attempt_count", "last_error_code"}
    ),
    # M6-00b (ADR-144 (3), DATA_MODEL §20.15): resource the purchase request; evidence is
    # simulator_record or simulator_resend. Never the service token or any simulator text.
    AuditAction.EXECUTION_RECONCILIATION_RESOLVED: frozenset(
        {
            "execution_id",
            "grant_id",
            "outcome",
            "failure_code",
            "simulator_reference",
            "evidence",
            "reservation_id",
            "reservation_status",
        }
    ),
    # M8 (DATA_MODEL §22.11): never the secret, a ciphertext or the full URL, whose query
    # string may carry a receiver-side token; url_host only.
    AuditAction.WEBHOOK_ENDPOINT_CREATED: frozenset({"url_host", "event_types", "secret_id"}),
    AuditAction.WEBHOOK_ENDPOINT_SECRET_ROTATED: frozenset(
        {"secret_id", "previous_secret_id", "previous_secret_expires_at"}
    ),
    AuditAction.WEBHOOK_ENDPOINT_DISABLED: frozenset({"cancelled_delivery_count"}),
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
        # M2 additions (API_SPEC §1.4).
        "request_id",
        "decision",
        "reason_codes",
        "policy_id",
        "policy_version_id",
        "policy_version",
        "version",
        "request_hash",
        "content_hash",
        "idempotency_key",
        "policy_snapshot",
        "created_by",
        "effective_at",
        # M3 additions (API_SPEC §1.4).
        "reservation",
        "reservation_id",
        "budget_period",
        # M4 additions (API_SPEC §1.4); request_id, status and expires_at are already above.
        "approval",
        "approval_id",
        "approver",
        "approver_id",
        "action",
        "outcome",
        "revalidation",
        "decided_at",
        # M5 additions (API_SPEC §1.4, §17.14). `grant_token` is allowed only in the execute
        # body (§17.4), which names it in its input rules.
        "grant",
        "grant_id",
        "grant_hash",
        "grant_token",
        "execution",
        "execution_id",
        "attempt_count",
        "result",
        "failure_code",
        "simulator_reference",
        "claimed_at",
        "consumed_at",
        "completed_at",
        # M8 additions (API_SPEC §21.11.4). `current_secret_id` is accepted only in the rotate
        # body and is not server-owned.
        "webhook_endpoint_id",
        "secret_id",
        "secret_created_at",
        "previous_secret_id",
        "previous_secret_expires_at",
        "disabled_at",
        "delivery_id",
        "last_attempt_at",
        "next_attempt_at",
        "last_response_status",
        "last_failure",
        "signature",
    }
)
"""API_SPEC §1.4: names a caller can never set, except where an endpoint allows one. The API
answers them with ``422 forbidden_field``; ``request.rejected`` stores only names from this set
(DATA_MODEL §9.8), so neither a value nor a caller-chosen name reaches the audit."""


# ---- M7 read path (API_SPEC §19, ADR-167, ADR-169 (3)) ----------------------------------------

ACTION_FORMAT: Final = re.compile(r"[a-z][a-z_]*(\.[a-z][a-z_]*)+", re.ASCII)
"""``audit_events_action_format`` (DATA_MODEL §3.6); an ``action`` filter must match it whole."""

MAX_ACTION_LENGTH: Final = 64
"""The longest ``action`` filter accepted (API_SPEC §19.2)."""

APPROVER_AUDIT_RESOURCE_TYPES: Final = frozenset(
    {ResourceType.PURCHASE_REQUEST, ResourceType.SPENDING_RESERVATION}
)
"""ADR-167: the only rows a caller holding ``approver`` without ``tenant_admin`` may read.
A resource type added later is not here unless a new ADR adds it."""

_WITHHELD_ON_READ: Final = frozenset({"idempotency_key_sha256"})
"""Written for operators, never returned by the API (OQ-M7-3)."""

READ_METADATA_KEYS: Final[Mapping[AuditAction, frozenset[str]]] = {
    action: keys - _WITHHELD_ON_READ for action, keys in METADATA_KEYS.items()
}
"""The second, read-side allow-list (API_SPEC §19.3): each action's write keys minus
``idempotency_key_sha256``. Derived, so a new action is readable only once its write keys are
listed."""


def is_valid_action_filter(value: str) -> bool:
    """Whether ``value`` may be sent as the ``action`` filter (API_SPEC §19.2). A well-formed
    action that is not in the catalogue is valid: it matches nothing."""
    return len(value) <= MAX_ACTION_LENGTH and ACTION_FORMAT.fullmatch(value) is not None


def visible_metadata(action: str, metadata: Mapping[str, Any]) -> dict[str, Any]:
    """The stored ``metadata`` reduced to the read allow-list of its action; ``{}`` for an
    action this server does not know. Defence in depth: the write path already lists keys."""
    try:
        known = AuditAction(action)
    except ValueError:
        return {}
    keys = READ_METADATA_KEYS.get(known, frozenset())
    return {key: value for key, value in metadata.items() if key in keys}
