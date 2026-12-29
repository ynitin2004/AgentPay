"""Audit action catalogue, metadata allow-lists, and record invariants (DATA_MODEL §11)."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime

import pytest

from agentpay.audit.actions import METADATA_KEYS, AuditAction, ResourceType
from agentpay.audit.records import (
    Actor,
    AuditRecord,
    SecurityEventReason,
    SecurityEventRecord,
    audit_timestamp,
)
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.infrastructure.db import tables

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
TENANT = uuid.UUID("2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77")
AGENT = uuid.UUID("8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24")
HUMAN = Actor.human(uuid.UUID("11111111-1111-7111-8111-111111111111"))


def _record(**overrides: object) -> AuditRecord:
    values: dict[str, object] = {
        "id": uuid.uuid4(),
        "tenant_id": TENANT,
        "created_at": NOW,
        "actor": HUMAN,
        "action": AuditAction.AGENT_REVOKED,
        "resource_type": ResourceType.AGENT,
        "resource_id": AGENT,
        "correlation_id": "req-1",
        "metadata": {"revoked_credential_ids": [str(uuid.uuid4())]},
    }
    values.update(overrides)
    return AuditRecord(**values)  # type: ignore[arg-type]


def test_catalogue_matches_data_model() -> None:
    assert {action.value for action in AuditAction} == {
        "tenant.created",
        "agent.created",
        "agent.updated",
        "agent.credential_rotated",
        "agent.revoked",
        "auth.rejected",
        "access.denied",
        "resource.not_found",
        "request.rejected",
        "membership.role_granted",
        "policy.version_created",
        "purchase_request.created",
        "purchase_request.idempotency_conflict",
        "purchase_request.expired",
        "reservation.expired",
        "approval.approved",
        "approval.revalidation_denied",
        "approval.denied",
        "approval.idempotency_conflict",
        # DATA_MODEL §19.16, M5-05a's part.
        "grant.issued",
        "grant.reissued",
        "grant.revoked",
        "grant.expired",
        "purchase_request.revalidation_denied",
        "purchase_request.cancelled",
        # M5-05b's part.
        "grant.rejected",
        "execution.requested",
        "execution.idempotency_conflict",
        # M5-06 (DATA_MODEL §19.16): the execution worker's settlement actions.
        "execution.succeeded",
        "execution.failed",
        "execution.reconciliation_required",
        # M6-00b (DATA_MODEL §20.15): the platform operator's resolve-execution.
        "execution.reconciliation_resolved",
        # M8-06b (DATA_MODEL §22.11).
        "webhook_endpoint.created",
        "webhook_endpoint.secret_rotated",
        "webhook_endpoint.disabled",
    }
    assert METADATA_KEYS[AuditAction.GRANT_REJECTED] == {"grant_id", "reason", "fields"}
    assert METADATA_KEYS[AuditAction.EXECUTION_REQUESTED] == {
        "execution_id",
        "grant_id",
        "revalidation_decision",
        "revalidation_reason_codes",
        "revalidation_policy_version_id",
    }
    assert METADATA_KEYS[AuditAction.EXECUTION_IDEMPOTENCY_CONFLICT] == {
        "operation",
        "idempotency_key_sha256",
    }
    # DATA_MODEL §19.16: never the token, the grant hash or its key ID.
    issue_keys = {
        "grant_id",
        "expires_at",
        "reservation_id",
        "revalidation_decision",
        "revalidation_reason_codes",
        "revalidation_policy_version_id",
    }
    assert METADATA_KEYS[AuditAction.GRANT_ISSUED] == issue_keys
    assert METADATA_KEYS[AuditAction.GRANT_REISSUED] == issue_keys
    assert METADATA_KEYS[AuditAction.GRANT_REVOKED] == {
        "grant_id",
        "reservation_id",
        "reservation_status",
        "request_status",
    }
    assert METADATA_KEYS[AuditAction.GRANT_EXPIRED] == {"grant_id", "expires_at"}
    assert METADATA_KEYS[AuditAction.PURCHASE_REQUEST_REVALIDATION_DENIED] == {
        "boundary",
        "grant_id",
        "reservation_id",
        "policy_version_id",
        "decision",
        "reason_codes",
    }
    assert METADATA_KEYS[AuditAction.PURCHASE_REQUEST_CANCELLED] == {
        "boundary",
        "reason",
        "grant_id",
        "reservation_id",
    }
    # DATA_MODEL §18.11: never the note, a key or a request hash.
    approve_keys = {
        "approval_id",
        "action",
        "outcome",
        "reservation_id",
        "reservation_status",
        "revalidation_decision",
        "revalidation_reason_codes",
        "revalidation_policy_version_id",
    }
    assert METADATA_KEYS[AuditAction.APPROVAL_APPROVED] == approve_keys
    assert METADATA_KEYS[AuditAction.APPROVAL_REVALIDATION_DENIED] == approve_keys
    assert METADATA_KEYS[AuditAction.APPROVAL_DENIED] == {
        "approval_id",
        "action",
        "outcome",
        "reservation_id",
        "reservation_status",
    }
    assert METADATA_KEYS[AuditAction.APPROVAL_IDEMPOTENCY_CONFLICT] == {
        "operation",
        "idempotency_key_sha256",
    }
    # DATA_MODEL §18.11, plus grant_id from §19.12 E4.
    assert METADATA_KEYS[AuditAction.PURCHASE_REQUEST_EXPIRED] == {
        "from_status",
        "expires_at",
        "reservation_id",
        "reservation_status",
        "source",
        "grant_id",
    }
    # DATA_MODEL §17.11.
    assert METADATA_KEYS[AuditAction.RESERVATION_EXPIRED] == {
        "purchase_request_id",
        "agent_id",
        "amount_minor",
        "currency",
        "budget_period",
    }
    # DATA_MODEL §16.12, plus §17.11 (M3).
    assert METADATA_KEYS[AuditAction.PURCHASE_REQUEST_CREATED] == {
        "decision",
        "reason_codes",
        "policy_version_id",
        "merchant_id",
        "amount_minor",
        "currency",
        "reservation_id",
        "budget_period",
    }
    assert METADATA_KEYS[AuditAction.PURCHASE_REQUEST_IDEMPOTENCY_CONFLICT] == {
        "idempotency_key_sha256"
    }
    assert METADATA_KEYS[AuditAction.POLICY_VERSION_CREATED] == {
        "agent_id",
        "policy_id",
        "version",
        "content_hash",
    }
    assert METADATA_KEYS[AuditAction.AGENT_CREATED] == {
        "name",
        "credential_id",
        "scopes",
        "expires_at",
    }
    assert METADATA_KEYS[AuditAction.AGENT_CREDENTIAL_ROTATED] == {
        "old_credential_id",
        "new_credential_id",
        "scopes",
        "expires_at",
    }
    assert METADATA_KEYS[AuditAction.AGENT_REVOKED] == {"revoked_credential_ids"}
    assert METADATA_KEYS[AuditAction.AGENT_UPDATED] == {"changes"}
    assert set(METADATA_KEYS) == set(AuditAction)


def test_every_action_satisfies_the_database_format_check() -> None:
    pattern = re.compile(r"^[a-z][a-z_]*(\.[a-z][a-z_]*)+$")
    assert all(pattern.fullmatch(action.value) for action in AuditAction)


def test_no_metadata_key_names_a_secret_bearing_field() -> None:
    forbidden = {"secret", "credential", "credential_hash", "token", "pepper", "hash"}
    for keys in METADATA_KEYS.values():
        assert not keys & forbidden


def test_resource_types_match_the_database_check() -> None:
    assert {r.value for r in ResourceType} == {
        "tenant",
        "agent",
        "agent_credential",
        "tenant_membership",
        "policy_version",
        "purchase_request",
        "spending_reservation",
        "authorization_grant",
        "execution_attempt",
        "webhook_endpoint",
    }


def test_security_event_reasons_match_the_schema() -> None:
    assert tuple(reason.value for reason in SecurityEventReason) == tables.SECURITY_EVENT_REASONS


def test_actor_types() -> None:
    # ADR-096 adds system (DATA_MODEL §17.3, audit_events_actor_type_valid).
    assert {a.value for a in ActorType} == {"agent", "human", "operator", "system"}
    assert Actor.operator().actor_id is None
    assert Actor.system() == Actor(ActorType.SYSTEM, None)
    assert Actor.agent(AGENT).actor_type is ActorType.AGENT


def test_actor_id_is_required_except_for_the_operator_and_the_system() -> None:
    with pytest.raises(ValueError, match="actor"):
        Actor(ActorType.HUMAN, None)
    with pytest.raises(ValueError, match="actor"):
        Actor(ActorType.AGENT, None)
    with pytest.raises(ValueError, match="actor"):
        Actor(ActorType.OPERATOR, AGENT)
    with pytest.raises(ValueError, match="actor"):
        Actor(ActorType.SYSTEM, AGENT)


@pytest.mark.parametrize("principal_type", [ActorType.OPERATOR, ActorType.SYSTEM])
def test_neither_operator_nor_system_is_a_security_event_principal(
    principal_type: ActorType,
) -> None:
    # Mirrors security_events_principal_type_valid: only an authenticated principal.
    with pytest.raises(ValueError, match="agent or a human"):
        SecurityEventRecord(
            id=uuid.uuid4(),
            created_at=NOW,
            reason=SecurityEventReason.MISSING_AUTHORIZATION,
            correlation_id="req-1",
            principal_type=principal_type,
        )


def test_a_valid_record_is_accepted() -> None:
    record = _record()
    assert record.action is AuditAction.AGENT_REVOKED


def test_metadata_keys_outside_the_allow_list_are_a_programming_error() -> None:
    with pytest.raises(ValueError, match="metadata"):
        _record(metadata={"revoked_credential_ids": [], "secret": "x"})


@pytest.mark.parametrize(
    "value",
    [Secret("raw"), b"bytes", 1.5, {1: "non-string key"}, object(), uuid.uuid4(), NOW],
)
def test_metadata_values_must_be_plain_json(value: object) -> None:
    with pytest.raises(ValueError, match="metadata"):
        _record(metadata={"revoked_credential_ids": [value]})


@pytest.mark.parametrize(
    "correlation_id", ["", " x", "x" * 129, "a/b", "\N{LATIN SMALL LETTER E WITH ACUTE}"]
)
def test_correlation_id_must_match_the_api_pattern(correlation_id: str) -> None:
    with pytest.raises(ValueError, match="correlation"):
        _record(correlation_id=correlation_id)


def test_naive_timestamp_is_rejected() -> None:
    with pytest.raises(ValueError, match="timezone"):
        _record(created_at=NOW.replace(tzinfo=None))


def test_audit_timestamp_is_rfc3339_utc_with_microseconds() -> None:
    assert audit_timestamp(NOW) == "2026-12-17T09:30:00.000000Z"
    with pytest.raises(ValueError, match="timezone"):
        audit_timestamp(NOW.replace(tzinfo=None))


def test_security_event_record_rejects_a_bad_correlation_id() -> None:
    with pytest.raises(ValueError, match="correlation"):
        SecurityEventRecord(
            id=uuid.uuid4(),
            created_at=NOW,
            reason=SecurityEventReason.UNKNOWN_CREDENTIAL,
            correlation_id="bad id",
        )


def test_security_event_record_keeps_the_human_pair_together() -> None:
    with pytest.raises(ValueError, match="human"):
        SecurityEventRecord(
            id=uuid.uuid4(),
            created_at=NOW,
            reason=SecurityEventReason.INSUFFICIENT_ROLE,
            correlation_id="req-1",
            human_issuer="https://issuer.example",
        )
