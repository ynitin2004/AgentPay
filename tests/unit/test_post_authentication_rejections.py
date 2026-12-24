"""Rejections made after authentication: the record rules and ``RecordRejection`` (task M1-06;
API_SPEC §3.5 R12, R17, R18; DATA_MODEL §9.8, §11.1; QA-M1-18-3).

R16 is covered with its HTTP route in test_agent_authentication.py; R13-R15 in
test_human_request_authentication.py.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from identity_fakes import IdentityStore
from prometheus_client import CollectorRegistry

from agentpay.application.context import RequestOrigin
from agentpay.application.ports import RejectionRecordTable
from agentpay.application.record_rejection import RecordRejection
from agentpay.audit.actions import (
    ACCESS_DENIED_REASONS,
    SERVER_OWNED_FIELDS,
    AuditAction,
    ResourceType,
)
from agentpay.audit.records import Actor, AuditRecord, SecurityEventReason
from agentpay.domain.principals import ActorType
from agentpay.identity.agents import AgentStatus
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.rejections import AuthFailureReason
from agentpay.identity.scopes import Scope
from agentpay.observability.metrics import (
    REJECTION_RECORD_FAILURES_METRIC,
    RejectionRecordFailureMetrics,
    SecurityEventMetrics,
)

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
TENANT = uuid.UUID("2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77")
AGENT = uuid.UUID("8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24")
HUMAN = Actor.human(uuid.UUID("11111111-1111-7111-8111-111111111111"))
ORIGIN = RequestOrigin(
    method="PATCH",
    path="/v1/agents/not-a-uuid",
    route="/v1/agents/{agent_id}",
    client_address=None,
    correlation_id="req-post-auth",
)


class FixedClock:
    def now(self) -> datetime:
        return NOW


class SequentialIds:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


def _record(action: AuditAction, metadata: dict[str, object], **columns: object) -> AuditRecord:
    values: dict[str, object] = {
        "id": uuid.uuid4(),
        "tenant_id": TENANT,
        "created_at": NOW,
        "actor": HUMAN,
        "action": action,
        "resource_type": None,
        "resource_id": None,
        "correlation_id": "req-1",
        "metadata": metadata,
    }
    values.update(columns)
    return AuditRecord(**values)  # type: ignore[arg-type]


def _denied(reason: object) -> AuditRecord:
    return _record(
        AuditAction.ACCESS_DENIED,
        {"reason": reason, "required": ["human"], "method": "GET", "path": "/v1/agents"},
    )


# --- access.denied reasons (QA-M1-18-3) -----------------------------------------------------


def test_access_denied_reasons_are_the_data_model_catalogue() -> None:
    assert (
        frozenset({"principal_type_not_allowed", "insufficient_role", "insufficient_scope"})
        == ACCESS_DENIED_REASONS
    )


@pytest.mark.parametrize("reason", sorted(ACCESS_DENIED_REASONS))
def test_access_denied_accepts_its_catalogue(reason: str) -> None:
    assert _denied(reason).metadata["reason"] == reason


@pytest.mark.parametrize(
    "reason",
    [
        *(r.value for r in SecurityEventReason if r.value not in ACCESS_DENIED_REASONS),
        *(r.value for r in AuthFailureReason),
        "Insufficient_Scope",
        "insufficient_scope ",
        "",
    ],
)
def test_access_denied_refuses_every_other_reason(reason: str) -> None:
    with pytest.raises(ValueError, match=r"access\.denied"):
        _denied(reason)


@pytest.mark.parametrize("reason", [None, 0, ["insufficient_scope"]])
def test_access_denied_refuses_a_non_text_reason(reason: object) -> None:
    with pytest.raises(ValueError, match=r"access\.denied"):
        _denied(reason)


# --- request.rejected and resource.not_found shapes ------------------------------------------


def test_request_rejected_names_only_server_owned_fields() -> None:
    record = _record(
        AuditAction.REQUEST_REJECTED,
        {"forbidden_fields": ["status", "tenant_id"], "method": "POST", "path": "/v1/agents"},
    )
    assert record.metadata["forbidden_fields"] == ["status", "tenant_id"]
    assert "tenant_id" in SERVER_OWNED_FIELDS


@pytest.mark.parametrize(
    "fields",
    [[], ["tenant_id", "nickname"], ["TENANT_ID"], "tenant_id", [1], ["tenant_id", "tenant_id"]],
)
def test_request_rejected_refuses_other_field_lists(fields: object) -> None:
    with pytest.raises(ValueError, match=r"request\.rejected"):
        _record(
            AuditAction.REQUEST_REJECTED,
            {"forbidden_fields": fields, "method": "POST", "path": "/v1/agents"},
        )


def test_resource_not_found_with_a_valid_id_names_the_agent() -> None:
    record = _record(
        AuditAction.RESOURCE_NOT_FOUND,
        {"requested_id_valid": True, "method": "GET", "path": "/v1/agents/{agent_id}"},
        resource_type=ResourceType.AGENT,
        resource_id=AGENT,
    )
    assert record.resource_id == AGENT


@pytest.mark.parametrize(
    ("valid", "resource_type", "resource_id"),
    [
        (True, None, None),
        (True, ResourceType.AGENT, None),
        (False, ResourceType.AGENT, AGENT),
        (False, None, AGENT),
        ("yes", ResourceType.AGENT, AGENT),
    ],
)
def test_resource_not_found_resource_matches_the_validity_flag(
    valid: object, resource_type: ResourceType | None, resource_id: uuid.UUID | None
) -> None:
    with pytest.raises(ValueError, match=r"resource\.not_found"):
        _record(
            AuditAction.RESOURCE_NOT_FOUND,
            {"requested_id_valid": valid, "method": "GET", "path": "/v1/agents/{agent_id}"},
            resource_type=resource_type,
            resource_id=resource_id,
        )


# --- RecordRejection ------------------------------------------------------------------------


def _failures() -> RejectionRecordFailureMetrics:
    return RejectionRecordFailureMetrics(CollectorRegistry(), list(RejectionRecordTable))


def _failure_count(metrics: RejectionRecordFailureMetrics, table: str) -> float:
    value = metrics.registry.get_sample_value(
        f"{REJECTION_RECORD_FAILURES_METRIC}_total", {"table": table}
    )
    assert value is not None
    return float(value)


def _recorder(
    store: IdentityStore, failures: RejectionRecordFailureMetrics | None = None
) -> RecordRejection:
    return RecordRejection(
        store.factory, FixedClock(), SequentialIds(), failures or _failures(), _events()
    )


def _events() -> SecurityEventMetrics:
    return SecurityEventMetrics(CollectorRegistry(), [r.value for r in SecurityEventReason])


def _agent() -> AgentPrincipal:
    return AgentPrincipal(
        tenant_id=TENANT,
        agent_id=AGENT,
        credential_id=uuid.uuid4(),
        scopes=(Scope.PURCHASE_READ,),
        agent_name="buyer",
        agent_status=AgentStatus.ACTIVE,
        expires_at=NOW,
    )


def test_r12_an_agent_on_a_human_endpoint_is_denied_in_its_own_tenant() -> None:
    store = IdentityStore()

    _recorder(store).principal_type_not_allowed(_agent(), ("human",), ORIGIN)

    (row,) = store.state.audit
    assert row.action is AuditAction.ACCESS_DENIED
    assert row.tenant_id == TENANT
    assert (row.actor.actor_type, row.actor.actor_id) == (ActorType.AGENT, AGENT)
    assert (row.resource_type, row.resource_id) == (None, None)
    assert row.correlation_id == ORIGIN.correlation_id
    assert dict(row.metadata) == {
        "reason": "principal_type_not_allowed",
        "required": ["human"],
        "method": "PATCH",
        "path": "/v1/agents/{agent_id}",
    }
    assert store.state.security_events == []


def test_r17_a_canonical_id_is_recorded_as_the_resource() -> None:
    store = IdentityStore()
    requested = uuid.uuid4()

    _recorder(store).not_found(TENANT, HUMAN, str(requested), ORIGIN)

    (row,) = store.state.audit
    assert row.action is AuditAction.RESOURCE_NOT_FOUND
    assert (row.tenant_id, row.actor) == (TENANT, HUMAN)
    assert (row.resource_type, row.resource_id) == (ResourceType.AGENT, requested)
    assert dict(row.metadata) == {
        "requested_id_valid": True,
        "method": "PATCH",
        "path": "/v1/agents/{agent_id}",
    }


@pytest.mark.parametrize(
    "requested",
    [
        "not-a-uuid",
        "8D4E2A10-5C3B-4F9E-A7D2-0B1C6E9F3A24",
        "{8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24}",
        "8d4e2a105c3b4f9ea7d20b1c6e9f3a24",
        "urn:uuid:8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24",
        "agp_" + "x" * 80,
        "",
    ],
)
def test_r17_anything_but_a_canonical_id_is_recorded_without_the_value(requested: str) -> None:
    store = IdentityStore()

    _recorder(store).not_found(TENANT, HUMAN, requested, ORIGIN)

    (row,) = store.state.audit
    assert (row.resource_type, row.resource_id) == (None, None)
    assert row.metadata["requested_id_valid"] is False
    assert requested not in repr(row) or requested == ""


@pytest.mark.parametrize(
    "resource_type", [ResourceType.AUTHORIZATION_GRANT, ResourceType.EXECUTION_ATTEMPT]
)
def test_r17_on_a_grant_or_execution_path_names_the_resource(
    resource_type: ResourceType,
) -> None:
    """ADR-137: a canonical grant or execution ID is stored under its own resource type."""
    store = IdentityStore()
    failures = _failures()
    requested = uuid.uuid4()

    _recorder(store, failures).not_found(TENANT, HUMAN, str(requested), ORIGIN, resource_type)

    (row,) = store.state.audit
    assert row.action is AuditAction.RESOURCE_NOT_FOUND
    assert (row.resource_type, row.resource_id) == (resource_type, requested)
    assert row.metadata["requested_id_valid"] is True
    assert _failure_count(failures, "audit_events") == 0


@pytest.mark.parametrize(
    "resource_type", [ResourceType.AUTHORIZATION_GRANT, ResourceType.EXECUTION_ATTEMPT]
)
def test_r17_on_a_grant_or_execution_path_never_stores_a_non_canonical_id(
    resource_type: ResourceType,
) -> None:
    store = IdentityStore()

    _recorder(store).not_found(TENANT, HUMAN, "not-a-uuid", ORIGIN, resource_type)

    (row,) = store.state.audit
    assert (row.resource_type, row.resource_id) == (None, None)
    assert row.metadata["requested_id_valid"] is False
    assert "not-a-uuid" not in repr(row)


def test_r18_records_the_field_names_sorted_and_once() -> None:
    store = IdentityStore()

    _recorder(store).forbidden_fields(TENANT, HUMAN, ["tenant_id", "id", "tenant_id"], ORIGIN)

    (row,) = store.state.audit
    assert row.action is AuditAction.REQUEST_REJECTED
    assert (row.resource_type, row.resource_id) == (None, None)
    assert dict(row.metadata) == {
        "forbidden_fields": ["id", "tenant_id"],
        "method": "PATCH",
        "path": "/v1/agents/{agent_id}",
    }


class _BrokenStore:
    def __call__(self) -> object:
        raise ConnectionError("database unreachable")


@pytest.mark.parametrize(
    "call",
    [
        lambda r: r.principal_type_not_allowed(_agent(), ("human",), ORIGIN),
        lambda r: r.not_found(TENANT, HUMAN, "x", ORIGIN),
        lambda r: r.forbidden_fields(TENANT, HUMAN, ["tenant_id"], ORIGIN),
    ],
)
def test_a_failed_rejection_write_is_logged_and_counted_not_raised(
    call: object, caplog: pytest.LogCaptureFixture
) -> None:
    """ADR-070: one ``rejection_record_failures_total{table="audit_events"}`` per lost record,
    after the ERROR log."""
    failures = _failures()
    recorder = RecordRejection(
        _BrokenStore(),  # type: ignore[arg-type]
        FixedClock(),
        SequentialIds(),
        failures,
        _events(),
    )

    call(recorder)  # type: ignore[operator]

    assert any(r.getMessage() == "audit.not_recorded" for r in caplog.records)
    assert _failure_count(failures, "audit_events") == 1.0
    assert _failure_count(failures, "security_events") == 0.0


def test_a_written_rejection_counts_no_failure() -> None:
    failures = _failures()

    _recorder(IdentityStore(), failures).not_found(TENANT, HUMAN, "x", ORIGIN)

    assert _failure_count(failures, "audit_events") == 0.0
