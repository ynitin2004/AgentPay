"""Security-event records, the counter, and the recording rule (M1-18).

DATA_MODEL §3.7 and §11.2: which columns each reason fills, that tenant-less authentication
failures go to ``security_events`` and never to ``audit_events``, and that every event is
counted in ``agentpay_security_events_total{reason}`` before it is inserted, so the count
survives a failed insert.
"""

from __future__ import annotations

import uuid
from dataclasses import fields
from datetime import UTC, datetime
from typing import Any

import pytest
from identity_fakes import IdentityStore
from prometheus_client import CollectorRegistry

from agentpay.application.authenticate_agent import AgentAuthenticationRejected, AuthenticateAgent
from agentpay.application.ports import SecurityEventCounter
from agentpay.application.security_events import record_security_event
from agentpay.audit.actions import AUTH_REJECTED_REASONS, AuditAction, ResourceType
from agentpay.audit.records import (
    SECURITY_EVENT_COLUMNS,
    Actor,
    AuditRecord,
    SecurityEventReason,
    SecurityEventRecord,
)
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import format_agent_credential
from agentpay.identity.rejections import AuthFailureReason
from agentpay.observability.metrics import SECURITY_EVENTS_METRIC, SecurityEventMetrics

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
CREDENTIAL_ID = uuid.UUID("0193e5a8-7b2c-7d4e-9f10-2a3b4c5d6e7f")
REQUEST: dict[str, Any] = {
    "request_method": "GET",
    "request_path": "/v1/agents/me",
    "client_address": "203.0.113.7",
}
HUMAN: dict[str, Any] = {"human_issuer": "https://issuer.example", "human_subject": "user-1"}

CREDENTIAL_REASONS = (
    SecurityEventReason.UNKNOWN_CREDENTIAL,
    SecurityEventReason.SECRET_MISMATCH,
    SecurityEventReason.SECRET_UNVERIFIABLE,
)
JWT_REASONS = tuple(r for r in SecurityEventReason if r.value.startswith("jwt_"))
TENANTLESS_HUMAN_REASONS = (
    SecurityEventReason.PRINCIPAL_TYPE_NOT_ALLOWED,
    SecurityEventReason.INSUFFICIENT_ROLE,
    SecurityEventReason.FORBIDDEN_FIELD,  # ADR-073
)
CLI_REASONS = (
    SecurityEventReason.PLATFORM_ADMIN_GRANTED,
    SecurityEventReason.PLATFORM_ADMIN_REVOKED,
)


HEADER_REASONS = (
    SecurityEventReason.MISSING_AUTHORIZATION,
    SecurityEventReason.MALFORMED_AUTHORIZATION,
)
AGENT_VALUE_REASONS = (SecurityEventReason.MALFORMED_CREDENTIAL, *CREDENTIAL_REASONS)
HUMAN_REASONS = JWT_REASONS + TENANTLESS_HUMAN_REASONS + CLI_REASONS


def _valid_columns(reason: SecurityEventReason) -> dict[str, Any]:
    """The columns DATA_MODEL §11.2 fills for ``reason``, besides the common ones.

    ``principal_type`` follows ADR-067: agent for every ``agp_`` reason, human for every reason
    about a human, absent only for R1 and R2."""
    columns: dict[str, Any] = {}
    if reason not in CLI_REASONS:
        columns.update(REQUEST)
    if reason in AGENT_VALUE_REASONS:
        columns["principal_type"] = ActorType.AGENT
    if reason in CREDENTIAL_REASONS:
        columns["credential_id"] = CREDENTIAL_ID
    if reason in HUMAN_REASONS:
        columns["principal_type"] = ActorType.HUMAN
    if reason in TENANTLESS_HUMAN_REASONS + CLI_REASONS:
        columns.update(HUMAN)
    return columns


def test_principal_type_is_a_function_of_the_reason_alone() -> None:
    """ADR-067: the table names a principal type for every reason except R1 and R2."""
    for reason, columns in SECURITY_EVENT_COLUMNS.items():
        if reason in HEADER_REASONS:
            assert columns.principal_type is None, reason
        elif reason in AGENT_VALUE_REASONS:
            assert columns.principal_type is ActorType.AGENT, reason
        else:
            assert reason in HUMAN_REASONS
            assert columns.principal_type is ActorType.HUMAN, reason


def _event(reason: SecurityEventReason, **columns: Any) -> SecurityEventRecord:
    return SecurityEventRecord(
        id=uuid.uuid4(), created_at=NOW, reason=reason, correlation_id="req-1", **columns
    )


class RecordingCounter:
    def __init__(self) -> None:
        self.reasons: list[SecurityEventReason] = []

    def increment(self, reason: SecurityEventReason) -> None:
        self.reasons.append(reason)


def _metrics() -> tuple[SecurityEventMetrics, CollectorRegistry]:
    registry = CollectorRegistry()
    return SecurityEventMetrics(registry, [r.value for r in SecurityEventReason]), registry


def _count(registry: CollectorRegistry, reason: str) -> float | None:
    return registry.get_sample_value(f"{SECURITY_EVENTS_METRIC}_total", {"reason": reason})


# --- Which reason goes where ---------------------------------------------------------------


def test_every_authentication_failure_has_exactly_one_destination() -> None:
    """Possession proven -> the tenant's ``auth.rejected``; otherwise a security event
    (ADR-058, ADR-059 (5)). No reason may be recordable in both, or in neither."""
    security_reasons = {r.value for r in SecurityEventReason}
    for reason in AuthFailureReason:
        if reason.possession_proven:
            assert reason.value in AUTH_REJECTED_REASONS
            assert reason.value not in security_reasons
        else:
            assert reason.value in security_reasons
            assert reason.value not in AUTH_REJECTED_REASONS


def test_auth_rejected_reasons_match_the_catalogue() -> None:
    assert frozenset({"credential_expired", "credential_rotated", "agent_revoked"}) == (
        AUTH_REJECTED_REASONS
    )


@pytest.mark.parametrize(
    "reason",
    [
        "unknown_credential",
        "secret_mismatch",
        "secret_unverifiable",
        "malformed_credential",
        "missing_authorization",
        "anything",
    ],
)
def test_a_tenantless_failure_cannot_become_an_audit_row(reason: str) -> None:
    with pytest.raises(ValueError, match=r"auth\.rejected"):
        AuditRecord(
            id=uuid.uuid4(),
            tenant_id=uuid.uuid4(),
            created_at=NOW,
            actor=Actor.agent(uuid.uuid4()),
            action=AuditAction.AUTH_REJECTED,
            resource_type=ResourceType.AGENT_CREDENTIAL,
            resource_id=CREDENTIAL_ID,
            correlation_id="req-1",
            metadata={"reason": reason},
        )


def test_auth_rejected_requires_a_reason() -> None:
    with pytest.raises(ValueError, match=r"auth\.rejected"):
        AuditRecord(
            id=uuid.uuid4(),
            tenant_id=uuid.uuid4(),
            created_at=NOW,
            actor=Actor.agent(uuid.uuid4()),
            action=AuditAction.AUTH_REJECTED,
            resource_type=ResourceType.AGENT_CREDENTIAL,
            resource_id=CREDENTIAL_ID,
            correlation_id="req-1",
        )


@pytest.mark.parametrize("reason", sorted(AUTH_REJECTED_REASONS))
def test_a_possession_proven_failure_is_an_audit_row(reason: str) -> None:
    record = AuditRecord(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        created_at=NOW,
        actor=Actor.agent(uuid.uuid4()),
        action=AuditAction.AUTH_REJECTED,
        resource_type=ResourceType.AGENT_CREDENTIAL,
        resource_id=CREDENTIAL_ID,
        correlation_id="req-1",
        metadata={"reason": reason},
    )
    assert record.metadata["reason"] == reason


# --- Columns per reason (DATA_MODEL §11.2) -------------------------------------------------


def test_the_column_table_covers_every_reason() -> None:
    assert set(SECURITY_EVENT_COLUMNS) == set(SecurityEventReason)
    assert len(SecurityEventReason) == 19


def test_a_tenantless_forbidden_field_is_a_human_event_with_the_request() -> None:
    """ADR-073: R18 by a human with no tenant names the verified human and the request, and
    stores no field names (there is no column for them)."""
    columns = SECURITY_EVENT_COLUMNS[SecurityEventReason.FORBIDDEN_FIELD]
    assert columns.principal_type is ActorType.HUMAN
    assert columns.human and columns.request and not columns.credential_id
    event = _event(
        SecurityEventReason.FORBIDDEN_FIELD,
        principal_type=ActorType.HUMAN,
        request_method="POST",
        request_path="/v1/tenants",
        **HUMAN,
    )
    assert event.reason.value == "forbidden_field"
    with pytest.raises(ValueError, match="the human is required"):
        _event(
            SecurityEventReason.FORBIDDEN_FIELD,
            principal_type=ActorType.HUMAN,
            request_method="POST",
            request_path="/v1/tenants",
        )


@pytest.mark.parametrize("reason", list(SecurityEventReason))
def test_each_reason_accepts_the_columns_the_data_model_lists(
    reason: SecurityEventReason,
) -> None:
    event = _event(reason, **_valid_columns(reason))
    assert event.reason is reason


@pytest.mark.parametrize("reason", [r for r in SecurityEventReason if r not in CLI_REASONS])
def test_http_reasons_accept_an_unknown_client_address(reason: SecurityEventReason) -> None:
    columns = _valid_columns(reason) | {"client_address": None}
    assert _event(reason, **columns).client_address is None


_OPTIONAL_COLUMNS: dict[str, Any] = {
    "principal_type": ActorType.AGENT,
    "credential_id": CREDENTIAL_ID,
    "request_method": "GET",
    "request_path": "/v1/agents/me",
    "client_address": "203.0.113.7",
}


def _unfilled_cases() -> list[tuple[SecurityEventReason, str]]:
    """Every (reason, column) where §11.2 says the reason leaves the column empty."""
    cases: list[tuple[SecurityEventReason, str]] = []
    for reason in SecurityEventReason:
        filled = _valid_columns(reason)
        cases += [(reason, column) for column in _OPTIONAL_COLUMNS if column not in filled]
        if "human_issuer" not in filled:
            cases.append((reason, "human"))
    return cases


def _filled_cases() -> list[tuple[SecurityEventReason, str]]:
    """Every (reason, column) where §11.2 says the reason must fill the column."""
    cases: list[tuple[SecurityEventReason, str]] = []
    for reason in SecurityEventReason:
        filled = _valid_columns(reason)
        cases += [
            (reason, column)
            for column in ("credential_id", "request_method", "request_path")
            if column in filled
        ]
        if "human_issuer" in filled:
            cases.append((reason, "human"))
    return cases


@pytest.mark.parametrize(("reason", "column"), _unfilled_cases())
def test_a_column_the_reason_does_not_fill_is_rejected(
    reason: SecurityEventReason, column: str
) -> None:
    columns = _valid_columns(reason)
    if column == "human":
        columns.update(HUMAN)
    else:
        columns[column] = _OPTIONAL_COLUMNS[column]
    with pytest.raises(ValueError, match=str(reason)):
        _event(reason, **columns)


@pytest.mark.parametrize(
    "reason", [r for r in SecurityEventReason if "principal_type" in _valid_columns(r)]
)
def test_the_other_principal_type_is_rejected(reason: SecurityEventReason) -> None:
    columns = _valid_columns(reason)
    columns["principal_type"] = (
        ActorType.HUMAN if columns["principal_type"] is ActorType.AGENT else ActorType.AGENT
    )
    with pytest.raises(ValueError, match=str(reason)):
        _event(reason, **columns)


@pytest.mark.parametrize(("reason", "column"), _filled_cases())
def test_a_column_the_reason_fills_is_required(reason: SecurityEventReason, column: str) -> None:
    columns = _valid_columns(reason)
    if column == "human":
        del columns["human_issuer"], columns["human_subject"]
    else:
        del columns[column]
    with pytest.raises(ValueError, match=str(reason)):
        _event(reason, **columns)


@pytest.mark.parametrize("reason", [*AGENT_VALUE_REASONS, *HUMAN_REASONS])
def test_a_reason_that_names_a_principal_type_requires_it(reason: SecurityEventReason) -> None:
    columns = _valid_columns(reason)
    del columns["principal_type"]
    with pytest.raises(ValueError, match=str(reason)):
        _event(reason, **columns)


# --- Column values mirror the database checks ----------------------------------------------


@pytest.mark.parametrize("method", ["get", "", "X" * 17, "GE T", "GÉT"])
def test_request_method_mirrors_the_database_check(method: str) -> None:
    columns = REQUEST | {"request_method": method}
    with pytest.raises(ValueError, match="request_method"):
        _event(SecurityEventReason.MISSING_AUTHORIZATION, **columns)


@pytest.mark.parametrize(
    "path",
    [
        "",
        "v1/agents",
        "/v1/agents?token=abc",
        "/" * 2049,
        "/v1/\nagents",
    ],
)
def test_request_path_is_a_bounded_path_without_a_query_string(path: str) -> None:
    columns = REQUEST | {"request_path": path}
    with pytest.raises(ValueError, match="request_path"):
        _event(SecurityEventReason.MISSING_AUTHORIZATION, **columns)


def test_request_path_of_the_maximum_length_is_accepted() -> None:
    path = "/" + "a" * 2047
    columns = REQUEST | {"request_path": path}
    assert _event(SecurityEventReason.MISSING_AUTHORIZATION, **columns).request_path == path


@pytest.mark.parametrize("address", ["not-an-ip", "203.0.113.7:443", "", "fe80::1%eth0"])
def test_client_address_must_be_an_ip_address(address: str) -> None:
    columns = REQUEST | {"client_address": address}
    with pytest.raises(ValueError, match="client_address"):
        _event(SecurityEventReason.MISSING_AUTHORIZATION, **columns)


@pytest.mark.parametrize("address", ["203.0.113.7", "2001:db8::1", "::1", "127.0.0.1"])
def test_ipv4_and_ipv6_client_addresses_are_accepted(address: str) -> None:
    columns = REQUEST | {"client_address": address}
    assert _event(SecurityEventReason.MISSING_AUTHORIZATION, **columns).client_address == address


@pytest.mark.parametrize("column", ["human_issuer", "human_subject"])
def test_human_identifiers_mirror_the_database_length_check(column: str) -> None:
    columns = REQUEST | HUMAN | {column: "x" * 256}
    with pytest.raises(ValueError, match=column):
        _event(SecurityEventReason.INSUFFICIENT_ROLE, **columns)


@pytest.mark.parametrize(
    "column", ["request_method", "request_path", "client_address", "human_issuer"]
)
def test_a_secret_cannot_be_put_in_a_text_column(column: str) -> None:
    reason = SecurityEventReason.INSUFFICIENT_ROLE
    columns = _valid_columns(reason)
    columns[column] = Secret(str(columns[column]))
    if column == "human_issuer":
        columns["human_subject"] = Secret("user-1")
    with pytest.raises((TypeError, ValueError)):
        _event(reason, **columns)


def test_no_column_can_hold_a_secret_by_design() -> None:
    """DATA_MODEL §3.7 lists every column; none is for a secret, token, or hash."""
    assert {f.name for f in fields(SecurityEventRecord)} == {
        "id",
        "created_at",
        "reason",
        "correlation_id",
        "principal_type",
        "credential_id",
        "human_issuer",
        "human_subject",
        "request_method",
        "request_path",
        "client_address",
    }


_PRESENTED_TEXT = "agp_" + str(CREDENTIAL_ID) + "_" + "s" * 43


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("id", "0193e5a8-7b2c-7d4e-9f10-2a3b4c5d6e7f"),
        ("id", Secret("x")),
        ("credential_id", _PRESENTED_TEXT),
        ("credential_id", Secret(_PRESENTED_TEXT)),
        ("credential_id", str(CREDENTIAL_ID)),
        ("reason", "unknown_credential"),
        ("reason", AuthFailureReason.UNKNOWN_CREDENTIAL),
        ("principal_type", "agent"),
    ],
)
def test_identifier_reason_and_principal_columns_are_type_checked(
    column: str, value: object
) -> None:
    """QA-M1-18-2. Every other column is valid, so the type check is what refuses it; the
    message names the column and never echoes the value."""
    reason = SecurityEventReason.UNKNOWN_CREDENTIAL
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "created_at": NOW,
        "reason": reason,
        "correlation_id": "req-1",
        **_valid_columns(reason),
    }
    SecurityEventRecord(**values)  # control: valid as given
    values[column] = value
    with pytest.raises(TypeError, match=column) as refused:
        SecurityEventRecord(**values)
    assert "s" * 43 not in str(refused.value)


def test_created_at_must_be_a_datetime() -> None:
    with pytest.raises(TypeError, match="created_at"):
        SecurityEventRecord(
            id=uuid.uuid4(),
            created_at="2026-12-17T09:30:00Z",  # type: ignore[arg-type]
            reason=SecurityEventReason.MISSING_AUTHORIZATION,
            correlation_id="req-1",
            **REQUEST,
        )


@pytest.mark.parametrize(
    "correlation_id",
    [
        _PRESENTED_TEXT,
        "AGP_" + "x" * 10,
        "req-Agp_1",
        "x" * 100 + "aGp_",
        "agp_",
    ],
)
def test_a_correlation_id_containing_agp_in_any_case_is_refused(correlation_id: str) -> None:
    """ADR-069 (2): both record types refuse it; the message never echoes the value."""
    with pytest.raises(ValueError, match="correlation_id") as security:
        _with_correlation_id(correlation_id)
    assert correlation_id not in str(security.value)
    with pytest.raises(ValueError, match="correlation_id") as audit:
        AuditRecord(
            id=uuid.uuid4(),
            tenant_id=uuid.uuid4(),
            created_at=NOW,
            actor=Actor.agent(uuid.uuid4()),
            action=AuditAction.AUTH_REJECTED,
            resource_type=ResourceType.AGENT_CREDENTIAL,
            resource_id=CREDENTIAL_ID,
            correlation_id=correlation_id,
            metadata={"reason": "agent_revoked"},
        )
    assert correlation_id not in str(audit.value)


@pytest.mark.parametrize("correlation_id", ["agp-1", "ag_p", "req_agp", "a.gp_1", "agentpay_1"])
def test_correlation_ids_near_the_prefix_are_kept(correlation_id: str) -> None:
    assert _with_correlation_id(correlation_id).correlation_id == correlation_id


def _with_correlation_id(correlation_id: str) -> SecurityEventRecord:
    return SecurityEventRecord(
        id=uuid.uuid4(),
        created_at=NOW,
        reason=SecurityEventReason.MISSING_AUTHORIZATION,
        correlation_id=correlation_id,
        **REQUEST,
    )


def test_principal_type_cannot_be_the_operator() -> None:
    columns = REQUEST | {"principal_type": ActorType.OPERATOR}
    with pytest.raises(ValueError, match="principal"):
        _event(SecurityEventReason.MALFORMED_CREDENTIAL, **columns)


# --- The counter ----------------------------------------------------------------------------


def test_metrics_satisfy_the_counter_port() -> None:
    metrics, _ = _metrics()
    counter: SecurityEventCounter = metrics
    counter.increment(SecurityEventReason.UNKNOWN_CREDENTIAL)


def test_every_reason_is_exported_at_zero_before_it_happens() -> None:
    _, registry = _metrics()
    for reason in SecurityEventReason:
        assert _count(registry, reason.value) == 0.0


def test_increment_counts_by_reason() -> None:
    metrics, registry = _metrics()
    metrics.increment(SecurityEventReason.UNKNOWN_CREDENTIAL)
    metrics.increment(SecurityEventReason.UNKNOWN_CREDENTIAL)
    metrics.increment(SecurityEventReason.SECRET_MISMATCH)
    assert _count(registry, "unknown_credential") == 2.0
    assert _count(registry, "secret_mismatch") == 1.0
    assert _count(registry, "missing_authorization") == 0.0


def test_an_unlisted_reason_is_refused_so_label_cardinality_stays_bounded() -> None:
    metrics, registry = _metrics()
    with pytest.raises(ValueError, match="reason"):
        metrics.increment("agp_" + "x" * 80)
    assert _count(registry, "agp_" + "x" * 80) is None


def test_metrics_need_at_least_one_reason() -> None:
    with pytest.raises(ValueError, match="reason"):
        SecurityEventMetrics(CollectorRegistry(), [])


def test_the_metric_name_is_the_documented_one() -> None:
    assert f"{SECURITY_EVENTS_METRIC}_total" == "agentpay_security_events_total"


# --- Recording: count, then insert ---------------------------------------------------------


def test_recording_counts_and_adds_the_event_in_the_unit_of_work() -> None:
    store = IdentityStore()
    counter = RecordingCounter()
    event = _event(SecurityEventReason.MISSING_AUTHORIZATION, **REQUEST)
    with store.factory() as uow:
        record_security_event(uow, counter, event)
        uow.commit()
    assert store.state.security_events == [event]
    assert store.state.audit == []
    assert counter.reasons == [SecurityEventReason.MISSING_AUTHORIZATION]


def test_the_count_survives_a_failed_insert() -> None:
    class FailingSecurityEvents:
        def add(self, record: SecurityEventRecord) -> None:
            raise RuntimeError("database unavailable")

    store = IdentityStore()
    counter = RecordingCounter()
    reason = SecurityEventReason.SECRET_MISMATCH
    event = _event(reason, **_valid_columns(reason))
    with store.factory() as uow:
        uow.security_events = FailingSecurityEvents()  # type: ignore[assignment]
        with pytest.raises(RuntimeError):
            record_security_event(uow, counter, event)
    assert counter.reasons == [SecurityEventReason.SECRET_MISMATCH]
    assert store.state.security_events == []


def test_a_rolled_back_event_is_not_stored_but_stays_counted() -> None:
    store = IdentityStore()
    counter = RecordingCounter()
    with store.factory() as uow:
        record_security_event(
            uow, counter, _event(SecurityEventReason.MISSING_AUTHORIZATION, **REQUEST)
        )
    assert store.state.security_events == []
    assert counter.reasons == [SecurityEventReason.MISSING_AUTHORIZATION]


class _Keyring:
    def __init__(self) -> None:
        self._key = Secret(b"unit-test-pepper-not-a-real-secret")

    def current(self) -> tuple[str, Secret]:
        return "k1", self._key

    def get(self, key_id: str) -> Secret | None:
        return self._key if key_id == "k1" else None


class _Clock:
    def now(self) -> datetime:
        return NOW


def test_unknown_credential_is_recorded_with_its_prefix_only_and_counted() -> None:
    """The M1-18 acceptance check, in memory: an unknown credential's rejection becomes one
    security event holding the parsed ID and nothing of the secret, and the Prometheus
    counter for ``unknown_credential`` goes up by one. The same check against PostgreSQL is in
    tests/integration/test_security_events.py."""
    secret = "S" * 21 + "_unknown-secret-value" + "Q"
    assert len(secret) == 43
    presented = format_agent_credential(CREDENTIAL_ID, Secret(secret))
    store = IdentityStore()
    metrics, registry = _metrics()

    rejection = AuthenticateAgent(store.factory, _Clock(), _Keyring())(presented)
    assert isinstance(rejection, AgentAuthenticationRejected)
    assert rejection.reason is AuthFailureReason.UNKNOWN_CREDENTIAL
    assert rejection.tenant_id is None

    event = _event(
        SecurityEventReason(rejection.reason.value),
        principal_type=ActorType.AGENT,
        credential_id=rejection.credential_id,
        **REQUEST,
    )
    with store.factory() as uow:
        record_security_event(uow, metrics, event)
        uow.commit()

    (stored,) = store.state.security_events
    assert stored.credential_id == CREDENTIAL_ID
    assert store.state.audit == []
    rendered = repr(stored) + "".join(str(getattr(stored, f.name)) for f in fields(stored))
    presented_text = presented.reveal()
    assert isinstance(presented_text, str)
    assert secret not in rendered
    assert presented_text not in rendered
    assert _count(registry, "unknown_credential") == 1.0
