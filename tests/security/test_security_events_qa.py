"""QA for security-event records, audit routing, and the counter (M1-18). No database.

Attacks: a secret, a presented credential or a ``Secret`` in every column; tenant-less failure
reasons routed into a tenant's audit through any action; label values from request data;
series growth under many distinct inputs. Defects are strict xfails (docs/TESTING.md §4).
"""

from __future__ import annotations

import uuid
from dataclasses import fields
from datetime import UTC, datetime
from typing import Any, ClassVar

import pytest
from prometheus_client import REGISTRY, CollectorRegistry

from agentpay.application.security_events import record_security_event
from agentpay.audit.actions import AuditAction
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

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
CREDENTIAL_ID = uuid.UUID("0193e5a8-7b2c-7d4e-9f10-2a3b4c5d6e7f")
SECRET_TEXT = "QAsecretQA" + "k" * 23 + "QAsecretQA"
_REVEALED = format_agent_credential(CREDENTIAL_ID, Secret(SECRET_TEXT)).reveal()
assert isinstance(_REVEALED, str)
PRESENTED: str = _REVEALED
HTTP: dict[str, Any] = {"request_method": "GET", "request_path": "/v1/agents/me"}
TENANTLESS_FAILURES = sorted(r.value for r in AuthFailureReason if not r.possession_proven)

# ADR-067, written out here rather than read from SECURITY_EVENT_COLUMNS, so a wrong production
# table cannot make these fixtures agree with it.
AGENT_VALUE_REASONS = frozenset(
    {"malformed_credential", "unknown_credential", "secret_mismatch", "secret_unverifiable"}
)
NO_PRINCIPAL_REASONS = frozenset({"missing_authorization", "malformed_authorization"})


def principal_for(reason: SecurityEventReason) -> ActorType | None:
    if reason.value in NO_PRINCIPAL_REASONS:
        return None
    return ActorType.AGENT if reason.value in AGENT_VALUE_REASONS else ActorType.HUMAN


def _record(**overrides: Any) -> SecurityEventRecord:
    """A valid R4 record unless ``overrides`` change it. ``principal_type`` follows the reason
    (ADR-067), so a test that expects a refusal fails only for the column it names."""
    base: dict[str, Any] = {
        "id": uuid.uuid4(),
        "created_at": NOW,
        "reason": SecurityEventReason.UNKNOWN_CREDENTIAL,
        "correlation_id": "qa-1",
        "credential_id": CREDENTIAL_ID,
    } | HTTP
    values = base | overrides
    if "principal_type" not in overrides and isinstance(values["reason"], SecurityEventReason):
        values["principal_type"] = principal_for(values["reason"])
    return SecurityEventRecord(**values)


def test_the_fixture_records_are_accepted() -> None:
    """Control for every ``pytest.raises`` below: without an override the fixtures build, so a
    refusal is caused by the overridden column and nothing else."""
    assert _record().reason is SecurityEventReason.UNKNOWN_CREDENTIAL
    human = _record(
        reason=SecurityEventReason.INSUFFICIENT_ROLE,
        credential_id=None,
        human_issuer="https://issuer.example",
        human_subject="s",
    )
    assert human.principal_type is ActorType.HUMAN


def _metrics() -> tuple[SecurityEventMetrics, CollectorRegistry]:
    registry = CollectorRegistry()
    return SecurityEventMetrics(registry, [r.value for r in SecurityEventReason]), registry


def _series(registry: CollectorRegistry) -> dict[str, float]:
    return {
        sample.labels["reason"]: sample.value
        for metric in registry.collect()
        for sample in metric.samples
        if sample.name == f"{SECURITY_EVENTS_METRIC}_total"
    }


# --- No secret in any text column -----------------------------------------------------------


@pytest.mark.parametrize(
    "column",
    ["request_method", "request_path", "client_address", "correlation_id"],
)
def test_a_secret_object_is_refused_by_every_text_column(column: str) -> None:
    with pytest.raises((TypeError, ValueError)):
        _record(**{column: Secret("/v1/x")})


def test_a_secret_object_is_refused_as_the_human_pair() -> None:
    with pytest.raises((TypeError, ValueError)):
        _record(
            reason=SecurityEventReason.INSUFFICIENT_ROLE,
            credential_id=None,
            human_issuer=Secret("iss"),
            human_subject=Secret("sub"),
        )


@pytest.mark.parametrize("column", ["request_method", "client_address"])
def test_a_presented_credential_is_refused_by_the_constrained_text_columns(column: str) -> None:
    with pytest.raises(ValueError):
        _record(**{column: PRESENTED})


def test_the_correlation_pattern_admits_the_credential_shape_without_its_prefix() -> None:
    """ADR-069 keeps the base pattern (``_`` and ``-`` allowed) and refuses only ``agp_``. The
    84 characters of a presented credential with the prefix swapped are an ordinary ID, so the
    refusal below is caused by the prefix, not by the pattern; ADR-069 accepts that a bare
    secret without its prefix cannot be told apart."""
    unprefixed = "xyz_" + PRESENTED[4:]
    assert _record(correlation_id=unprefixed).correlation_id == unprefixed
    assert _record(correlation_id=SECRET_TEXT).correlation_id == SECRET_TEXT


@pytest.mark.parametrize(
    "correlation_id",
    [
        PRESENTED,
        PRESENTED.upper(),
        "Agp_" + PRESENTED[4:],
        "req-" + PRESENTED,
        "aGP_x",
        "x.agp_",
    ],
    ids=["presented", "upper", "mixed", "wrapped", "short-mixed", "suffix"],
)
def test_a_presented_credential_is_refused_as_a_correlation_id(correlation_id: str) -> None:
    """QA-M1-18-4, fixed by ADR-069 (2): refused for its prefix, without echoing the value."""
    with pytest.raises(ValueError, match="agent credential prefix") as refused:
        _record(correlation_id=correlation_id)
    assert SECRET_TEXT not in str(refused.value)
    assert SECRET_TEXT.upper() not in str(refused.value)


def test_an_audit_record_refuses_a_presented_credential_as_its_correlation_id() -> None:
    """ADR-069 (2) for ``AuditRecord``: the same refusal as the security-event record."""
    with pytest.raises(ValueError, match="agent credential prefix") as refused:
        AuditRecord(
            id=uuid.uuid4(),
            tenant_id=uuid.uuid4(),
            created_at=NOW,
            actor=Actor.agent(uuid.uuid4()),
            action=AuditAction.AUTH_REJECTED,
            resource_type=None,
            resource_id=None,
            correlation_id=PRESENTED.upper(),
            metadata={"reason": "credential_expired"},
        )
    assert SECRET_TEXT.upper() not in str(refused.value)


def test_the_human_columns_refuse_a_value_longer_than_a_jwt_identifier() -> None:
    with pytest.raises(ValueError):
        _record(
            reason=SecurityEventReason.INSUFFICIENT_ROLE,
            credential_id=None,
            human_issuer="https://issuer.example",
            human_subject="x" * 256,
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"credential_id": PRESENTED},
        {"credential_id": Secret(PRESENTED)},
        {"credential_id": str(CREDENTIAL_ID)},
        {"id": Secret("x")},
        {"id": "not-a-uuid"},
        {"id": str(uuid.uuid4())},
        {"reason": "unknown_credential"},
        {"principal_type": "agent"},
    ],
    ids=[
        "cred_str_presented",
        "cred_secret",
        "cred_uuid_text",
        "id_secret",
        "id_str",
        "id_uuid_text",
        "reason_str",
        "principal_str",
    ],
)
def test_identifier_and_reason_columns_are_type_checked(overrides: dict[str, Any]) -> None:
    """QA-M1-18-2 (fixed in M1-05): refused as a ``TypeError`` naming the column, before any
    value check, and the message never carries the value."""
    (column,) = overrides
    with pytest.raises(TypeError, match=rf"^{column} must be") as refused:
        _record(**overrides)
    assert SECRET_TEXT not in str(refused.value)


def test_a_presented_credential_never_shows_in_a_record_repr() -> None:
    """Even where the record (wrongly, QA-M1-18-2) holds a ``Secret``, its repr is redacted."""
    try:
        record = _record(credential_id=Secret(PRESENTED))
    except (TypeError, ValueError):
        return  # refused outright once QA-M1-18-2 is fixed
    assert SECRET_TEXT not in repr(record)
    assert SECRET_TEXT not in "".join(str(getattr(record, f.name)) for f in fields(record))


# --- Tenant-less failures never become tenant audit ------------------------------------------


def _audit(action: AuditAction, metadata: dict[str, Any]) -> AuditRecord:
    return AuditRecord(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        created_at=NOW,
        actor=Actor.agent(uuid.uuid4()),
        action=action,
        resource_type=None,
        resource_id=None,
        correlation_id="qa-1",
        metadata=metadata,
    )


@pytest.mark.parametrize(
    "reason", [*TENANTLESS_FAILURES, "UNKNOWN_CREDENTIAL", " unknown_credential"]
)
def test_auth_rejected_refuses_every_tenantless_failure_and_its_spellings(reason: str) -> None:
    with pytest.raises(ValueError, match=r"auth\.rejected"):
        _audit(AuditAction.AUTH_REJECTED, {"reason": reason})


@pytest.mark.parametrize("reason", [None, 0, ["unknown_credential"], {"r": 1}])
def test_auth_rejected_refuses_a_non_text_reason(reason: object) -> None:
    with pytest.raises((ValueError, TypeError)):
        _audit(AuditAction.AUTH_REJECTED, {"reason": reason})


def test_auth_rejected_accepts_the_failure_enum_itself() -> None:
    """The caller will pass ``rejection.reason`` (a StrEnum); it must compare as its value."""
    record = _audit(AuditAction.AUTH_REJECTED, {"reason": AuthFailureReason.AGENT_REVOKED})
    assert record.metadata["reason"] == "agent_revoked"


@pytest.mark.xfail(
    strict=True,
    reason="QA-M1-18-3: only auth.rejected checks its reason; access.denied accepts "
    "unknown_credential, secret_mismatch, malformed_credential and secret_unverifiable, so a "
    "tenant-less failure can still be written to a tenant's audit",
)
@pytest.mark.parametrize("reason", TENANTLESS_FAILURES)
def test_no_audit_action_accepts_a_tenantless_failure_reason(reason: str) -> None:
    with pytest.raises(ValueError):
        _audit(
            AuditAction.ACCESS_DENIED,
            {"reason": reason, "required": "purchase:read", "method": "GET", "path": "/v1/x"},
        )


# --- The counter ----------------------------------------------------------------------------


def test_series_are_exactly_the_catalogue_whatever_is_offered() -> None:
    metrics, registry = _metrics()
    offered: list[Any] = [
        PRESENTED,
        "/v1/agents/me",
        "203.0.113.7",
        "UNKNOWN_CREDENTIAL",
        "unknown_credential ",
        "",
        *(f"reason-{i}" for i in range(1000)),
    ]
    for value in offered:
        with pytest.raises(ValueError):
            metrics.increment(value)
    assert set(_series(registry)) == {r.value for r in SecurityEventReason}
    assert sum(_series(registry).values()) == 0.0


def test_a_failure_reason_enum_with_the_same_value_counts_under_that_reason() -> None:
    metrics, registry = _metrics()
    metrics.increment(AuthFailureReason.UNKNOWN_CREDENTIAL)
    assert _series(registry)["unknown_credential"] == 1.0


def test_the_counter_error_does_not_echo_the_offered_value() -> None:
    metrics, _ = _metrics()
    with pytest.raises(ValueError) as refused:
        metrics.increment(PRESENTED)
    assert SECRET_TEXT not in str(refused.value)


def test_a_second_counter_on_one_registry_is_refused() -> None:
    _, registry = _metrics()
    with pytest.raises(ValueError):
        SecurityEventMetrics(registry, ["unknown_credential"])


def test_a_private_registry_leaves_the_process_registry_alone() -> None:
    before = REGISTRY.get_sample_value(
        f"{SECURITY_EVENTS_METRIC}_total", {"reason": "unknown_credential"}
    )
    metrics, _ = _metrics()
    metrics.increment(SecurityEventReason.UNKNOWN_CREDENTIAL)
    after = REGISTRY.get_sample_value(
        f"{SECURITY_EVENTS_METRIC}_total", {"reason": "unknown_credential"}
    )
    assert before == after


def test_an_uncountable_reason_stops_the_insert() -> None:
    """A counter built without some reason (a composition-root mistake) raises, and the event
    is then not added either: nothing is stored that was not counted."""

    class Uow:
        class SecurityEvents:
            added: ClassVar[list[SecurityEventRecord]] = []

            def add(self, record: SecurityEventRecord) -> None:
                self.added.append(record)

        security_events = SecurityEvents()

    counter = SecurityEventMetrics(CollectorRegistry(), ["missing_authorization"])
    with pytest.raises(ValueError):
        record_security_event(Uow(), counter, _record())  # type: ignore[arg-type]
    assert Uow.security_events.added == []


def test_every_reason_has_a_column_rule_matching_its_principal() -> None:
    """ADR-067 / DATA_MODEL §11.2: ``agent`` for the four ``agp_`` reasons, null only for R1
    and R2, ``human`` for everything else; a CLI reason never has request columns."""
    assert set(SECURITY_EVENT_COLUMNS) == set(SecurityEventReason)
    assert {r.value for r in SecurityEventReason} >= AGENT_VALUE_REASONS | NO_PRINCIPAL_REASONS
    for reason, columns in SECURITY_EVENT_COLUMNS.items():
        assert columns.principal_type is principal_for(reason), reason
        assert columns.request is (not reason.value.startswith("platform_admin_"))


@pytest.mark.parametrize("reason", list(SecurityEventReason))
def test_a_record_with_the_wrong_principal_type_is_refused(reason: SecurityEventReason) -> None:
    """The table is enforced on the record, not only declared: every other value is refused."""
    columns: dict[str, Any] = {"reason": reason, "credential_id": None}
    if reason.value in {"unknown_credential", "secret_mismatch", "secret_unverifiable"}:
        columns["credential_id"] = CREDENTIAL_ID
    if principal_for(reason) is ActorType.HUMAN and not reason.value.startswith("jwt_"):
        columns |= {"human_issuer": "https://issuer.example", "human_subject": "s"}
    if reason.value.startswith("platform_admin_"):
        columns |= {"request_method": None, "request_path": None}
    assert _record(**columns).principal_type is principal_for(reason)  # control
    for wrong in [None, ActorType.AGENT, ActorType.HUMAN]:
        if wrong is principal_for(reason):
            continue
        with pytest.raises(ValueError, match="principal_type"):
            _record(**columns, principal_type=wrong)
