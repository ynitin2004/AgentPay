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


def _record(**overrides: Any) -> SecurityEventRecord:
    base: dict[str, Any] = {
        "id": uuid.uuid4(),
        "created_at": NOW,
        "reason": SecurityEventReason.UNKNOWN_CREDENTIAL,
        "correlation_id": "qa-1",
        "credential_id": CREDENTIAL_ID,
    } | HTTP
    return SecurityEventRecord(**(base | overrides))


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


def test_the_correlation_pattern_admits_a_presented_credential() -> None:
    """Control for the xfail below: the API pattern ``[A-Za-z0-9][A-Za-z0-9._:-]{0,127}``
    contains ``_`` and ``-``, so all 84 characters of ``agp_<id>_<secret>`` match it."""
    assert _record(correlation_id=PRESENTED).correlation_id == PRESENTED


@pytest.mark.xfail(
    strict=True,
    reason="QA-M1-18-4: a client-sent X-Correlation-ID holding a full agent credential passes "
    "the API pattern and is stored as correlation_id, against API_SPEC §9 ('none carries a "
    "secret, a JWT, or a full credential')",
)
def test_a_presented_credential_is_refused_as_a_correlation_id() -> None:
    with pytest.raises(ValueError):
        _record(correlation_id=PRESENTED)


def test_the_human_columns_refuse_a_value_longer_than_a_jwt_identifier() -> None:
    with pytest.raises(ValueError):
        _record(
            reason=SecurityEventReason.INSUFFICIENT_ROLE,
            credential_id=None,
            human_issuer="https://issuer.example",
            human_subject="x" * 256,
        )


@pytest.mark.xfail(
    strict=True,
    reason="QA-M1-18-2: id, credential_id and reason are not type-checked; a str (even a "
    "presented credential), a Secret, or a plain-str reason is accepted and fails only at the "
    "insert",
)
@pytest.mark.parametrize(
    "overrides",
    [
        {"credential_id": PRESENTED},
        {"credential_id": Secret(PRESENTED)},
        {"credential_id": str(CREDENTIAL_ID)},
        {"id": Secret("x")},
        {"id": "not-a-uuid"},
        {"reason": "unknown_credential"},
    ],
    ids=[
        "cred_str_presented",
        "cred_secret",
        "cred_uuid_text",
        "id_secret",
        "id_str",
        "reason_str",
    ],
)
def test_identifier_and_reason_columns_are_type_checked(overrides: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError)):
        _record(**overrides)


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
    """DATA_MODEL §11.2 names a principal type only for R3 (agent) and the JWT reasons
    (human); a CLI reason never has request columns."""
    for reason, columns in SECURITY_EVENT_COLUMNS.items():
        if reason is SecurityEventReason.MALFORMED_CREDENTIAL:
            assert columns.principal_type is ActorType.AGENT
        elif reason.value.startswith("jwt_"):
            assert columns.principal_type is ActorType.HUMAN
        else:
            assert columns.principal_type is None
        assert columns.request is (not reason.value.startswith("platform_admin_"))
