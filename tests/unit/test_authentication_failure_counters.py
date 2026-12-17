"""The two ADR-070 counters: ``agentpay_authentication_unavailable_total{principal_type,
cause}`` and ``agentpay_rejection_record_failures_total{table}`` (DATA_MODEL §9.6-§9.8,
§11.2).

Each ``503 authentication_unavailable`` that an authentication use case returns is counted
exactly once with its cause; each rejection record lost in its own transaction is counted once
for the table it was meant for, while the ``4xx`` still stands.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from identity_fakes import IdentityStore
from prometheus_client import CollectorRegistry

from agentpay.application.authenticate_agent import AuthenticateAgent
from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.authenticate_request import AuthenticateAgentRequest
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.context import AdminContext
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.ports import (
    AUTHENTICATION_UNAVAILABLE_PRINCIPAL_TYPES,
    AuthenticationUnavailableCause,
    RejectionRecordTable,
)
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.register_agent import RegisterAgent
from agentpay.audit.records import Actor, SecurityEventReason
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.jwt_verifier import UnconfiguredTokenVerifier
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import (
    AUTHENTICATION_UNAVAILABLE_METRIC,
    REJECTION_RECORD_FAILURES_METRIC,
    SECURITY_EVENTS_METRIC,
    AuthenticationMetrics,
    AuthenticationUnavailableMetrics,
    RejectionRecordFailureMetrics,
)
from apps.api.app import authentication_metrics, create_app
from apps.api.auth import AgentAuthServices

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
ME = "/v1/agents/me"
KEY_OLD = Secret(b"unit-test-counter-pepper-old-not-secret")
KEY_NEW = Secret(b"unit-test-counter-pepper-new-not-secret")


class FixedClock:
    def now(self) -> datetime:
        return NOW


class _Unreachable:
    """A Unit of Work factory whose database cannot be reached."""

    def __call__(self) -> Any:
        raise ConnectionError("database unreachable")


def _sample(metrics: AuthenticationMetrics, name: str, labels: dict[str, str]) -> float:
    value = metrics.registry.get_sample_value(f"{name}_total", labels)
    assert value is not None, (name, labels)
    return float(value)


def _unavailable(metrics: AuthenticationMetrics, principal_type: str, cause: str) -> float:
    return _sample(
        metrics,
        AUTHENTICATION_UNAVAILABLE_METRIC,
        {"principal_type": principal_type, "cause": cause},
    )


def _unavailable_total(metrics: AuthenticationMetrics) -> float:
    return sum(
        _unavailable(metrics, kind.value, cause.value)
        for kind in AUTHENTICATION_UNAVAILABLE_PRINCIPAL_TYPES
        for cause in AuthenticationUnavailableCause
    )


def _record_failures(metrics: AuthenticationMetrics, table: str) -> float:
    return _sample(metrics, REJECTION_RECORD_FAILURES_METRIC, {"table": table})


@dataclass
class Api:
    client: TestClient
    metrics: AuthenticationMetrics
    store: IdentityStore


def _api(
    *, uow_factory: Any = None, keyring: PepperKeyring | None = None, store: IdentityStore | None
) -> Api:
    store = store or IdentityStore()
    factory = uow_factory or store.factory
    metrics = authentication_metrics()
    clock = FixedClock()
    ids = UuidV7Generator()
    rejections = AuthenticationRejections(
        factory, clock, ids, metrics.security_events, metrics.rejection_record_failures
    )
    services = AgentAuthServices(
        authenticate=AuthenticateAgentRequest(
            AuthenticateAgent(
                factory, clock, keyring or PepperKeyring("new", KEY_NEW, {}), rejections
            ),
            rejections,
            metrics.authentication_unavailable,
            human=AuthenticateHuman(factory, UnconfiguredTokenVerifier()),
        ),
        record_rejection=RecordRejection(
            factory, clock, ids, metrics.rejection_record_failures, metrics.security_events
        ),
    )
    app = create_app(
        Settings(environment="test"),
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=services,
    )
    return Api(TestClient(app, raise_server_exceptions=False), metrics, store)


async def _reachable() -> None:
    return None


def _issue(store: IdentityStore, key: tuple[str, Secret]) -> str:
    issued = RegisterAgent(
        store.factory,
        FixedClock(),
        UuidV7Generator(),
        TokenSecretGenerator(),
        PepperKeyring(key[0], key[1], {}),
    )(
        AdminContext(uuid.uuid4(), Actor.human(uuid.uuid4()), "req-counter"),
        name=f"agent-{uuid.uuid4().hex[:8]}",
        scopes=["purchase:read"],
    )
    value = issued.credential.reveal()
    assert isinstance(value, str)
    return value


@pytest.fixture
def store() -> Iterator[IdentityStore]:
    yield IdentityStore()


# --- the counters themselves ------------------------------------------------------------------


def test_every_series_is_exported_at_zero_from_the_start() -> None:
    metrics = authentication_metrics()

    assert _unavailable_total(metrics) == 0.0
    for kind in ("agent", "human"):
        for cause in ("error", "key_unavailable", "verifier_unavailable"):
            assert _unavailable(metrics, kind, cause) == 0.0
    for table in ("security_events", "audit_events"):
        assert _record_failures(metrics, table) == 0.0


def test_the_label_sets_are_the_adr_070_catalogue() -> None:
    assert {kind.value for kind in AUTHENTICATION_UNAVAILABLE_PRINCIPAL_TYPES} == {
        "agent",
        "human",
    }
    assert {cause.value for cause in AuthenticationUnavailableCause} == {
        "error",
        "key_unavailable",
        "verifier_unavailable",
    }
    assert {table.value for table in RejectionRecordTable} == {"security_events", "audit_events"}


@pytest.mark.parametrize(
    ("principal_type", "cause"),
    [
        ("operator", "error"),
        ("agent", "timeout"),
        ("AGENT", "error"),
        ("agent", "/v1/agents/me"),
        ("agent", ""),
    ],
)
def test_an_unlisted_unavailable_label_raises(principal_type: str, cause: str) -> None:
    metrics = authentication_metrics()

    with pytest.raises(ValueError) as refused:
        metrics.authentication_unavailable.increment(principal_type, cause)

    assert cause not in str(refused.value) or cause == ""
    assert _unavailable_total(metrics) == 0.0


@pytest.mark.parametrize("table", ["agent_credentials", "SECURITY_EVENTS", "", "audit"])
def test_an_unlisted_table_raises(table: str) -> None:
    metrics = authentication_metrics()

    with pytest.raises(ValueError):
        metrics.rejection_record_failures.increment(table)


def test_a_counter_needs_a_label_catalogue() -> None:
    with pytest.raises(ValueError):
        RejectionRecordFailureMetrics(CollectorRegistry(), [])
    with pytest.raises(ValueError):
        AuthenticationUnavailableMetrics(CollectorRegistry(), ["agent"], [])


def test_the_three_counters_share_one_registry() -> None:
    metrics = authentication_metrics()
    names = {family.name for family in metrics.registry.collect()}

    assert {
        SECURITY_EVENTS_METRIC,
        AUTHENTICATION_UNAVAILABLE_METRIC,
        REJECTION_RECORD_FAILURES_METRIC,
    } <= names


def test_the_error_carries_its_labels() -> None:
    error = AuthenticationUnavailableError(
        principal_type=ActorType.AGENT, cause=AuthenticationUnavailableCause.KEY_UNAVAILABLE
    )
    assert (error.principal_type, error.cause) == (ActorType.AGENT, "key_unavailable")
    assert error.code == "authentication_unavailable"


# --- agentpay_authentication_unavailable_total over HTTP ----------------------------------------


def test_a_database_error_503_counts_agent_error_once(store: IdentityStore) -> None:
    credential = _issue(store, ("new", KEY_NEW))
    api = _api(uow_factory=_Unreachable(), store=store)

    response = api.client.get(ME, headers={"Authorization": f"Bearer {credential}"})

    assert response.status_code == 503
    assert response.json()["code"] == "authentication_unavailable"
    assert _unavailable(api.metrics, "agent", "error") == 1.0
    assert _unavailable_total(api.metrics) == 1.0
    assert _record_failures(api.metrics, "security_events") == 0.0


def test_a_pepper_that_is_not_loaded_counts_agent_key_unavailable_once(
    store: IdentityStore,
) -> None:
    credential = _issue(store, ("old", KEY_OLD))
    api = _api(store=store, keyring=PepperKeyring("new", KEY_NEW, {}))

    response = api.client.get(ME, headers={"Authorization": f"Bearer {credential}"})

    assert response.status_code == 503
    assert _unavailable(api.metrics, "agent", "key_unavailable") == 1.0
    assert _unavailable_total(api.metrics) == 1.0


def test_a_jwt_on_an_agent_endpoint_counts_human_verifier_unavailable_once() -> None:
    api = _api(store=None)

    response = api.client.get(ME, headers={"Authorization": "Bearer eyJhbGciOiJFUzI1NiJ9.e30.c2ln"})

    assert response.status_code == 503
    assert _unavailable(api.metrics, "human", "verifier_unavailable") == 1.0
    assert _unavailable_total(api.metrics) == 1.0


def test_a_jwt_on_a_human_endpoint_counts_human_verifier_unavailable_once() -> None:
    store = IdentityStore()
    metrics = authentication_metrics()
    clock = FixedClock()
    ids = UuidV7Generator()
    rejections = AuthenticationRejections(
        store.factory, clock, ids, metrics.security_events, metrics.rejection_record_failures
    )
    services = AgentAuthServices(
        authenticate=AuthenticateAgentRequest(
            AuthenticateAgent(store.factory, clock, PepperKeyring("new", KEY_NEW, {}), rejections),
            rejections,
            metrics.authentication_unavailable,
            human=AuthenticateHuman(store.factory, UnconfiguredTokenVerifier()),
        ),
        record_rejection=RecordRejection(
            store.factory, clock, ids, metrics.rejection_record_failures, metrics.security_events
        ),
    )
    from apps.api.app import identity_admin_services

    app = create_app(
        Settings(environment="test"),
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=services,
        identity_admin=identity_admin_services(
            store.factory,
            PepperKeyring("new", KEY_NEW, {}),
            metrics.rejection_record_failures,
            metrics.security_events,
        ),
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/v1/agents", headers={"Authorization": "Bearer a.b.c"})

    assert response.status_code == 503
    assert _unavailable(metrics, "human", "verifier_unavailable") == 1.0
    assert _unavailable_total(metrics) == 1.0


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer agp_short"}],
)
def test_a_401_counts_no_unavailability(headers: dict[str, str]) -> None:
    api = _api(store=None)

    response = api.client.get(ME, headers=headers)

    assert response.status_code == 401
    assert _unavailable_total(api.metrics) == 0.0


def test_a_success_counts_nothing(store: IdentityStore) -> None:
    credential = _issue(store, ("new", KEY_NEW))
    api = _api(store=store)

    response = api.client.get(ME, headers={"Authorization": f"Bearer {credential}"})

    assert response.status_code == 200
    assert _unavailable_total(api.metrics) == 0.0
    assert _record_failures(api.metrics, "security_events") == 0.0
    assert _record_failures(api.metrics, "audit_events") == 0.0


# --- agentpay_rejection_record_failures_total -------------------------------------------------


@pytest.mark.parametrize(
    ("headers", "reason"),
    [
        ({}, SecurityEventReason.MISSING_AUTHORIZATION),
        ({"Authorization": "Basic abc"}, SecurityEventReason.MALFORMED_AUTHORIZATION),
        ({"Authorization": "Bearer agp_short"}, SecurityEventReason.MALFORMED_CREDENTIAL),
    ],
)
def test_a_failed_r1_to_r3_write_is_still_401_and_counts_security_events(
    headers: dict[str, str], reason: SecurityEventReason
) -> None:
    api = _api(uow_factory=_Unreachable(), store=None)

    response = api.client.get(ME, headers=headers)

    assert response.status_code == 401
    assert _sample(api.metrics, SECURITY_EVENTS_METRIC, {"reason": reason.value}) == 1.0
    assert _record_failures(api.metrics, "security_events") == 1.0
    assert _record_failures(api.metrics, "audit_events") == 0.0
    assert _unavailable_total(api.metrics) == 0.0


def test_a_written_r1_counts_no_failure() -> None:
    api = _api(store=None)

    assert api.client.get(ME).status_code == 401

    assert len(api.store.state.security_events) == 1
    assert _record_failures(api.metrics, "security_events") == 0.0
