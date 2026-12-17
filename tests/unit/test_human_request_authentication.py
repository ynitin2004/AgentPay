"""Human tokens on the HTTP path (task M1-16 wiring; API_SPEC §3.3, §3.5 R9-R15; DATA_MODEL
§6, §9.7, §9.8, §11.2; ADR-057, ADR-067, ADR-070).

Real ES256 tokens signed with a per-module key and verified by the production verifier; the
store is the in-memory fake. Covered here:

- request authentication: a non-``agp_`` bearer goes to ``AuthenticateHuman``; R9/R10 are a
  ``security_events`` row with no issuer or subject plus a count, and the ``401`` stands if
  that write fails; no key material and any error while authenticating are ``503``, counted
  under ``principal_type="human"``, never a principal;
- ``RecordRejection`` for R13-R15: ``access.denied`` in the human's tenant, or a
  ``security_events`` row naming the human when it has none;
- the HTTP mapping: R13 on ``/v1/agents/me``, R14/R15 on the human endpoints, and a verified
  human with the right authority reaching the use case with its own tenant (ADR-057).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from identity_fakes import IdentityStore, MembershipRow

from agentpay.application.authenticate_agent import AuthenticateAgent
from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.authenticate_request import (
    AuthenticateAgentRequest,
    AuthenticationFailed,
)
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.context import RequestOrigin
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.ports import RejectionRecordTable
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.repositories import HumanPrincipalRow
from agentpay.audit.actions import AuditAction
from agentpay.audit.records import Actor, SecurityEventReason
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.human_access import HumanAuthority
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.jwt_verifier import Es256TokenVerifier, UnconfiguredTokenVerifier
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import (
    AUTHENTICATION_UNAVAILABLE_METRIC,
    REJECTION_RECORD_FAILURES_METRIC,
    SECURITY_EVENTS_METRIC,
    AuthenticationMetrics,
)
from apps.api.app import agent_auth_services, authentication_metrics, create_app
from apps.api.app import identity_admin_services as admin_services

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
ISSUER = "https://issuer.agentpay.test"
AUDIENCE = "agentpay-api"
TENANT_A = uuid.UUID("01930000-0000-7000-8000-00000000000a")
TENANT_B = uuid.UUID("01930000-0000-7000-8000-00000000000b")
KEY = Secret(b"unit-test-human-request-pepper-not-secret")
SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())
ME = "/v1/agents/me"
AGENTS = "/v1/agents"
TENANTS = "/v1/tenants"
ORIGIN = RequestOrigin(
    method="GET",
    path="/v1/agents",
    route="/v1/agents",
    client_address="192.0.2.7",
    correlation_id="req-human-unit",
)


class FixedClock:
    def now(self) -> datetime:
        return NOW


def token(subject: str, *, key: ec.EllipticCurvePrivateKey = SIGNING_KEY, **claims: Any) -> str:
    payload = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "iat": NOW - timedelta(minutes=1),
        "exp": NOW + timedelta(minutes=10),
        **claims,
    }
    return jwt.encode(payload, key, algorithm="ES256")


def verifier() -> Es256TokenVerifier:
    return Es256TokenVerifier(
        SIGNING_KEY.public_key(),
        issuer=ISSUER,
        audience=AUDIENCE,
        leeway_seconds=0,
        clock=FixedClock(),
    )


def seed_human(
    store: IdentityStore,
    subject: str,
    *,
    tenant_id: uuid.UUID | None = None,
    tenant_admin: bool = False,
    approver: bool = False,
    platform_admin: bool = False,
) -> uuid.UUID:
    row = HumanPrincipalRow(
        id=uuid.uuid4(),
        issuer=ISSUER,
        subject=subject,
        platform_admin=platform_admin,
        created_at=NOW,
        updated_at=NOW,
    )
    store.state.human_principals[row.id] = row
    if tenant_id is not None:
        store.state.memberships[row.id] = MembershipRow(
            tenant_id=tenant_id, tenant_admin=tenant_admin, approver=approver
        )
    return row.id


def sample(metrics: AuthenticationMetrics, name: str, labels: dict[str, str]) -> float:
    value = metrics.registry.get_sample_value(f"{name}_total", labels)
    assert value is not None
    return float(value)


def unavailable(metrics: AuthenticationMetrics, principal_type: str, cause: str) -> float:
    return sample(
        metrics,
        AUTHENTICATION_UNAVAILABLE_METRIC,
        {"principal_type": principal_type, "cause": cause},
    )


def unavailable_total(metrics: AuthenticationMetrics) -> float:
    return sum(
        unavailable(metrics, kind, cause)
        for kind in ("agent", "human")
        for cause in ("error", "key_unavailable", "verifier_unavailable")
    )


def events(metrics: AuthenticationMetrics, reason: str) -> float:
    return sample(metrics, SECURITY_EVENTS_METRIC, {"reason": reason})


def record_failures(metrics: AuthenticationMetrics, table: str) -> float:
    return sample(metrics, REJECTION_RECORD_FAILURES_METRIC, {"table": table})


# ---- Request authentication -----------------------------------------------------------------


class _Breakable:
    """A Unit of Work factory that delegates to the store until ``broken`` is set."""

    def __init__(self, store: IdentityStore) -> None:
        self.store = store
        self.broken = False

    def __call__(self) -> Any:
        if self.broken:
            raise ConnectionError("database unreachable QAboom")
        return self.store.factory()


@dataclass
class Auth:
    store: IdentityStore
    factory: _Breakable
    metrics: AuthenticationMetrics
    authenticate: AuthenticateAgentRequest


def _auth(human_verifier: Any = None) -> Auth:
    store = IdentityStore()
    factory = _Breakable(store)
    clock = FixedClock()
    ids = UuidV7Generator()
    metrics = authentication_metrics()
    rejections = AuthenticationRejections(
        factory, clock, ids, metrics.security_events, metrics.rejection_record_failures
    )
    authenticate = AuthenticateAgentRequest(
        AuthenticateAgent(factory, clock, PepperKeyring("k1", KEY, {}), rejections),
        rejections,
        metrics.authentication_unavailable,
        human=AuthenticateHuman(factory, human_verifier or verifier()),
    )
    return Auth(store, factory, metrics, authenticate)


def _bearer(value: str) -> list[bytes]:
    return [f"Bearer {value}".encode()]


def test_a_verified_token_yields_the_principal_from_the_database_not_the_claims() -> None:
    auth = _auth()
    principal_id = seed_human(auth.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)
    forged = token(
        "admin-a", roles=["platform_admin"], tenant_id=str(TENANT_B), platform_admin=True
    )

    result = auth.authenticate(_bearer(forged), ORIGIN)

    assert result == HumanPrincipal(
        issuer=ISSUER,
        subject="admin-a",
        human_principal_id=principal_id,
        tenant_id=TENANT_A,
        roles=frozenset({Role.TENANT_ADMIN}),
        platform_admin=False,
    )
    assert auth.store.state.security_events == []
    assert auth.store.state.audit == []
    assert unavailable_total(auth.metrics) == 0.0


@pytest.mark.parametrize(
    ("presented", "reason", "code"),
    [
        ("h.p.s", "jwt_malformed", "invalid_credential"),
        (
            token("x", key=ec.generate_private_key(ec.SECP256R1())),
            "jwt_signature",
            "invalid_credential",
        ),
        (token("x", iss="https://other.test"), "jwt_issuer", "invalid_credential"),
        (token("x", aud="someone-else"), "jwt_audience", "invalid_credential"),
        (token("x", exp=NOW - timedelta(seconds=1)), "jwt_expired", "credential_expired"),
    ],
    ids=["malformed", "signature", "issuer", "audience", "expired"],
)
def test_r9_r10_are_401_with_a_human_security_event_and_no_identity(
    presented: str, reason: str, code: str
) -> None:
    auth = _auth()

    result = auth.authenticate(_bearer(presented), ORIGIN)

    assert result == AuthenticationFailed(code)
    (event,) = auth.store.state.security_events
    assert event.reason is SecurityEventReason(reason)
    assert event.principal_type is ActorType.HUMAN
    assert (event.human_issuer, event.human_subject, event.credential_id) == (None, None, None)
    assert (event.request_method, event.request_path) == ("GET", "/v1/agents")
    assert event.client_address == "192.0.2.7"
    assert event.correlation_id == ORIGIN.correlation_id
    assert events(auth.metrics, reason) == 1.0
    assert unavailable_total(auth.metrics) == 0.0


def test_r9_stays_401_and_counts_the_lost_row_when_its_write_fails() -> None:
    auth = _auth()
    auth.factory.broken = True

    result = auth.authenticate(_bearer("h.p.s"), ORIGIN)

    assert result == AuthenticationFailed("invalid_credential")
    assert events(auth.metrics, "jwt_malformed") == 1.0
    assert record_failures(auth.metrics, "security_events") == 1.0
    assert unavailable_total(auth.metrics) == 0.0


def test_no_key_material_is_503_counted_as_verifier_unavailable() -> None:
    auth = _auth(UnconfiguredTokenVerifier())

    with pytest.raises(AuthenticationUnavailableError) as raised:
        auth.authenticate(_bearer(token("anyone")), ORIGIN)

    assert (raised.value.principal_type, raised.value.cause) == (
        ActorType.HUMAN,
        "verifier_unavailable",
    )
    assert unavailable(auth.metrics, "human", "verifier_unavailable") == 1.0
    assert unavailable_total(auth.metrics) == 1.0
    assert auth.store.state.security_events == []


def test_a_database_error_while_reading_the_principal_is_503_never_a_principal(
    caplog: pytest.LogCaptureFixture,
) -> None:
    auth = _auth()
    seed_human(auth.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)
    auth.factory.broken = True
    presented = token("admin-a")

    with pytest.raises(AuthenticationUnavailableError) as raised:
        auth.authenticate(_bearer(presented), ORIGIN)

    assert (raised.value.principal_type, raised.value.cause) == (ActorType.HUMAN, "error")
    assert unavailable(auth.metrics, "human", "error") == 1.0
    assert unavailable_total(auth.metrics) == 1.0
    logged = " ".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert "authentication.unavailable" in logged
    # Nothing from the token is logged, not even the subject (DATA_MODEL §6).
    assert presented not in logged and "admin-a" not in logged and "QAboom" not in logged


class _ExplodingVerifier:
    def verify(self, token: Secret) -> Any:
        raise RuntimeError("verifier bug")


def test_a_verifier_that_raises_is_503_never_a_principal() -> None:
    auth = _auth(_ExplodingVerifier())

    with pytest.raises(AuthenticationUnavailableError):
        auth.authenticate(_bearer(token("x")), ORIGIN)

    assert unavailable(auth.metrics, "human", "error") == 1.0


# ---- RecordRejection for R13-R15 -------------------------------------------------------------


def _human(
    *,
    tenant_id: uuid.UUID | None,
    platform_admin: bool = False,
    roles: frozenset[Role] | None = None,
) -> HumanPrincipal:
    return HumanPrincipal(
        issuer=ISSUER,
        subject="someone",
        human_principal_id=uuid.uuid4(),
        tenant_id=tenant_id,
        roles=(frozenset({Role.APPROVER}) if tenant_id else frozenset())
        if roles is None
        else roles,
        platform_admin=platform_admin,
    )


def _recorder(factory: Any, metrics: AuthenticationMetrics) -> RecordRejection:
    return RecordRejection(
        factory,
        FixedClock(),
        UuidV7Generator(),
        metrics.rejection_record_failures,
        metrics.security_events,
    )


def test_r13_a_human_with_a_tenant_is_denied_in_that_tenant() -> None:
    store, metrics = IdentityStore(), authentication_metrics()
    human = _human(tenant_id=TENANT_A)

    _recorder(store.factory, metrics).principal_type_not_allowed(human, ("agent",), ORIGIN)

    (row,) = store.state.audit
    assert row.action is AuditAction.ACCESS_DENIED
    assert row.tenant_id == TENANT_A
    assert row.actor == Actor.human(human.human_principal_id)  # type: ignore[arg-type]
    assert dict(row.metadata) == {
        "reason": "principal_type_not_allowed",
        "required": ["agent"],
        "method": "GET",
        "path": "/v1/agents",
    }
    assert store.state.security_events == []
    assert events(metrics, "principal_type_not_allowed") == 0.0


@pytest.mark.parametrize(
    ("call", "reason"),
    [
        (
            lambda r, h: r.principal_type_not_allowed(h, ("agent",), ORIGIN),
            "principal_type_not_allowed",
        ),
        (
            lambda r, h: r.insufficient_role(h, HumanAuthority.TENANT_ADMIN, ORIGIN),
            "insufficient_role",
        ),
        (
            lambda r, h: r.insufficient_role(h, HumanAuthority.PLATFORM_ADMIN, ORIGIN),
            "insufficient_role",
        ),
        (
            lambda r, h: r.forbidden_fields_without_tenant(h, ORIGIN),
            "forbidden_field",
        ),
    ],
    ids=["r13", "r14", "r15", "r18"],
)
def test_a_human_without_a_tenant_is_a_security_event_naming_the_human(
    call: Any, reason: str
) -> None:
    store, metrics = IdentityStore(), authentication_metrics()
    human = _human(tenant_id=None, platform_admin=True)

    call(_recorder(store.factory, metrics), human)

    assert store.state.audit == []
    (event,) = store.state.security_events
    assert event.reason is SecurityEventReason(reason)
    assert event.principal_type is ActorType.HUMAN
    assert (event.human_issuer, event.human_subject) == (ISSUER, "someone")
    assert event.credential_id is None
    assert (event.request_method, event.request_path) == ("GET", "/v1/agents")
    assert event.correlation_id == ORIGIN.correlation_id
    assert events(metrics, reason) == 1.0


def test_r14_with_a_tenant_records_the_required_role() -> None:
    store, metrics = IdentityStore(), authentication_metrics()
    human = _human(tenant_id=TENANT_B)

    _recorder(store.factory, metrics).insufficient_role(human, HumanAuthority.TENANT_ADMIN, ORIGIN)

    (row,) = store.state.audit
    assert row.tenant_id == TENANT_B
    assert row.metadata["reason"] == "insufficient_role"
    assert row.metadata["required"] == ["tenant_admin"]
    assert store.state.security_events == []


def test_a_human_with_no_principal_row_is_a_security_event() -> None:
    store, metrics = IdentityStore(), authentication_metrics()
    nobody = HumanPrincipal(
        issuer=ISSUER,
        subject="nobody",
        human_principal_id=None,
        tenant_id=None,
        roles=frozenset(),
        platform_admin=False,
    )

    _recorder(store.factory, metrics).insufficient_role(nobody, HumanAuthority.APPROVER, ORIGIN)

    (event,) = store.state.security_events
    assert (event.reason, event.human_subject) == (SecurityEventReason.INSUFFICIENT_ROLE, "nobody")


@pytest.mark.parametrize(
    ("tenant_id", "table"), [(TENANT_A, "audit_events"), (None, "security_events")]
)
def test_a_lost_human_rejection_record_is_counted_against_its_table(
    tenant_id: uuid.UUID | None, table: str, caplog: pytest.LogCaptureFixture
) -> None:
    store, metrics = IdentityStore(), authentication_metrics()
    factory = _Breakable(store)
    factory.broken = True

    _recorder(factory, metrics).insufficient_role(
        _human(tenant_id=tenant_id), HumanAuthority.TENANT_ADMIN, ORIGIN
    )

    other = "security_events" if table == "audit_events" else "audit_events"
    assert record_failures(metrics, table) == 1.0
    assert record_failures(metrics, other) == 0.0
    if tenant_id is None:
        # Counted at decision time, before the write failed (DATA_MODEL §9.8).
        assert events(metrics, "insufficient_role") == 1.0
    assert any(r.levelname == "ERROR" for r in caplog.records)


def test_record_rejection_tables_are_the_adr_070_catalogue() -> None:
    assert {t.value for t in RejectionRecordTable} == {"audit_events", "security_events"}


# ---- Over HTTP -----------------------------------------------------------------------------


async def _reachable() -> None:
    return None


@dataclass
class Api:
    store: IdentityStore
    metrics: AuthenticationMetrics
    client: TestClient


def _api(human_verifier: Any = None) -> Api:
    store = IdentityStore()
    metrics = authentication_metrics()
    keyring = PepperKeyring("k1", KEY, {})
    app = create_app(
        Settings(_env_file=None, environment="test"),  # type: ignore[call-arg]
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth_services(
            store.factory,
            keyring,
            metrics.security_events,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
            human_verifier=human_verifier or verifier(),
        ),
        identity_admin=admin_services(
            store.factory, keyring, metrics.rejection_record_failures, metrics.security_events
        ),
    )
    return Api(store, metrics, TestClient(app, raise_server_exceptions=False))


@pytest.fixture
def api() -> Iterator[Api]:
    built = _api()
    with built.client:
        yield built


def _as(subject: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token(subject)}"}


def _problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    assert body["correlation_id"] == response.headers["x-correlation-id"]
    return body


def test_r13_a_human_on_the_agent_endpoint_is_403_and_audited_in_its_tenant(api: Api) -> None:
    principal_id = seed_human(api.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)

    response = api.client.get(ME, headers=_as("admin-a"))

    body = _problem(response, 403, "principal_type_not_allowed")
    assert body["allowed_principal_types"] == ["agent"]
    (row,) = api.store.state.audit
    assert row.action is AuditAction.ACCESS_DENIED
    assert (row.tenant_id, row.actor) == (TENANT_A, Actor.human(principal_id))
    assert row.metadata["required"] == ["agent"]
    assert row.metadata["path"] == ME
    assert row.correlation_id == response.headers["x-correlation-id"]


def test_r13_a_human_without_a_tenant_on_the_agent_endpoint_is_a_security_event(
    api: Api,
) -> None:
    response = api.client.get(ME, headers=_as("stranger"))

    _problem(response, 403, "principal_type_not_allowed")
    (event,) = api.store.state.security_events
    assert event.reason is SecurityEventReason.PRINCIPAL_TYPE_NOT_ALLOWED
    assert (event.human_issuer, event.human_subject) == (ISSUER, "stranger")
    assert event.request_path == ME
    assert events(api.metrics, "principal_type_not_allowed") == 1.0
    assert api.store.state.audit == []


def test_a_tenant_admin_reaches_the_use_case_with_its_own_tenant(api: Api) -> None:
    principal_id = seed_human(api.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)

    response = api.client.post(
        AGENTS, json={"name": "buyer", "scopes": ["purchase:read"]}, headers=_as("admin-a")
    )

    assert response.status_code == 201, response.text
    assert response.json()["tenant_id"] == str(TENANT_A)
    (agent,) = api.store.state.agents.values()
    assert agent.tenant_id == TENANT_A
    (row,) = [r for r in api.store.state.audit if r.action is AuditAction.AGENT_CREATED]
    assert (row.tenant_id, row.actor) == (TENANT_A, Actor.human(principal_id))


def test_a_forged_tenant_claim_does_not_move_the_admin_to_another_tenant(api: Api) -> None:
    seed_human(api.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)
    forged = token("admin-a", tenant_id=str(TENANT_B), roles=["tenant_admin"])

    response = api.client.post(
        AGENTS,
        json={"name": "buyer", "scopes": ["purchase:read"]},
        headers={"Authorization": f"Bearer {forged}"},
    )

    assert response.json()["tenant_id"] == str(TENANT_A)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", AGENTS),
        ("GET", AGENTS),
        ("GET", f"{AGENTS}/{uuid.UUID(int=1)}"),
        ("PATCH", f"{AGENTS}/{uuid.UUID(int=1)}"),
        ("POST", f"{AGENTS}/{uuid.UUID(int=1)}/credentials/rotate"),
        ("POST", f"{AGENTS}/{uuid.UUID(int=1)}/revoke"),
    ],
)
def test_r14_an_approver_on_a_tenant_admin_endpoint_is_403_in_its_tenant(
    api: Api, method: str, path: str
) -> None:
    principal_id = seed_human(api.store, "approver-a", tenant_id=TENANT_A, approver=True)

    response = api.client.request(
        method, path, json={"tenant_id": str(TENANT_B)}, headers=_as("approver-a")
    )

    body = _problem(response, 403, "insufficient_role")
    assert body["required_role"] == "tenant_admin"
    (row,) = api.store.state.audit
    assert row.action is AuditAction.ACCESS_DENIED
    assert (row.tenant_id, row.actor) == (TENANT_A, Actor.human(principal_id))
    assert row.metadata["reason"] == "insufficient_role"
    assert row.metadata["required"] == ["tenant_admin"]
    assert row.metadata["method"] == method
    assert api.store.state.security_events == []


@pytest.mark.parametrize(
    "seed",
    [
        {},
        {"platform_admin": True},
    ],
    ids=["no-row", "platform-admin-without-tenant"],
)
def test_r14_a_human_without_a_tenant_on_a_tenant_admin_endpoint_is_a_security_event(
    api: Api, seed: dict[str, Any]
) -> None:
    if seed:
        seed_human(api.store, "platform", **seed)
        subject = "platform"
    else:
        subject = "nobody"

    response = api.client.get(AGENTS, headers=_as(subject))

    body = _problem(response, 403, "insufficient_role")
    assert body["required_role"] == "tenant_admin"
    (event,) = api.store.state.security_events
    assert event.reason is SecurityEventReason.INSUFFICIENT_ROLE
    assert (event.human_issuer, event.human_subject) == (ISSUER, subject)
    assert api.store.state.audit == []


def test_r15_a_tenant_admin_without_the_flag_cannot_create_a_tenant(api: Api) -> None:
    principal_id = seed_human(api.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)

    response = api.client.post(TENANTS, json={"name": "New"}, headers=_as("admin-a"))

    body = _problem(response, 403, "insufficient_role")
    assert body["required_role"] == "platform_admin"
    (row,) = api.store.state.audit
    assert (row.tenant_id, row.actor) == (TENANT_A, Actor.human(principal_id))
    assert row.metadata["required"] == ["platform_admin"]
    assert api.store.state.tenants == {}


def test_r15_a_forged_platform_admin_claim_grants_nothing(api: Api) -> None:
    forged = token("nobody", platform_admin=True, roles=["platform_admin"])

    response = api.client.post(
        TENANTS, json={"name": "New"}, headers={"Authorization": f"Bearer {forged}"}
    )

    _problem(response, 403, "insufficient_role")
    assert api.store.state.tenants == {}
    (event,) = api.store.state.security_events
    assert event.reason is SecurityEventReason.INSUFFICIENT_ROLE


def test_a_platform_admin_creates_a_tenant(api: Api) -> None:
    principal_id = seed_human(api.store, "platform", platform_admin=True)

    response = api.client.post(TENANTS, json={"name": "New"}, headers=_as("platform"))

    assert response.status_code == 201, response.text
    tenant_id = uuid.UUID(response.json()["tenant_id"])
    (row,) = api.store.state.audit
    assert row.action is AuditAction.TENANT_CREATED
    assert (row.tenant_id, row.actor) == (tenant_id, Actor.human(principal_id))


def test_a_platform_admin_holds_no_tenant_authority(api: Api) -> None:
    """ADR-057: the flag gives no tenant, even with an approver membership somewhere."""
    seed_human(api.store, "platform", tenant_id=TENANT_A, approver=True, platform_admin=True)

    _problem(api.client.get(AGENTS, headers=_as("platform")), 403, "insufficient_role")


def test_a_tenant_admin_of_a_tenant_reads_only_that_tenant(api: Api) -> None:
    seed_human(api.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)
    seed_human(api.store, "admin-b", tenant_id=TENANT_B, tenant_admin=True)
    created = api.client.post(
        AGENTS, json={"name": "a-agent", "scopes": ["purchase:read"]}, headers=_as("admin-a")
    ).json()

    response = api.client.get(f"{AGENTS}/{created['agent_id']}", headers=_as("admin-b"))

    _problem(response, 404, "not_found")
    listed = api.client.get(AGENTS, headers=_as("admin-b")).json()
    assert listed["data"] == []


@pytest.mark.parametrize(("method", "path"), [("GET", ME), ("GET", AGENTS), ("POST", TENANTS)])
def test_r9_on_any_endpoint_is_401_recorded_without_identity(
    api: Api, method: str, path: str
) -> None:
    response = api.client.request(method, path, headers={"Authorization": "Bearer h.p.s"})

    _problem(response, 401, "invalid_credential")
    assert response.headers["www-authenticate"] == 'Bearer realm="agentpay"'
    (event,) = api.store.state.security_events
    assert event.reason is SecurityEventReason.JWT_MALFORMED
    assert (event.human_issuer, event.human_subject) == (None, None)
    assert api.store.state.audit == []


def test_r10_an_expired_token_is_401_credential_expired(api: Api) -> None:
    seed_human(api.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)
    expired = token("admin-a", exp=NOW - timedelta(seconds=1))

    response = api.client.get(AGENTS, headers={"Authorization": f"Bearer {expired}"})

    _problem(response, 401, "credential_expired")
    (event,) = api.store.state.security_events
    assert event.reason is SecurityEventReason.JWT_EXPIRED


@pytest.mark.parametrize(("method", "path"), [("GET", ME), ("GET", AGENTS), ("POST", TENANTS)])
def test_without_key_material_every_jwt_is_503_and_counted(method: str, path: str) -> None:
    built = _api(UnconfiguredTokenVerifier())
    with built.client as client:
        response = client.request(method, path, headers=_as("anyone"))

    _problem(response, 503, "authentication_unavailable")
    assert "www-authenticate" not in response.headers
    assert unavailable(built.metrics, "human", "verifier_unavailable") == 1.0
    assert built.store.state.security_events == []
    assert built.store.state.audit == []


def test_a_role_removed_between_requests_is_refused_on_the_next_one(api: Api) -> None:
    """Roles are re-read on every request; nothing is cached (DATA_MODEL §6)."""
    principal_id = seed_human(api.store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)
    assert api.client.get(AGENTS, headers=_as("admin-a")).status_code == 200

    api.store.state.memberships[principal_id] = MembershipRow(
        tenant_id=TENANT_A, tenant_admin=False, approver=True
    )

    _problem(api.client.get(AGENTS, headers=_as("admin-a")), 403, "insufficient_role")
