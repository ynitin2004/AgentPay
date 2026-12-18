"""Agent authentication over HTTP against in-memory fakes (M1-05; API_SPEC §3.5, DATA_MODEL
§9.6, §9.8, §11).

One test per rejection reason R1-R8, R11 and R16, plus ``secret_unverifiable``: each asserts
the status, the problem code, and the one security-event or audit row written (or, for R11,
that none is). ``GET /v1/agents/me`` is the production agent endpoint; two routes exist only
in this test application (ADR-059 (6)): a scoped one for R16, and one with a free path segment,
so a percent-decoded ``?`` or NUL reaches the dependency (QA-M1-18-5).

No ``from __future__ import annotations``: the test routes are closures whose ``Depends``
FastAPI reads at definition time.
"""

import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from identity_fakes import IdentityStore
from prometheus_client import CollectorRegistry

from agentpay.application.authenticate_agent import AuthenticateAgent
from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.authenticate_request import AuthenticateAgentRequest
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.context import AdminContext, RequestOrigin
from agentpay.application.ports import AuthenticationUnavailableCause, RejectionRecordTable
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.application.views import IssuedCredential
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, SecurityEventReason, SecurityEventRecord
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import format_agent_credential
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.scopes import Scope
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.jwt_verifier import UnconfiguredTokenVerifier
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import (
    SECURITY_EVENTS_METRIC,
    AuthenticationUnavailableMetrics,
    RejectionRecordFailureMetrics,
    SecurityEventMetrics,
)
from apps.api.app import create_app
from apps.api.auth import AgentAuthentication, AgentAuthServices

START = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
KEY_0 = Secret(b"unit-test-auth-pepper-zero-not-a-secret")
KEY_1 = Secret(b"unit-test-auth-pepper-one-not-a-secret")
ME = "/v1/agents/me"
# Test-only routes, under /v1 so they get the business-route behaviour (Cache-Control).
SCOPED = "/v1/test-only/purchase-reader"
THINGS = "/v1/test-only/things/"
WWW_AUTHENTICATE = 'Bearer realm="agentpay"'


class FakeClock:
    def __init__(self) -> None:
        self.current = START

    def now(self) -> datetime:
        return self.current


class RecordingCounter:
    """The security-event counter, with the two ADR-070 counters on the same registry (their
    behaviour is tested in test_authentication_failure_counters.py)."""

    def __init__(self) -> None:
        registry = CollectorRegistry()
        self.metrics = SecurityEventMetrics(registry, list(SecurityEventReason))
        self.unavailable = AuthenticationUnavailableMetrics(
            registry, ["agent", "human"], list(AuthenticationUnavailableCause)
        )
        self.record_failures = RejectionRecordFailureMetrics(registry, list(RejectionRecordTable))

    def increment(self, reason: SecurityEventReason) -> None:
        self.metrics.increment(reason)

    def count(self, reason: SecurityEventReason) -> float:
        value = self.metrics.registry.get_sample_value(
            f"{SECURITY_EVENTS_METRIC}_total", {"reason": reason.value}
        )
        assert value is not None
        return value

    def total(self) -> float:
        return sum(self.count(reason) for reason in SecurityEventReason)


async def _reachable() -> None:
    return None


@dataclass
class Env:
    store: IdentityStore
    clock: FakeClock
    counter: RecordingCounter
    client: TestClient
    tenant: AdminContext
    register: RegisterAgent
    rotate: RotateCredential
    revoke: RevokeAgent
    uow_factory: Callable[[], UnitOfWork]

    def issue(self, scopes: tuple[str, ...] = ("purchase:create",), days: int = 90) -> str:
        issued = self.register(
            self.tenant,
            name=f"agent-{uuid.uuid4().hex[:8]}",
            scopes=list(scopes),
            credential_expires_in_days=days,
        )
        return _text(issued)

    def events(self) -> list[SecurityEventRecord]:
        return self.store.state.security_events


def _text(issued: IssuedCredential) -> str:
    value = issued.credential.reveal()
    assert isinstance(value, str)
    return value


def _with_test_routes(app: FastAPI, auth: AgentAuthentication) -> None:
    @app.get(SCOPED)
    def purchase_reader(
        principal: Annotated[AgentPrincipal, Depends(auth.require_scopes(Scope.PURCHASE_READ))],
    ) -> dict[str, str]:
        return {"agent_id": str(principal.agent_id)}

    @app.get(THINGS + "{thing:path}")
    def thing(
        thing: str, principal: Annotated[AgentPrincipal, Depends(auth.principal)]
    ) -> dict[str, str]:
        return {"agent_id": str(principal.agent_id)}


def _build(
    *,
    keyring: PepperKeyring | None = None,
    store: IdentityStore | None = None,
    uow_factory: Callable[[], UnitOfWork] | None = None,
    client_address: tuple[str, int] | None = None,
) -> Env:
    store = store or IdentityStore()
    clock = FakeClock()
    counter = RecordingCounter()
    keyring = keyring or PepperKeyring("k1", KEY_1, {})
    ids = UuidV7Generator(time_ms=lambda: int(clock.now().timestamp() * 1000))
    factory: Callable[[], UnitOfWork] = uow_factory or store.factory
    rejections = AuthenticationRejections(factory, clock, ids, counter, counter.record_failures)
    # No human key material: human tokens are test_human_request_authentication.py's subject.
    services = AgentAuthServices(
        authenticate=AuthenticateAgentRequest(
            AuthenticateAgent(factory, clock, keyring, rejections),
            rejections,
            counter.unavailable,
            human=AuthenticateHuman(factory, UnconfiguredTokenVerifier()),
        ),
        record_rejection=RecordRejection(factory, clock, ids, counter.record_failures, counter),
    )
    app = create_app(
        Settings(environment="test"),
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=services,
    )
    _with_test_routes(app, AgentAuthentication(services))
    kwargs: dict[str, Any] = {} if client_address is None else {"client": client_address}
    client = TestClient(app, raise_server_exceptions=False, **kwargs)
    issuing_keyring = keyring
    secrets = TokenSecretGenerator()
    return Env(
        store=store,
        clock=clock,
        counter=counter,
        client=client,
        tenant=AdminContext(uuid.uuid4(), Actor.human(uuid.uuid4()), "req-admin"),
        register=RegisterAgent(store.factory, clock, ids, secrets, issuing_keyring),
        rotate=RotateCredential(store.factory, clock, ids, secrets, issuing_keyring),
        revoke=RevokeAgent(store.factory, clock, ids),
        uow_factory=factory,
    )


@pytest.fixture
def env() -> Iterator[Env]:
    built = _build()
    yield built
    built.client.close()


def _bearer(value: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}"}


def _assert_problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    assert body["status"] == status
    assert body["correlation_id"] == response.headers["x-correlation-id"]
    if status == 401:
        assert response.headers["www-authenticate"] == WWW_AUTHENTICATE
    else:
        assert "www-authenticate" not in response.headers
    return body


def _one_event(env: Env, reason: SecurityEventReason) -> SecurityEventRecord:
    (event,) = env.events()
    assert event.reason is reason
    # No rejection reached a tenant's audit (only the fixtures' own lifecycle rows are there).
    assert not [
        a
        for a in env.store.state.audit
        if a.action in (AuditAction.AUTH_REJECTED, AuditAction.ACCESS_DENIED)
    ]
    assert env.counter.count(reason) == 1.0
    assert env.counter.total() == 1.0
    return event


def _credential_id(credential: str) -> uuid.UUID:
    return uuid.UUID(credential[4:40])


# ---- success --------------------------------------------------------------------------------


def test_a_valid_credential_reads_its_own_identity_and_records_its_use(env: Env) -> None:
    credential = env.issue(scopes=("purchase:create", "purchase:read"))
    credential_id = _credential_id(credential)

    response = env.client.get(ME, headers=_bearer(credential))

    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    stored = env.store.state.credentials[credential_id]
    agent = env.store.state.agents[stored.agent_id]
    assert body == {
        "agent_id": str(agent.id),
        "tenant_id": str(env.tenant.tenant_id),
        "name": agent.name,
        "status": "ACTIVE",
        "credential": {
            "credential_id": str(credential_id),
            "scopes": ["purchase:create", "purchase:read"],
            "expires_at": stored.expires_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        },
    }
    assert stored.last_used_at == START
    assert env.events() == []
    assert len(env.store.state.audit) == 1  # agent.created only
    assert env.counter.total() == 0.0


def test_the_bearer_scheme_is_case_insensitive(env: Env) -> None:
    credential = env.issue()
    response = env.client.get(ME, headers={"Authorization": f"bEARER {credential}"})
    assert response.status_code == 200, response.text


# ---- R1 / R2: header problems, recorded without any read ----------------------------------


def test_r1_no_authorization_header(env: Env) -> None:
    response = env.client.get(ME, headers={"X-Correlation-ID": "req-r1"})

    _assert_problem(response, 401, "unauthenticated")
    event = _one_event(env, SecurityEventReason.MISSING_AUTHORIZATION)
    assert event.principal_type is None
    assert event.credential_id is None
    assert (event.request_method, event.request_path) == ("GET", ME)
    assert event.client_address is None  # Starlette's "testclient" peer is not an IP
    assert event.correlation_id == "req-r1"


@pytest.mark.parametrize(
    "headers",
    [
        [(b"authorization", b"Basic dXNlcjpwYXNz")],
        [(b"authorization", b"Bearer")],
        [(b"authorization", b"Bearer ")],
        [(b"authorization", b"Bearer a b")],
        [(b"authorization", b"Bearer\tabc")],
        [(b"authorization", b"Bearer abc\xff")],
        [(b"authorization", b"Bearer " + b"a" * 8186)],
        [(b"authorization", b"Bearer agp_x"), (b"authorization", b"Bearer agp_y")],
        [(b"authorization", b"")],
    ],
    ids=[
        "basic",
        "no-token",
        "empty-token",
        "space-in-token",
        "tab-separator",
        "non-ascii",
        "over-8192-bytes",
        "two-headers",
        "empty",
    ],
)
def test_r2_malformed_authorization(env: Env, headers: list[tuple[bytes, bytes]]) -> None:
    response = env.client.get(ME, headers=headers)

    _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.MALFORMED_AUTHORIZATION)
    assert event.principal_type is None
    assert event.credential_id is None


def test_r2_a_second_header_cannot_hide_behind_a_valid_first_one(env: Env) -> None:
    credential = env.issue().encode()
    headers = [(b"authorization", b"Bearer " + credential), (b"authorization", b"Bearer x")]

    response = env.client.get(ME, headers=headers)

    _assert_problem(response, 401, "invalid_credential")
    _one_event(env, SecurityEventReason.MALFORMED_AUTHORIZATION)


def test_a_value_of_exactly_8192_bytes_is_not_r2(env: Env) -> None:
    value = b"Bearer agp_" + b"a" * (8192 - len(b"Bearer agp_"))
    assert len(value) == 8192

    response = env.client.get(ME, headers=[(b"authorization", value)])

    _assert_problem(response, 401, "invalid_credential")
    _one_event(env, SecurityEventReason.MALFORMED_CREDENTIAL)


# ---- R3-R5 and secret_unverifiable: no proven possession -> security event ----------------


def test_r3_malformed_agent_credential(env: Env) -> None:
    response = env.client.get(ME, headers=_bearer("agp_not-a-credential"))

    _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.MALFORMED_CREDENTIAL)
    assert event.principal_type is ActorType.AGENT
    assert event.credential_id is None


def test_r4_unknown_credential_records_only_its_prefix(env: Env) -> None:
    credential_id = uuid.uuid4()
    secret = "U" * 20 + "_unknown-secret-" + "V" * 7
    presented = format_agent_credential(credential_id, Secret(secret)).reveal()
    assert isinstance(presented, str)

    response = env.client.get(ME, headers=_bearer(presented))

    body = _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.UNKNOWN_CREDENTIAL)
    assert event.principal_type is ActorType.AGENT
    assert event.credential_id == credential_id
    assert secret not in repr(event) + str(body)


def test_r5_wrong_secret_for_a_known_credential(env: Env) -> None:
    credential = env.issue()
    credential_id = _credential_id(credential)
    wrong = format_agent_credential(credential_id, Secret("W" * 43)).reveal()
    assert isinstance(wrong, str)

    response = env.client.get(ME, headers=_bearer(wrong))

    _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.SECRET_MISMATCH)
    assert event.principal_type is ActorType.AGENT
    assert event.credential_id == credential_id
    assert env.store.state.credentials[credential_id].last_used_at is None


def test_a_revoked_credential_under_an_unloaded_pepper_is_secret_unverifiable() -> None:
    store = IdentityStore()
    issuer = _build(keyring=PepperKeyring("k0", KEY_0, {}), store=store)
    credential = issuer.issue()
    agent_id = store.state.credentials[_credential_id(credential)].agent_id
    issuer.revoke(issuer.tenant, agent_id)
    env = _build(keyring=PepperKeyring("k1", KEY_1, {}), store=store)

    response = env.client.get(ME, headers=_bearer(credential))

    _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.SECRET_UNVERIFIABLE)
    assert event.credential_id == _credential_id(credential)
    assert event.principal_type is ActorType.AGENT


# ---- R6-R8: possession proven -> auth.rejected in the credential's tenant -----------------


def _one_auth_rejected(env: Env, credential: str, reason: str) -> None:
    credential_id = _credential_id(credential)
    rejected = [a for a in env.store.state.audit if a.action is AuditAction.AUTH_REJECTED]
    assert len(rejected) == 1
    (record,) = rejected
    stored = env.store.state.credentials[credential_id]
    assert record.tenant_id == env.tenant.tenant_id
    assert record.actor == Actor.agent(stored.agent_id)
    assert record.resource_type is ResourceType.AGENT_CREDENTIAL
    assert record.resource_id == credential_id
    assert dict(record.metadata) == {"reason": reason}
    assert env.events() == []
    assert env.counter.total() == 0.0


def test_r6_expired_credential(env: Env) -> None:
    credential = env.issue(days=1)
    env.clock.current = START + timedelta(days=1)

    response = env.client.get(ME, headers=_bearer(credential))

    _assert_problem(response, 401, "credential_expired")
    _one_auth_rejected(env, credential, "credential_expired")


def test_r7_credential_rotated_out(env: Env) -> None:
    credential = env.issue()
    credential_id = _credential_id(credential)
    agent_id = env.store.state.credentials[credential_id].agent_id
    env.rotate(env.tenant, agent_id, replaces_credential_id=credential_id)

    response = env.client.get(ME, headers=_bearer(credential))

    _assert_problem(response, 401, "credential_revoked")
    _one_auth_rejected(env, credential, "credential_rotated")


def test_r8_agent_revoked(env: Env) -> None:
    credential = env.issue()
    agent_id = env.store.state.credentials[_credential_id(credential)].agent_id
    env.revoke(env.tenant, agent_id)

    response = env.client.get(ME, headers=_bearer(credential))

    _assert_problem(response, 401, "credential_revoked")
    _one_auth_rejected(env, credential, "agent_revoked")


# ---- R11: verification cannot complete -> 503, nothing recorded ---------------------------


class _UnavailableStore:
    def __call__(self) -> UnitOfWork:
        raise ConnectionError("database unavailable")


def test_r11_database_unavailable_fails_closed_with_503(caplog: pytest.LogCaptureFixture) -> None:
    env = _build(uow_factory=_UnavailableStore())
    presented = format_agent_credential(uuid.uuid4(), Secret("A" * 43)).reveal()
    assert isinstance(presented, str)

    response = env.client.get(ME, headers=_bearer(presented))

    _assert_problem(response, 503, "authentication_unavailable")
    assert env.events() == [] and env.store.state.audit == []
    assert env.counter.total() == 0.0
    assert any(
        r.levelname == "ERROR" and r.getMessage() == "authentication.unavailable"
        for r in caplog.records
    )


def test_r11_an_active_credential_whose_pepper_is_not_loaded_is_503() -> None:
    store = IdentityStore()
    credential = _build(keyring=PepperKeyring("k0", KEY_0, {}), store=store).issue()
    env = _build(keyring=PepperKeyring("k1", KEY_1, {}), store=store)

    response = env.client.get(ME, headers=_bearer(credential))

    _assert_problem(response, 503, "authentication_unavailable")
    assert env.events() == []
    assert len(env.store.state.audit) == 1  # agent.created only


def test_r11_a_bearer_value_for_the_human_verifier_is_503_without_key_material(env: Env) -> None:
    response = env.client.get(ME, headers=_bearer("eyJhbGciOiJFUzI1NiJ9.e30.c2ln"))

    _assert_problem(response, 503, "authentication_unavailable")
    assert env.events() == []


def test_an_app_built_without_identity_wiring_fails_closed() -> None:
    app = create_app(
        Settings(environment="test"), readiness_checks=[ReadinessCheck("postgres", _reachable)]
    )
    with TestClient(app) as client:
        response = client.get(ME, headers=_bearer("agp_x"))
    _assert_problem(response, 503, "authentication_unavailable")


def test_r1_is_still_401_and_counted_when_its_event_cannot_be_written(
    caplog: pytest.LogCaptureFixture,
) -> None:
    env = _build(uow_factory=_UnavailableStore())

    response = env.client.get(ME)

    _assert_problem(response, 401, "unauthenticated")
    assert env.counter.count(SecurityEventReason.MISSING_AUTHORIZATION) == 1.0
    assert any(r.getMessage() == "security_event.not_recorded" for r in caplog.records)


def test_r3_is_still_401_and_counted_when_its_event_cannot_be_written() -> None:
    env = _build(uow_factory=_UnavailableStore())

    response = env.client.get(ME, headers=_bearer("agp_short"))

    _assert_problem(response, 401, "invalid_credential")
    assert env.counter.count(SecurityEventReason.MALFORMED_CREDENTIAL) == 1.0


# ---- R16: scope -----------------------------------------------------------------------------


def test_r16_missing_scope_is_403_and_audited_in_the_agents_tenant(env: Env) -> None:
    credential = env.issue(scopes=("purchase:create",))
    stored = env.store.state.credentials[_credential_id(credential)]

    response = env.client.get(SCOPED, headers=_bearer(credential))

    body = _assert_problem(response, 403, "insufficient_scope")
    assert body["required_scopes"] == ["purchase:read"]
    denied = [a for a in env.store.state.audit if a.action is AuditAction.ACCESS_DENIED]
    (record,) = denied
    assert record.tenant_id == env.tenant.tenant_id
    assert record.actor == Actor.agent(stored.agent_id)
    assert record.resource_type is None and record.resource_id is None
    assert record.correlation_id == response.headers["x-correlation-id"]
    assert dict(record.metadata) == {
        "reason": "insufficient_scope",
        "required": ["purchase:read"],
        "method": "GET",
        "path": SCOPED,
    }
    assert env.events() == []


def test_r16_holding_the_scope_passes(env: Env) -> None:
    credential = env.issue(scopes=("purchase:read",))

    response = env.client.get(SCOPED, headers=_bearer(credential))

    assert response.status_code == 200, response.text
    assert not [a for a in env.store.state.audit if a.action is AuditAction.ACCESS_DENIED]


class _FailingAudit:
    def add(self, record: object) -> None:
        raise ConnectionError("database unavailable")


def test_r16_is_still_403_when_its_audit_row_cannot_be_written(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = IdentityStore()

    def audit_fails() -> Any:
        uow = store.factory()
        uow.audit_events = _FailingAudit()  # type: ignore[assignment]
        return uow

    env = _build(store=store, uow_factory=audit_fails)
    credential = env.issue(scopes=("purchase:create",))

    response = env.client.get(SCOPED, headers=_bearer(credential))

    _assert_problem(response, 403, "insufficient_scope")
    assert not [a for a in store.state.audit if a.action is AuditAction.ACCESS_DENIED]
    assert any(r.getMessage() == "audit.not_recorded" for r in caplog.records)


def test_r16_runs_after_authentication(env: Env) -> None:
    response = env.client.get(SCOPED)

    _assert_problem(response, 401, "unauthenticated")
    _one_event(env, SecurityEventReason.MISSING_AUTHORIZATION)


def test_require_scopes_needs_a_scope() -> None:
    with pytest.raises(ValueError, match="scope"):
        AgentAuthentication(None).require_scopes()


# ---- QA-M1-18-5: request data never stops the row or the count ---------------------------


@pytest.mark.parametrize(
    ("raw_segment", "stored_segment"),
    [
        ("a%3Fb", "a%3Fb"),
        ("a%00b", "a%00b"),
        # A ':path' segment matches '.*', which stops at a newline; a {name} segment
        # ('[^/]+') would accept %0A too, and the unit tests of the normaliser cover it.
        ("a%09%7F%1Bb", "a%09%7F%1Bb"),
        ("a%23b%25", "a%23b%25"),
        ("caf%C3%A9", "caf%C3%A9"),
        ("%FF", "%EF%BF%BD"),
    ],
)
def test_a_decoded_query_or_control_character_is_recorded_and_counted(
    env: Env, raw_segment: str, stored_segment: str
) -> None:
    response = env.client.get(THINGS + raw_segment)

    _assert_problem(response, 401, "unauthenticated")
    event = _one_event(env, SecurityEventReason.MISSING_AUTHORIZATION)
    assert event.request_path == THINGS + stored_segment


def test_a_path_over_2048_characters_is_recorded_cut_and_counted(env: Env) -> None:
    response = env.client.get(THINGS + "a" * 3000, headers=_bearer("agp_bad"))

    _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.MALFORMED_CREDENTIAL)
    assert event.request_path is not None
    assert len(event.request_path) == 2048
    assert event.request_path.startswith(THINGS + "aaa")


def test_r4_on_a_path_with_a_decoded_query_is_recorded_not_503(env: Env) -> None:
    presented = format_agent_credential(uuid.uuid4(), Secret("B" * 43)).reveal()
    assert isinstance(presented, str)

    response = env.client.get(THINGS + "x%3Ftoken%3D1", headers=_bearer(presented))

    _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.UNKNOWN_CREDENTIAL)
    assert event.request_path == THINGS + "x%3Ftoken=1"


@pytest.mark.parametrize(
    ("raw_segment", "stored_segment"),
    [
        ("{credential}", "[REDACTED]"),
        ("x%3Faccess_token%3D{credential}", "x%3Faccess_token=[REDACTED]"),
        ("x%3Faccess_token%3D{upper}", "x%3Faccess_token=[REDACTED]"),
        # A ':path' segment stops at a decoded newline, so the escape-straddling case
        # (%0Agp_) is covered by the normaliser's unit tests.
        ("x%25{credential}", "x%25[REDACTED]"),
    ],
)
def test_a_credential_in_the_path_is_stored_redacted(
    env: Env, raw_segment: str, stored_segment: str
) -> None:
    """ADR-072, QA-M1-05-1: the presented credential is in the header; the one in the path
    never reaches the row, whatever its case."""
    presented = format_agent_credential(uuid.uuid4(), Secret("D" * 43)).reveal()
    in_path = format_agent_credential(uuid.uuid4(), Secret("E" * 43)).reveal()
    assert isinstance(presented, str) and isinstance(in_path, str)
    target = THINGS + raw_segment.format(credential=in_path, upper=in_path.upper())

    response = env.client.get(target, headers=_bearer(presented))

    _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.UNKNOWN_CREDENTIAL)
    assert event.request_path == THINGS + stored_segment
    assert "e" * 43 not in str(event).lower()


# ---- ADR-068 / ADR-069: client address and correlation ID --------------------------------


@pytest.mark.parametrize(
    ("peer", "stored"),
    [
        (("203.0.113.7", 50000), "203.0.113.7"),
        (("fe80::1%eth0", 50000), "fe80::1"),
        (("unix-socket", 0), None),
    ],
)
def test_the_client_address_is_the_socket_peer_only(
    peer: tuple[str, int], stored: str | None
) -> None:
    env = _build(client_address=peer)

    env.client.get(ME, headers={"X-Forwarded-For": "198.51.100.9", "X-Real-IP": "198.51.100.9"})

    event = _one_event(env, SecurityEventReason.MISSING_AUTHORIZATION)
    assert event.client_address == stored


def test_a_credential_sent_as_the_correlation_id_is_replaced_before_it_is_stored(
    env: Env,
) -> None:
    presented = format_agent_credential(uuid.uuid4(), Secret("C" * 43)).reveal()
    assert isinstance(presented, str)

    response = env.client.get(
        ME, headers={"X-Correlation-ID": presented, "Authorization": "Basic x"}
    )

    body = _assert_problem(response, 401, "invalid_credential")
    event = _one_event(env, SecurityEventReason.MALFORMED_AUTHORIZATION)
    uuid.UUID(event.correlation_id)
    assert event.correlation_id == body["correlation_id"]
    assert "C" * 43 not in response.text + str(response.headers)


# ---- order of checks (API_SPEC §1.6) ------------------------------------------------------


def test_route_and_method_are_checked_before_authentication(env: Env) -> None:
    assert env.client.post(ME).status_code == 405
    assert env.client.get("/v1/agents/me/extra").status_code == 404
    assert env.events() == []


# ---- recording is not optional once configured (M1-05 QA observation 7) ------------------


@pytest.mark.parametrize("known", [False, True], ids=["malformed", "unknown"])
def test_an_authenticator_that_records_cannot_be_called_without_the_request(
    known: bool,
) -> None:
    """Built with ``AuthenticationRejections``, ``AuthenticateAgent`` must be given the
    request: a call without it would decide and silently skip the record API_SPEC §3.5
    requires. It refuses before it reads, counts, or writes anything."""
    store = IdentityStore()
    clock = FakeClock()
    counter = RecordingCounter()
    rejections = AuthenticationRejections(
        store.factory, clock, UuidV7Generator(), counter, counter.record_failures
    )
    authenticate = AuthenticateAgent(
        store.factory, clock, PepperKeyring("k1", KEY_1, {}), rejections
    )
    value = format_agent_credential(uuid.uuid4(), Secret("F" * 43)) if known else Secret("agp_x")

    with pytest.raises(ValueError, match="origin"):
        authenticate(value)

    assert store.state.security_events == []
    assert counter.total() == 0


def test_an_authenticator_without_recording_refuses_a_request_to_record() -> None:
    store = IdentityStore()
    clock = FakeClock()
    authenticate = AuthenticateAgent(store.factory, clock, PepperKeyring("k1", KEY_1, {}))
    origin = RequestOrigin("GET", ME, ME, None, "req-1")

    with pytest.raises(ValueError, match="AuthenticationRejections"):
        authenticate(Secret("agp_x"), origin)
