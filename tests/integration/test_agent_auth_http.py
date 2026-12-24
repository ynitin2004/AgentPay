"""Agent authentication through the HTTP app against the migrated schema, as ``agentpay_app``
(M1-05; API_SPEC §3.5, §6.10; DATA_MODEL §9.6, §9.8, §11).

The app is wired exactly as ``apps.api.main.build_app`` wires it (``agent_auth_services`` with
the SQL Unit of Work); only the pepper and the metrics registry are per test. Each rejection
reason is checked by its HTTP answer and by the row PostgreSQL holds afterwards, found by the
request's correlation ID. Two routes exist only in this test application (ADR-059 (6)).

No ``from __future__ import annotations``: the test routes are closures whose ``Depends``
FastAPI reads at definition time.
"""

import socket
import uuid
from collections.abc import Iterator
from typing import Annotated, Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from agentpay.application.context import AdminContext
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.records import Actor, SecurityEventReason
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import format_agent_credential
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.scopes import Scope
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.observability.metrics import SECURITY_EVENTS_METRIC, SecurityEventMetrics
from apps.api.app import agent_auth_services, authentication_metrics, create_app
from apps.api.auth import AgentAuthentication

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

KEY = Secret(b"integration-pepper-agent-auth-http-not-secret")
ME = "/v1/agents/me"
SCOPED = "/v1/test-only/purchase-reader"
THINGS = "/v1/test-only/things/"
# 43 base64url characters, distinctive so a search of every row cannot miss it.
MARKER_SECRET = "HTsecretHT" + "m" * 23 + "HTsecretHT"


async def _reachable() -> None:
    return None


def _app(postgres: PostgresInstance, engine: sa.Engine) -> tuple[FastAPI, SecurityEventMetrics]:
    metrics = authentication_metrics()
    counter = metrics.security_events
    services = agent_auth_services(
        sql_unit_of_work_factory(engine),
        PepperKeyring("k1", KEY, {}),
        counter,
        unavailable=metrics.authentication_unavailable,
        record_failures=metrics.rejection_record_failures,
        human_verifier=human_token_verifier_from_settings(postgres.settings(), SystemClock()),
    )
    app = create_app(
        postgres.settings(),
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=services,
    )
    auth = AgentAuthentication(services)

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

    return app, counter


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def uow(engine: sa.Engine) -> UnitOfWorkFactory:
    return sql_unit_of_work_factory(engine)


@pytest.fixture
def api(postgres: PostgresInstance, engine: sa.Engine) -> Iterator[tuple[TestClient, Any]]:
    app, counter = _app(postgres, engine)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client, counter


def _count(counter: SecurityEventMetrics, reason: SecurityEventReason) -> float:
    value = counter.registry.get_sample_value(
        f"{SECURITY_EVENTS_METRIC}_total", {"reason": reason.value}
    )
    assert value is not None
    return value


def _tenant(app: psycopg.Connection) -> AdminContext:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"tenant-{tenant_id}"),
    )
    return AdminContext(tenant_id, Actor.human(uuid.uuid4()), "it-agent-auth-admin")


def _issue(uow: UnitOfWorkFactory, ctx: AdminContext, scopes: list[str]) -> tuple[str, Any]:
    issued = RegisterAgent(
        uow, SystemClock(), UuidV7Generator(), TokenSecretGenerator(), PepperKeyring("k1", KEY, {})
    )(ctx, name=f"agent-{uuid.uuid4().hex[:8]}", scopes=scopes, credential_expires_in_days=90)
    text = issued.credential.reveal()
    assert isinstance(text, str)
    return text, issued.agent


def _cid() -> str:
    return f"it-auth-{uuid.uuid4().hex}"


def _bearer(value: str, correlation_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}", "X-Correlation-ID": correlation_id}


def _rows(app: psycopg.Connection, table: str, correlation_id: str) -> list[dict[str, Any]]:
    assert table in ("security_events", "audit_events")
    with app.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            f"SELECT * FROM agentpay.{table} WHERE correlation_id = %s",  # noqa: S608 - fixed names
            (correlation_id,),
        ).fetchall()


def _problem(response: Any, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["code"] == code
    if status == 401:
        assert response.headers["www-authenticate"] == 'Bearer realm="agentpay"'


def _one_security_event(
    app: psycopg.Connection, correlation_id: str, reason: SecurityEventReason
) -> dict[str, Any]:
    (row,) = _rows(app, "security_events", correlation_id)
    assert row["reason"] == reason.value
    assert _rows(app, "audit_events", correlation_id) == []
    return row


def _one_auth_rejected(
    app: psycopg.Connection, correlation_id: str, agent: Any, reason: str
) -> None:
    (row,) = _rows(app, "audit_events", correlation_id)
    assert row["action"] == "auth.rejected"
    assert row["tenant_id"] == agent.tenant_id
    assert (row["actor_type"], row["actor_id"]) == ("agent", agent.agent_id)
    assert (row["resource_type"], row["resource_id"]) == (
        "agent_credential",
        agent.credential.credential_id,
    )
    assert row["metadata"] == {"reason": reason}
    assert _rows(app, "security_events", correlation_id) == []


def test_a_valid_credential_reads_me_and_stamps_last_used(
    api: tuple[TestClient, Any], uow: UnitOfWorkFactory, app: psycopg.Connection
) -> None:
    client, counter = api
    credential, agent = _issue(uow, _tenant(app), ["purchase:read", "purchase:create"])
    cid = _cid()

    response = client.get(ME, headers=_bearer(credential, cid))

    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["agent_id"] == str(agent.agent_id)
    assert body["tenant_id"] == str(agent.tenant_id)
    assert body["credential"]["credential_id"] == str(agent.credential.credential_id)
    assert body["credential"]["scopes"] == ["purchase:create", "purchase:read"]
    assert "last_used_at" not in body["credential"] and "secret" not in body["credential"]
    row = app.execute(
        "SELECT last_used_at FROM agentpay.agent_credentials WHERE id = %s",
        (agent.credential.credential_id,),
    ).fetchone()
    assert row is not None and row[0] is not None
    assert _rows(app, "security_events", cid) == _rows(app, "audit_events", cid) == []
    assert sum(_count(counter, r) for r in SecurityEventReason) == 0.0


def test_r1_missing_header_is_stored_and_counted(
    api: tuple[TestClient, Any], app: psycopg.Connection
) -> None:
    client, counter = api
    cid = _cid()

    _problem(client.get(ME, headers={"X-Correlation-ID": cid}), 401, "unauthenticated")

    row = _one_security_event(app, cid, SecurityEventReason.MISSING_AUTHORIZATION)
    assert row["principal_type"] is None
    assert (row["request_method"], row["request_path"]) == ("GET", ME)
    assert row["client_address"] is None
    assert _count(counter, SecurityEventReason.MISSING_AUTHORIZATION) == 1.0


def test_r2_two_headers(api: tuple[TestClient, Any], app: psycopg.Connection) -> None:
    client, _ = api
    cid = _cid()
    headers = [
        (b"authorization", b"Bearer agp_a"),
        (b"authorization", b"Bearer agp_b"),
        (b"x-correlation-id", cid.encode()),
    ]

    _problem(client.get(ME, headers=headers), 401, "invalid_credential")

    _one_security_event(app, cid, SecurityEventReason.MALFORMED_AUTHORIZATION)


def test_r3_malformed_credential(api: tuple[TestClient, Any], app: psycopg.Connection) -> None:
    client, _ = api
    cid = _cid()

    _problem(client.get(ME, headers=_bearer("agp_nope", cid)), 401, "invalid_credential")

    row = _one_security_event(app, cid, SecurityEventReason.MALFORMED_CREDENTIAL)
    assert row["principal_type"] == "agent"
    assert row["credential_id"] is None


def test_r4_unknown_credential_stores_its_prefix_and_no_secret(
    api: tuple[TestClient, Any], app: psycopg.Connection
) -> None:
    client, counter = api
    credential_id = uuid.uuid4()
    presented = format_agent_credential(credential_id, Secret(MARKER_SECRET)).reveal()
    assert isinstance(presented, str)
    cid = _cid()

    _problem(client.get(ME, headers=_bearer(presented, cid)), 401, "invalid_credential")

    row = _one_security_event(app, cid, SecurityEventReason.UNKNOWN_CREDENTIAL)
    assert row["credential_id"] == credential_id
    assert row["principal_type"] == "agent"
    assert MARKER_SECRET not in str(row)
    assert _count(counter, SecurityEventReason.UNKNOWN_CREDENTIAL) == 1.0


def test_r5_wrong_secret(
    api: tuple[TestClient, Any], uow: UnitOfWorkFactory, app: psycopg.Connection
) -> None:
    client, _ = api
    _, agent = _issue(uow, _tenant(app), ["purchase:read"])
    wrong = format_agent_credential(agent.credential.credential_id, Secret(MARKER_SECRET))
    wrong_text = wrong.reveal()
    assert isinstance(wrong_text, str)
    cid = _cid()

    _problem(client.get(ME, headers=_bearer(wrong_text, cid)), 401, "invalid_credential")

    row = _one_security_event(app, cid, SecurityEventReason.SECRET_MISMATCH)
    assert row["credential_id"] == agent.credential.credential_id


def test_r6_expired(
    api: tuple[TestClient, Any],
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
) -> None:
    client, _ = api
    credential, agent = _issue(uow, _tenant(app), ["purchase:read"])
    migrator.execute(
        "UPDATE agentpay.agent_credentials SET created_at = now() - interval '3 days',"
        " expires_at = now() - interval '1 day' WHERE id = %s",
        (agent.credential.credential_id,),
    )
    cid = _cid()

    _problem(client.get(ME, headers=_bearer(credential, cid)), 401, "credential_expired")

    _one_auth_rejected(app, cid, agent, "credential_expired")


def test_r7_rotated(
    api: tuple[TestClient, Any], uow: UnitOfWorkFactory, app: psycopg.Connection
) -> None:
    client, _ = api
    ctx = _tenant(app)
    credential, agent = _issue(uow, ctx, ["purchase:read"])
    RotateCredential(
        uow, SystemClock(), UuidV7Generator(), TokenSecretGenerator(), PepperKeyring("k1", KEY, {})
    )(ctx, agent.agent_id, replaces_credential_id=agent.credential.credential_id)
    cid = _cid()

    _problem(client.get(ME, headers=_bearer(credential, cid)), 401, "credential_revoked")

    _one_auth_rejected(app, cid, agent, "credential_rotated")


def test_r8_agent_revoked(
    api: tuple[TestClient, Any], uow: UnitOfWorkFactory, app: psycopg.Connection
) -> None:
    client, _ = api
    ctx = _tenant(app)
    credential, agent = _issue(uow, ctx, ["purchase:read"])
    RevokeAgent(uow, SystemClock(), UuidV7Generator())(ctx, agent.agent_id)
    cid = _cid()

    _problem(client.get(ME, headers=_bearer(credential, cid)), 401, "credential_revoked")

    _one_auth_rejected(app, cid, agent, "agent_revoked")


def test_r16_missing_scope(
    api: tuple[TestClient, Any], uow: UnitOfWorkFactory, app: psycopg.Connection
) -> None:
    client, _ = api
    credential, agent = _issue(uow, _tenant(app), ["purchase:create"])
    cid = _cid()

    response = client.get(SCOPED, headers=_bearer(credential, cid))

    _problem(response, 403, "insufficient_scope")
    assert response.json()["required_scopes"] == ["purchase:read"]
    (row,) = _rows(app, "audit_events", cid)
    assert row["action"] == "access.denied"
    assert row["tenant_id"] == agent.tenant_id
    assert (row["actor_type"], row["actor_id"]) == ("agent", agent.agent_id)
    assert row["metadata"] == {
        "reason": "insufficient_scope",
        "required": ["purchase:read"],
        "method": "GET",
        "path": SCOPED,
    }


@pytest.mark.parametrize(
    ("segment", "stored"),
    [("a%3Fb", "a%3Fb"), ("a%00b", "a%00b"), ("a%7F%1Bb", "a%7F%1Bb"), ("x" * 3000, None)],
    ids=["query", "nul", "controls", "over-2048"],
)
def test_a_hostile_path_is_stored_and_counted_not_500(
    api: tuple[TestClient, Any], app: psycopg.Connection, segment: str, stored: str | None
) -> None:
    """QA-M1-18-5 against the real column checks."""
    client, counter = api
    presented = format_agent_credential(uuid.uuid4(), Secret(MARKER_SECRET)).reveal()
    assert isinstance(presented, str)
    cid = _cid()

    response = client.get(THINGS + segment, headers=_bearer(presented, cid))

    _problem(response, 401, "invalid_credential")
    row = _one_security_event(app, cid, SecurityEventReason.UNKNOWN_CREDENTIAL)
    if stored is None:
        assert len(row["request_path"]) == 2048
    else:
        assert row["request_path"] == THINGS + stored
    assert _count(counter, SecurityEventReason.UNKNOWN_CREDENTIAL) == 1.0


def test_a_credential_in_the_correlation_header_never_reaches_a_row(
    api: tuple[TestClient, Any], app: psycopg.Connection
) -> None:
    client, _ = api
    presented = format_agent_credential(uuid.uuid4(), Secret(MARKER_SECRET)).reveal()
    assert isinstance(presented, str)

    response = client.get(ME, headers={"X-Correlation-ID": presented})

    _problem(response, 401, "unauthenticated")
    replaced = response.headers["x-correlation-id"]
    uuid.UUID(replaced)
    _one_security_event(app, replaced, SecurityEventReason.MISSING_AUTHORIZATION)
    count = app.execute(
        "SELECT count(*) FROM agentpay.security_events WHERE correlation_id ILIKE %s",
        ("%agp\\_%",),
    ).fetchone()
    assert count == (0,)


@pytest.mark.parametrize("prefix", ["grt_", "GRT_"])
def test_a_grant_token_in_the_correlation_header_is_replaced(
    api: tuple[TestClient, Any], app: psycopg.Connection, prefix: str
) -> None:
    """ADR-120: as ADR-069 for ``agp_``."""
    client, _ = api

    response = client.get(ME, headers={"X-Correlation-ID": prefix + MARKER_SECRET})

    _problem(response, 401, "unauthenticated")
    replaced = response.headers["x-correlation-id"]
    uuid.UUID(replaced)
    assert MARKER_SECRET not in response.text
    _one_security_event(app, replaced, SecurityEventReason.MISSING_AUTHORIZATION)
    count = app.execute(
        "SELECT count(*) FROM agentpay.security_events WHERE correlation_id LIKE %s",
        (f"%{MARKER_SECRET}%",),
    ).fetchone()
    assert count == (0,)


@pytest.mark.parametrize(
    ("segment", "stored"),
    [
        ("grt_" + MARKER_SECRET, "[REDACTED]"),
        ("a/GRT_" + MARKER_SECRET + "/b", "a/[REDACTED]/b"),
        ("x%00grt_" + MARKER_SECRET, "x%00[REDACTED]"),
    ],
    ids=["whole-segment", "upper-inner", "after-escape"],
)
def test_a_grant_token_in_the_path_is_stored_redacted(
    api: tuple[TestClient, Any], app: psycopg.Connection, segment: str, stored: str
) -> None:
    """ADR-120: ``security_events.request_path`` redacts ``grt_`` runs as ADR-072 does."""
    client, _ = api
    cid = _cid()

    response = client.get(THINGS + segment, headers={"X-Correlation-ID": cid})

    _problem(response, 401, "unauthenticated")
    row = _one_security_event(app, cid, SecurityEventReason.MISSING_AUTHORIZATION)
    assert row["request_path"] == THINGS + stored
    assert MARKER_SECRET not in str(row)


def _closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_r11_database_unreachable_is_503_and_r1_is_still_401(postgres: PostgresInstance) -> None:
    """F-33: an unreachable PostgreSQL fails agent authentication closed; R1 needs no read and
    stays 401, counted though its row cannot be written."""
    engine = create_app_engine(
        postgres.settings({"postgres_host": "127.0.0.1", "postgres_port": _closed_port()})
    )
    try:
        app, counter = _app(postgres, engine)
        presented = format_agent_credential(uuid.uuid4(), Secret(MARKER_SECRET)).reveal()
        assert isinstance(presented, str)
        with TestClient(app, raise_server_exceptions=False) as client:
            unavailable = client.get(ME, headers=_bearer(presented, _cid()))
            missing = client.get(ME)
        _problem(unavailable, 503, "authentication_unavailable")
        assert "www-authenticate" not in unavailable.headers
        assert MARKER_SECRET not in unavailable.text
        _problem(missing, 401, "unauthenticated")
        assert _count(counter, SecurityEventReason.MISSING_AUTHORIZATION) == 1.0
    finally:
        engine.dispose()
