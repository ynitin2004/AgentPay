"""``scripts/dev_token_service.py`` against real PostgreSQL (M7-03b; ADR-164 (7), ADR-166).

The service runs in-process on a loopback socket, reading people as ``agentpay_token_service``
with the per-session password the harness gives the bootstrap. Checks: ``GET /people`` for the
configured issuer only, ``POST /tokens`` for seeded and unknown subjects, a minted token resolved
by the API's own human authentication (tenant and roles read from PostgreSQL, none from the
token), a seeded person with no membership refused every role, start-up exit codes against the
real database, and ``docker compose config`` with and without the ``local`` profile.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import subprocess
import sys
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.domain.secret import Secret
from agentpay.identity.human_access import HumanAuthority, check_human_authority
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import Es256TokenVerifier

from .conftest import DATABASE, REPO_ROOT, PostgresInstance

pytestmark = pytest.mark.integration

SCRIPT = REPO_ROOT / "scripts" / "dev_token_service.py"
AUDIENCE = "agentpay-api"
OTHER_ISSUER = "https://other-issuer.agentpay.test"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("dev_token_service_it", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("dev_token_service_it", module)
    spec.loader.exec_module(module)
    return module


tokens_module = _load()


class _SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


@pytest.fixture
def issuer() -> str:
    # One issuer per test: the session database is shared.
    return f"agentpay-local-dev-{uuid.uuid4().hex[:10]}"


def _env(postgres: PostgresInstance, issuer: str, **overrides: str) -> dict[str, str]:
    values = {
        "AGENTPAY_ENVIRONMENT": "local",
        "AGENTPAY_HUMAN_JWT_ISSUER": issuer,
        "AGENTPAY_HUMAN_JWT_AUDIENCE": AUDIENCE,
        "AGENTPAY_POSTGRES_HOST": postgres.host,
        "AGENTPAY_POSTGRES_PORT": str(postgres.port),
        "AGENTPAY_POSTGRES_DB": DATABASE,
        "AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD": postgres.token_service_password,
    }
    values.update(overrides)
    return values


def _tenant(app: psycopg.Connection, name: str) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, name),
    )
    return tenant_id


def _person(
    app: psycopg.Connection,
    issuer: str,
    subject: str,
    *,
    tenant: uuid.UUID | None = None,
    tenant_admin: bool = False,
    approver: bool = False,
    platform_admin: bool = False,
) -> None:
    principal = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.human_principals"
        " (id, issuer, subject, platform_admin, created_at, updated_at)"
        " VALUES (%s, %s, %s, %s, now(), now())",
        (principal, issuer, subject, platform_admin),
    )
    if tenant is not None:
        app.execute(
            "INSERT INTO agentpay.tenant_memberships"
            " (id, tenant_id, human_principal_id, tenant_admin, approver, created_at, updated_at)"
            " VALUES (%s, %s, %s, %s, %s, now(), now())",
            (uuid.uuid4(), tenant, principal, tenant_admin, approver),
        )


class _Running:
    def __init__(self, env: dict[str, str], key: ec.EllipticCurvePrivateKey) -> None:
        config = tokens_module.load_config(env)
        server = tokens_module.build_server(
            tokens_module.Service(config, key, tokens_module.PostgresDirectory(config)),
            ("127.0.0.1", 0),
        )
        self.port = server.server_address[1]
        self.host = f"127.0.0.1:{self.port}"
        allowed = {"allowed_hosts": frozenset({self.host})}
        server.RequestHandlerClass = tokens_module.make_handler(
            tokens_module.Service(
                config.__class__(**{**config.__dict__, **allowed}),
                key,
                tokens_module.PostgresDirectory(config),
            )
        )
        self.server = server
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def request(
        self, method: str, path: str, body: bytes | None = None, host: str | None = None
    ) -> tuple[int, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            headers = {"Host": host or self.host}
            if body is not None:
                headers["Content-Type"] = "application/json"
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def token(self, subject: str) -> tuple[int, bytes]:
        return self.request("POST", "/tokens", json.dumps({"subject": subject}).encode())

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def running(
    postgres: PostgresInstance, issuer: str, key: ec.EllipticCurvePrivateKey
) -> Iterator[_Running]:
    instance = _Running(_env(postgres, issuer), key)
    try:
        yield instance
    finally:
        instance.close()


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    created = create_app_engine(postgres.settings())
    try:
        yield created
    finally:
        created.dispose()


def _authenticate(
    engine: sa.Engine, key: ec.EllipticCurvePrivateKey, issuer: str, token: str
) -> HumanPrincipal:
    verifier = Es256TokenVerifier(
        key.public_key(), issuer=issuer, audience=AUDIENCE, leeway_seconds=0, clock=_SystemClock()
    )
    outcome = AuthenticateHuman(sql_unit_of_work_factory(engine), verifier)(Secret(token))
    assert isinstance(outcome, HumanPrincipal), outcome
    return outcome


def test_people_lists_the_configured_issuer_only_in_tenant_then_subject_order(
    app: psycopg.Connection, running: _Running, issuer: str
) -> None:
    suffix = uuid.uuid4().hex[:8]
    beta = _tenant(app, f"Beta {suffix}")
    alpha = _tenant(app, f"Alpha {suffix}")
    _person(app, issuer, "zed-approver", tenant=alpha, approver=True)
    _person(app, issuer, "amy-admin", tenant=alpha, tenant_admin=True, approver=True)
    _person(app, issuer, "bob-beta", tenant=beta, tenant_admin=True)
    _person(app, issuer, "no-role")
    _person(app, issuer, "platform-only", platform_admin=True)
    _person(app, OTHER_ISSUER, f"elsewhere-{suffix}", tenant=alpha, approver=True)

    status, body = running.request("GET", "/people")

    assert status == 200
    assert json.loads(body)["data"] == [
        {
            "subject": "amy-admin",
            "tenant_name": f"Alpha {suffix}",
            "roles": ["tenant_admin", "approver"],
        },
        {"subject": "zed-approver", "tenant_name": f"Alpha {suffix}", "roles": ["approver"]},
        {"subject": "bob-beta", "tenant_name": f"Beta {suffix}", "roles": ["tenant_admin"]},
        {"subject": "no-role", "tenant_name": None, "roles": []},
        {"subject": "platform-only", "tenant_name": None, "roles": []},
    ]


def test_a_minted_token_is_accepted_by_the_api_authentication_with_server_side_roles(
    app: psycopg.Connection,
    running: _Running,
    engine: sa.Engine,
    key: ec.EllipticCurvePrivateKey,
    issuer: str,
) -> None:
    tenant = _tenant(app, f"Token tenant {uuid.uuid4().hex[:8]}")
    _person(app, issuer, "dev-approver", tenant=tenant, approver=True)

    status, body = running.token("dev-approver")

    assert status == 200
    principal = _authenticate(engine, key, issuer, json.loads(body)["access_token"])
    assert principal.subject == "dev-approver"
    assert principal.tenant_id == tenant
    assert principal.roles == frozenset({Role.APPROVER})
    assert check_human_authority(principal, HumanAuthority.APPROVER).allowed
    assert not check_human_authority(principal, HumanAuthority.TENANT_ADMIN).allowed


def test_a_seeded_person_with_no_membership_gets_a_token_that_holds_no_role(
    app: psycopg.Connection,
    running: _Running,
    engine: sa.Engine,
    key: ec.EllipticCurvePrivateKey,
    issuer: str,
) -> None:
    _person(app, issuer, "dev-nobody")

    status, body = running.token("dev-nobody")

    assert status == 200
    principal = _authenticate(engine, key, issuer, json.loads(body)["access_token"])
    assert principal.human_principal_id is not None
    assert principal.tenant_id is None and principal.roles == frozenset()
    for authority in HumanAuthority:
        decision = check_human_authority(principal, authority)
        assert not decision.allowed
        assert decision.problem_code == "insufficient_role"


def test_an_unknown_or_foreign_issuer_subject_is_404(
    app: psycopg.Connection, running: _Running, issuer: str
) -> None:
    _person(app, OTHER_ISSUER, f"foreign-{issuer}")

    for subject in ("never-seeded", f"foreign-{issuer}"):
        status, body = running.token(subject)
        assert status == 404
        assert json.loads(body)["code"] == "unknown_subject"


def test_a_foreign_host_is_403_against_the_real_directory(
    app: psycopg.Connection, running: _Running, issuer: str
) -> None:
    _person(app, issuer, "dev-admin")
    status, body = running.request(
        "POST", "/tokens", b'{"subject": "dev-admin"}', host="rebind.example.test:8095"
    )
    assert status == 403
    assert b"access_token" not in body


def test_start_up_exits_3_when_the_role_cannot_connect(
    postgres: PostgresInstance, issuer: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_file = tmp_path / "private.pem"
    key_file.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    env = _env(
        postgres,
        issuer,
        DEV_TOKEN_PRIVATE_KEY_FILE=str(key_file),
        AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD="wrong-password",  # noqa: S106 -- a wrong value
    )

    assert tokens_module.main(env) == tokens_module.EXIT_DATABASE
    err = capsys.readouterr().err
    assert "agentpay_token_service" in err
    assert "wrong-password" not in err


def test_start_up_refuses_test_and_hosted_against_a_real_database(
    postgres: PostgresInstance, issuer: str
) -> None:
    for environment in ("test", "hosted"):
        env = _env(postgres, issuer, AGENTPAY_ENVIRONMENT=environment)
        assert tokens_module.main(env) == tokens_module.EXIT_CONFIGURATION


def _compose_services(*profile: str) -> set[str]:
    result = subprocess.run(  # noqa: S603 -- fixed argv, no shell
        ["docker", "compose", "-f", "compose.yaml", *profile, "config", "--services"],  # noqa: S607
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return set(result.stdout.split())


def test_compose_config_has_the_service_only_with_the_local_profile() -> None:
    default = _compose_services()
    observability = _compose_services("--profile", "observability")
    local = _compose_services("--profile", "local")

    assert "api" in default
    assert "dev-token-service" not in default
    assert "dev-token-service" not in observability
    assert "dev-token-service" in local


def test_compose_publishes_the_service_on_loopback_only() -> None:
    result = subprocess.run(
        [  # noqa: S607
            "docker",
            "compose",
            "-f",
            "compose.yaml",
            "--profile",
            "local",
            "config",
            "--format",
            "json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    ports = json.loads(result.stdout)["services"]["dev-token-service"]["ports"]
    assert [(p["host_ip"], str(p["published"]), p["target"]) for p in ports] == [
        ("127.0.0.1", "8095", 8095)
    ]
