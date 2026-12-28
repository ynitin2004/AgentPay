"""QA attacks on the local dev token service (M7-03b guards; ADR-164 (3)-(5), (7); CONSOLE §4.5).

Written from ADR-164 and CONSOLE §4.3/§4.5, not from the developer's tests. Where those run the
handler in-process against an in-memory directory, these start ``scripts/dev_token_service.py``
as a separate OS process (as Compose does), with a real P-256 key file, reading real PostgreSQL
(Testcontainers) as ``agentpay_token_service``, and talk to it over raw sockets so that Host,
duplicate headers and absolute-form request targets are exactly what the test writes.

Attacks: every near-miss of ``AGENTPAY_ENVIRONMENT=local`` (case, whitespace, unset, empty,
other names) must stop the process before it listens; foreign, missing, near-miss and duplicated
``Host`` headers; CORS preflights and ``Origin`` on every route; a body that tries to choose
claims; the issued token's header and claim set; and the Compose profile guard.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.integration.conftest import (
    DATABASE,
    REPO_ROOT,
    PostgresInstance,
    _isolated_from_local_configuration,
    app,
    postgres,
)

__all__ = ["_isolated_from_local_configuration", "app", "postgres"]  # fixtures, re-exported

pytestmark = pytest.mark.integration

SCRIPT = REPO_ROOT / "scripts" / "dev_token_service.py"
AUDIENCE = "agentpay-api"
CLAIMS = {"iss", "aud", "sub", "iat", "nbf", "exp", "jti"}


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@pytest.fixture(scope="module")
def signing_key(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, ec.EllipticCurvePublicKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path_factory.mktemp("qa-dev-jwt") / "private.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path, key.public_key()


def _env(
    postgres: PostgresInstance, key_file: Path, issuer: str, port: int, **overrides: str | None
) -> dict[str, str]:
    base = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTPAY_", "DEV_TOKEN_"))}
    values: dict[str, str | None] = {
        "AGENTPAY_ENVIRONMENT": "local",
        "AGENTPAY_HUMAN_JWT_ISSUER": issuer,
        "AGENTPAY_HUMAN_JWT_AUDIENCE": AUDIENCE,
        "AGENTPAY_POSTGRES_HOST": postgres.host,
        "AGENTPAY_POSTGRES_PORT": str(postgres.port),
        "AGENTPAY_POSTGRES_DB": DATABASE,
        "AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD": postgres.token_service_password,
        "DEV_TOKEN_PRIVATE_KEY_FILE": str(key_file),
        "DEV_TOKEN_SERVICE_PORT": str(port),
        "DEV_TOKEN_SERVICE_ALLOWED_HOSTS": f"127.0.0.1:{port},localhost:{port}",
        "PYTHONUNBUFFERED": "1",
    }
    values.update(overrides)
    base.update({k: v for k, v in values.items() if v is not None})
    return base


def _listening(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), 0.3).close()
    except OSError:
        return False
    return True


@dataclass
class Service:
    process: subprocess.Popen[str]
    port: int
    issuer: str
    log: Path

    def raw(self, request: bytes) -> tuple[int, dict[str, list[str]], bytes]:
        with socket.create_connection(("127.0.0.1", self.port), 5) as connection:
            connection.sendall(request)
            chunks = []
            while True:
                try:
                    chunk = connection.recv(65536)
                except TimeoutError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                data = b"".join(chunks)
                head, _, body = data.partition(b"\r\n\r\n")
                lengths = [
                    line.split(b":", 1)[1].strip()
                    for line in head.split(b"\r\n")[1:]
                    if line.lower().startswith(b"content-length:")
                ]
                if lengths and len(body) >= int(lengths[0]):
                    break
        data = b"".join(chunks)
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split(" ")[1])
        headers: dict[str, list[str]] = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers.setdefault(name.strip().lower(), []).append(value.strip())
        return status, headers, body

    def request(
        self,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        body: bytes = b"",
    ) -> tuple[int, dict[str, list[str]], bytes]:
        lines = [f"{method} {target} HTTP/1.1"]
        lines += [f"{name}: {value}" for name, value in headers]
        if body or method == "POST":
            lines.append(f"Content-Length: {len(body)}")
        lines.append("Connection: close")
        return self.raw(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)

    @property
    def host(self) -> str:
        return f"127.0.0.1:{self.port}"

    def token_request(
        self, body: bytes, *extra: tuple[str, str]
    ) -> tuple[int, dict[str, list[str]], bytes]:
        return self.request(
            "POST",
            "/tokens",
            [("Host", self.host), ("Content-Type", "application/json"), *extra],
            body,
        )


def _start(environment: dict[str, str], log: Path | None = None) -> subprocess.Popen[str]:
    # A long-running service logs every request: an undrained pipe would fill and block it,
    # so it writes to a file; short refusal runs use pipes read by communicate().
    if log is None:
        return subprocess.Popen(  # noqa: S603 -- fixed argv, no shell
            [sys.executable, str(SCRIPT)],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    with log.open("w", encoding="utf-8") as sink:
        return subprocess.Popen(  # noqa: S603 -- fixed argv, no shell
            [sys.executable, str(SCRIPT)],
            env=environment,
            stdout=sink,
            stderr=subprocess.STDOUT,
            text=True,
        )


def _seed(app: psycopg.Connection, issuer: str) -> None:
    tenant = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant, f"QA token tenant {tenant.hex[:6]}"),
    )
    for subject, admin, approver in (("qa-admin", True, False), ("qa-nobody", None, None)):
        principal = uuid.uuid4()
        app.execute(
            "INSERT INTO agentpay.human_principals"
            " (id, issuer, subject, platform_admin, created_at, updated_at)"
            " VALUES (%s, %s, %s, false, now(), now())",
            (principal, issuer, subject),
        )
        if admin is not None:
            app.execute(
                "INSERT INTO agentpay.tenant_memberships (id, tenant_id, human_principal_id,"
                " tenant_admin, approver, created_at, updated_at)"
                " VALUES (%s, %s, %s, %s, %s, now(), now())",
                (uuid.uuid4(), tenant, principal, admin, approver),
            )


@pytest.fixture(scope="module")
def service(
    postgres: PostgresInstance,
    signing_key: tuple[Path, ec.EllipticCurvePublicKey],
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[Service]:
    issuer = f"qa-dev-issuer-{uuid.uuid4().hex[:8]}"
    with postgres.connect_app() as connection:
        _seed(connection, issuer)
    port = _free_port()
    log = tmp_path_factory.mktemp("qa-token-log") / "service.log"
    process = _start(_env(postgres, signing_key[0], issuer, port), log)
    deadline = time.monotonic() + 30
    while not _listening(port):
        if process.poll() is not None or time.monotonic() > deadline:
            process.kill()
            process.wait()
            pytest.fail(
                f"token service did not start (exit {process.returncode}):\n"
                + log.read_text(encoding="utf-8")
            )
        time.sleep(0.2)
    try:
        yield Service(process, port, issuer, log)
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


# ---- start-up: AGENTPAY_ENVIRONMENT must be exactly "local" -----------------------------------


@pytest.mark.parametrize(
    "environment",
    [
        None,
        "",
        "LOCAL",
        "Local",
        " local",
        "local ",
        "local\t",
        "locale",
        "dev",
        "development",
        "test",
        "hosted",
        "production",
        "staging",
        "local,hosted",
    ],
)
def test_the_process_refuses_to_start_unless_the_environment_is_exactly_local(
    postgres: PostgresInstance,
    signing_key: tuple[Path, ec.EllipticCurvePublicKey],
    environment: str | None,
) -> None:
    port = _free_port()
    process = _start(
        _env(postgres, signing_key[0], "qa-refusal", port, AGENTPAY_ENVIRONMENT=environment)
    )
    try:
        out, err = process.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        pytest.fail(f"started with AGENTPAY_ENVIRONMENT={environment!r}")
    assert process.returncode == 2, (environment, err)
    assert "AGENTPAY_ENVIRONMENT" in err
    assert postgres.token_service_password not in out + err, (
        "the password must never appear in output"
    )
    assert not _listening(port)


def test_the_same_settings_with_local_do_start_as_a_control(
    postgres: PostgresInstance, signing_key: tuple[Path, ec.EllipticCurvePublicKey]
) -> None:
    # Proves the refusals above are caused by the environment value alone.
    port = _free_port()
    process = _start(_env(postgres, signing_key[0], "qa-control", port))
    try:
        deadline = time.monotonic() + 30
        while not _listening(port):
            assert process.poll() is None, process.communicate()[1]
            assert time.monotonic() < deadline
            time.sleep(0.2)
    finally:
        process.terminate()
        out, err = process.communicate(timeout=10)
    assert postgres.token_service_password not in out + err, (
        "the password must never appear in output"
    )


# ---- Host allow-list (DNS-rebinding guard) ---------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:{port}",
        "127.0.0.1",  # right address, no port
        "localhost",
        "127.0.0.1:1{port}",
        "127.0.0.1:{port}.evil.example",
        "127.0.0.1:{port}@evil.example",
        "attacker.127.0.0.1.nip.io:{port}",
        "[::1]:{port}",
        "0.0.0.0:{port}",
        "dev-token-service:{port}",  # not in this instance's list
        "",
    ],
)
@pytest.mark.parametrize("route", [("GET", "/people"), ("POST", "/tokens"), ("OPTIONS", "/tokens")])
def test_a_foreign_host_is_403_on_every_route_and_mints_nothing(
    service: Service, host: str, route: tuple[str, str]
) -> None:
    method, path = route
    body = json.dumps({"subject": "qa-admin"}).encode() if method == "POST" else b""
    status, headers, payload = service.request(
        method,
        path,
        [("Host", host.format(port=service.port)), ("Content-Type", "application/json")],
        body,
    )
    assert status == 403, (host, route, payload)
    assert headers["content-type"] == ["application/problem+json"]
    assert json.loads(payload)["code"] == "host_not_allowed"
    assert b"access_token" not in payload and b"qa-admin" not in payload


def test_a_request_without_any_host_header_is_403(service: Service) -> None:
    status, _, payload = service.raw(b"GET /people HTTP/1.0\r\n\r\n")
    assert status == 403, payload
    body = json.dumps({"subject": "qa-admin"}).encode()
    status, _, payload = service.raw(
        b"POST /tokens HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
    )
    assert status == 403, payload
    assert b"access_token" not in payload


@pytest.mark.xfail(
    strict=True,
    reason="QA-M7-06-1 (low): with the allowed Host first and a foreign Host second the "
    "service answers 200; it reads only the first Host header and does not refuse duplicates",
)
def test_a_duplicated_host_header_with_a_foreign_value_is_not_served(service: Service) -> None:
    # A request with two Host headers is malformed (RFC 9112 §3.2: respond 400). Either order
    # must be refused; serving it lets a proxy that reads the other copy route a foreign host.
    for hosts in (["evil.example", service.host], [service.host, "evil.example"]):
        status, _, payload = service.request("GET", "/people", [("Host", h) for h in hosts])
        assert status in (400, 403), (hosts, status, payload)


def test_an_absolute_form_target_naming_another_host_is_not_served(service: Service) -> None:
    status, _, payload = service.request(
        "GET", "http://evil.example/people", [("Host", "evil.example")]
    )
    assert status == 403, payload


# ---- no CORS, ever ---------------------------------------------------------------------------


def test_no_cors_header_on_any_response_including_preflight(service: Service) -> None:
    origin = ("Origin", "http://evil.example")
    attempts = [
        service.request(
            "OPTIONS",
            "/tokens",
            [
                ("Host", service.host),
                origin,
                ("Access-Control-Request-Method", "POST"),
                ("Access-Control-Request-Headers", "content-type"),
            ],
        ),
        service.request(
            "OPTIONS",
            "/people",
            [("Host", service.host), origin, ("Access-Control-Request-Method", "GET")],
        ),
        service.request("GET", "/people", [("Host", service.host), origin]),
        service.token_request(json.dumps({"subject": "qa-admin"}).encode(), origin),
        service.token_request(json.dumps({"subject": "nobody-seeded"}).encode(), origin),
        service.token_request(b"{}", origin),
        service.request(
            "POST",
            "/tokens",
            [("Host", service.host), ("Content-Type", "text/plain"), origin],
            b'{"subject":"qa-admin"}',
        ),
        service.request("GET", "/people", [("Host", "evil.example"), origin]),
        service.request("GET", "/nope", [("Host", service.host), origin]),
    ]
    for status, headers, _ in attempts:
        leaked = [name for name in headers if name.startswith("access-control-")]
        assert leaked == [], (status, leaked)
    # The preflight is not approved: a cross-site JSON POST can never be sent by a browser.
    preflight_status = attempts[0][0]
    assert preflight_status in (403, 404, 405), preflight_status
    # A text/plain "simple" POST (no preflight in browsers) mints nothing.
    assert attempts[6][0] == 415 and b"access_token" not in attempts[6][2]


# ---- tokens: exact claims, caller chooses nothing ---------------------------------------------


def test_an_issued_token_carries_exactly_the_documented_claims(
    service: Service, signing_key: tuple[Path, ec.EllipticCurvePublicKey]
) -> None:
    status, headers, payload = service.token_request(json.dumps({"subject": "qa-admin"}).encode())
    assert status == 200, payload
    assert headers["cache-control"] == ["no-store"]
    body = json.loads(payload)
    assert set(body) == {"access_token", "token_type", "expires_at"}
    assert body["token_type"] == "Bearer"  # noqa: S105 -- the OAuth token type, not a secret
    token = body["access_token"]
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "ES256"
    assert not {"jku", "jwk", "x5u", "x5c", "crit"} & set(header), header
    claims = jwt.decode(
        token,
        signing_key[1],
        algorithms=["ES256"],
        audience=AUDIENCE,
        issuer=service.issuer,
        options={"require": sorted(CLAIMS)},
    )
    assert set(claims) == CLAIMS
    assert claims["sub"] == "qa-admin"
    assert claims["nbf"] == claims["iat"]
    assert claims["exp"] - claims["iat"] == 900
    assert isinstance(claims["jti"], str) and len(claims["jti"]) >= 16
    assert time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(claims["exp"])) == body["expires_at"]
    # A person with a role gets no role claim either: authority is never in the token.
    assert not {"role", "roles", "tenant_id", "scope", "platform_admin"} & set(claims)
    # The log names the subject and jti, never the token or its signature (ADR-164 (4)).
    deadline = time.monotonic() + 5
    while claims["jti"] not in service.log.read_text(encoding="utf-8"):
        assert time.monotonic() < deadline, "jti never logged"
        time.sleep(0.1)
    logged = service.log.read_text(encoding="utf-8")
    assert token not in logged and token.split(".")[2] not in logged


def test_two_tokens_for_one_subject_have_different_jti(service: Service) -> None:
    tokens = []
    for _ in range(2):
        status, _, payload = service.token_request(json.dumps({"subject": "qa-admin"}).encode())
        assert status == 200
        tokens.append(
            jwt.decode(json.loads(payload)["access_token"], options={"verify_signature": False})
        )
    assert tokens[0]["jti"] != tokens[1]["jti"]


@pytest.mark.parametrize(
    "body",
    [
        {"subject": "qa-nobody", "role": "tenant_admin"},
        {"subject": "qa-nobody", "roles": ["tenant_admin", "approver"]},
        {"subject": "qa-nobody", "tenant_id": str(uuid.uuid4())},
        {"subject": "qa-nobody", "platform_admin": True},
        {"subject": "qa-nobody", "exp": 4102444800},
        {"subject": "qa-nobody", "ttl": 86400},
        {"subject": "qa-nobody", "aud": "other"},
        {"subject": ["qa-nobody"]},
        {"sub": "qa-nobody"},
    ],
)
def test_a_body_that_tries_to_choose_a_claim_is_422_and_mints_nothing(
    service: Service, body: dict[str, object]
) -> None:
    status, _, payload = service.token_request(json.dumps(body).encode())
    assert status == 422, (body, payload)
    assert b"access_token" not in payload


def test_a_duplicated_subject_key_is_422(service: Service) -> None:
    status, _, payload = service.token_request(b'{"subject": "qa-nobody", "subject": "qa-admin"}')
    assert status == 422, payload


def test_an_unknown_subject_or_one_from_another_issuer_is_404(service: Service) -> None:
    for subject in ("not-seeded", "QA-ADMIN", "qa-admin ", "qa-admin\u200b"):
        status, _, payload = service.token_request(json.dumps({"subject": subject}).encode())
        assert status == 404, (subject, payload)
        assert b"access_token" not in payload


def test_people_returns_only_display_labels(service: Service) -> None:
    status, _, payload = service.request("GET", "/people", [("Host", service.host)])
    assert status == 200
    people = json.loads(payload)["data"]
    assert {p["subject"] for p in people} == {"qa-admin", "qa-nobody"}
    for person in people:
        assert set(person) == {"subject", "tenant_name", "roles"}
    text = payload.decode()
    # No IDs, issuer, or platform flag leave the service (ADR-166 (3)).
    assert "platform_admin" not in text and service.issuer not in text


# ---- Compose profile guard -------------------------------------------------------------------


def _compose_services(*arguments: str) -> set[str]:
    docker = shutil.which("docker")
    if docker is None:
        pytest.fail("docker CLI not found; the Compose guard cannot be checked")
    environment = {k: v for k, v in os.environ.items() if k != "COMPOSE_PROFILES"}
    result = subprocess.run(  # noqa: S603 -- fixed argv
        [
            docker,
            "compose",
            "-f",
            str(REPO_ROOT / "compose.yaml"),
            *arguments,
            "config",
            "--services",
        ],
        cwd=REPO_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return set(result.stdout.split())


def test_compose_starts_the_service_only_with_the_local_profile() -> None:
    assert "dev-token-service" not in _compose_services()
    assert "dev-token-service" not in _compose_services("--profile", "observability")
    assert "dev-token-service" not in _compose_services("--profile", "bench")
    assert "dev-token-service" in _compose_services("--profile", "local")
