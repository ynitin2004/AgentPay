"""``scripts/dev_token_service.py`` without a database (M7-03b; ADR-164, CONSOLE §4.3-§4.5).

Start-up refusals, token contents, the request rules (Host allow-list, media type, body shape,
unknown subject), no CORS, no token in logs, and the static Compose/Makefile/Dockerfile guards.
The service runs on a real loopback socket against an in-memory directory. The database side is
in tests/integration/test_dev_token_service.py.
"""

from __future__ import annotations

import ast
import http.client
import importlib.util
import json
import logging
import sys
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import jwt
import psycopg
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agentpay.domain.secret import Secret
from agentpay.identity.human_tokens import VerifiedHumanToken
from agentpay.infrastructure.jwt_verifier import Es256TokenVerifier

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "dev_token_service.py"
ISSUER = "agentpay-local-dev"
AUDIENCE = "agentpay-api"
TOKEN_CLAIMS = {"iss", "aud", "sub", "iat", "nbf", "exp", "jti"}


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("dev_token_service", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("dev_token_service", module)
    spec.loader.exec_module(module)
    return module


service_module = _load()


def _env(**overrides: str) -> dict[str, str]:
    values = {
        "AGENTPAY_ENVIRONMENT": "local",
        "AGENTPAY_HUMAN_JWT_ISSUER": ISSUER,
        "AGENTPAY_HUMAN_JWT_AUDIENCE": AUDIENCE,
        "AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD": "unit-test-only",
    }
    values.update(overrides)
    return values


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> Path:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


# --- start-up refusals ------------------------------------------------------------------------


def test_a_local_configuration_loads_with_the_documented_defaults() -> None:
    config = service_module.load_config(_env())
    assert config.ttl_seconds == 900
    assert config.port == 8095
    assert config.bind == "127.0.0.1"
    assert config.allowed_hosts == {"127.0.0.1:8095", "localhost:8095", "dev-token-service:8095"}
    assert str(config.private_key_file).replace("\\", "/") == "/run/secrets/dev-jwt-private.pem"


@pytest.mark.parametrize("environment", ["hosted", "test", "", "LOCAL", None])
def test_refuses_any_environment_but_exactly_local(environment: str | None) -> None:
    env = _env()
    if environment is None:
        del env["AGENTPAY_ENVIRONMENT"]
    else:
        env["AGENTPAY_ENVIRONMENT"] = environment
    with pytest.raises(service_module.ConfigurationError, match="local"):
        service_module.load_config(env)


@pytest.mark.parametrize("environment", ["hosted", "test", None])
def test_the_process_exits_non_zero_outside_local(
    environment: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    env = _env()
    if environment is None:
        del env["AGENTPAY_ENVIRONMENT"]
    else:
        env["AGENTPAY_ENVIRONMENT"] = environment

    assert service_module.main(env) == service_module.EXIT_CONFIGURATION
    assert "refusing to start" in capsys.readouterr().err


@pytest.mark.parametrize("ttl", ["59", "3601", "0", "-1", "abc", "900.5"])
def test_a_lifetime_outside_60_to_3600_refuses_start(ttl: str) -> None:
    with pytest.raises(service_module.ConfigurationError, match="DEV_TOKEN_TTL_SECONDS"):
        service_module.load_config(_env(DEV_TOKEN_TTL_SECONDS=ttl))


@pytest.mark.parametrize("ttl", ["60", "3600"])
def test_the_lifetime_bounds_are_accepted(ttl: str) -> None:
    assert service_module.load_config(_env(DEV_TOKEN_TTL_SECONDS=ttl)).ttl_seconds == int(ttl)


@pytest.mark.parametrize(
    "missing",
    [
        "AGENTPAY_HUMAN_JWT_ISSUER",
        "AGENTPAY_HUMAN_JWT_AUDIENCE",
        "AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD",
    ],
)
def test_refuses_without_a_required_setting(missing: str) -> None:
    env = _env()
    del env[missing]
    with pytest.raises(service_module.ConfigurationError, match=missing):
        service_module.load_config(env)


@pytest.mark.parametrize("bind", ["0.0.0.0", "192.168.1.10", "::", "example.test"])  # noqa: S104
def test_refuses_a_non_loopback_bind(bind: str) -> None:
    with pytest.raises(service_module.ConfigurationError, match="loopback"):
        service_module.load_config(_env(DEV_TOKEN_SERVICE_BIND=bind))


def test_all_interfaces_only_with_the_container_flag() -> None:
    flag = {"DEV_TOKEN_SERVICE_IN_CONTAINER": "true"}
    config = service_module.load_config(
        _env(**flag, **{"DEV_TOKEN_SERVICE_BIND": "0.0.0.0"})  # noqa: S104 -- the case under test
    )
    assert config.bind == "0.0.0.0"  # noqa: S104
    with pytest.raises(service_module.ConfigurationError, match="loopback"):
        service_module.load_config(_env(**flag, **{"DEV_TOKEN_SERVICE_BIND": "10.0.0.5"}))


@pytest.mark.parametrize("hosts", ["*", " , ", "localhost:8095,*"])
def test_refuses_a_wildcard_or_empty_host_allow_list(hosts: str) -> None:
    with pytest.raises(service_module.ConfigurationError, match="ALLOWED_HOSTS"):
        service_module.load_config(_env(DEV_TOKEN_SERVICE_ALLOWED_HOSTS=hosts))


def test_the_process_exits_non_zero_when_the_key_file_is_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = _env(DEV_TOKEN_PRIVATE_KEY_FILE=str(tmp_path / "absent.pem"))
    assert service_module.main(env) == service_module.EXIT_CONFIGURATION
    assert "DEV_TOKEN_PRIVATE_KEY_FILE" in capsys.readouterr().err


def test_refuses_a_key_that_is_not_p256(tmp_path: Path) -> None:
    path = _write_key(tmp_path / "p384.pem", ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(service_module.ConfigurationError, match="P-256"):
        service_module.load_private_key(path)


def test_refuses_a_public_key_in_place_of_the_private_key(tmp_path: Path) -> None:
    path = tmp_path / "public.pem"
    path.write_bytes(
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    with pytest.raises(service_module.ConfigurationError, match="no readable private key"):
        service_module.load_private_key(path)


# --- tokens -----------------------------------------------------------------------------------


def test_a_token_carries_exactly_the_standard_claims_and_verifies_at_the_api() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime(2026, 12, 28, 10, 0, 0, 999999, tzinfo=UTC)

    issued = service_module.mint_token(
        key, issuer=ISSUER, audience=AUDIENCE, subject="dev-approver", now=now, ttl_seconds=900
    )

    assert jwt.get_unverified_header(issued.token)["alg"] == "ES256"
    claims = jwt.decode(issued.token, options={"verify_signature": False})
    assert set(claims) == TOKEN_CLAIMS
    assert claims["nbf"] == claims["iat"] == int(now.replace(microsecond=0).timestamp())
    assert claims["exp"] - claims["iat"] == 900
    assert claims["jti"] == issued.token_id
    assert issued.expires_at == datetime(2026, 12, 28, 10, 15, tzinfo=UTC)

    class _At:
        def now(self) -> datetime:
            return datetime(2026, 12, 28, 10, 5, tzinfo=UTC)

    verifier = Es256TokenVerifier(
        key.public_key(), issuer=ISSUER, audience=AUDIENCE, leeway_seconds=0, clock=_At()
    )
    assert verifier.verify(Secret(issued.token)) == VerifiedHumanToken(ISSUER, "dev-approver")


def test_every_token_has_its_own_jti() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    ids = {
        service_module.mint_token(
            key, issuer=ISSUER, audience=AUDIENCE, subject="s", now=now, ttl_seconds=60
        ).token_id
        for _ in range(20)
    }
    assert len(ids) == 20


@pytest.mark.parametrize(
    "body",
    [
        b'{"subject": "dev"}',
        b'{"subject": "caf\\u00e9-\\u4eba"}',
        json.dumps({"subject": "x" * 255}).encode(),
    ],
)
def test_parse_subject_accepts_exactly_one_subject(body: bytes) -> None:
    assert service_module.parse_subject(body) == json.loads(body)["subject"]


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"[]",
        b'"dev"',
        b"{}",
        b'{"subject": ""}',
        json.dumps({"subject": "x" * 256}).encode(),
        b'{"subject": 1}',
        b'{"subject": null}',
        b'{"subject": "a\\u0000b"}',
        b'{"subject": "a\\nb"}',
        b'{"subject": "a\\u0085b"}',
        b'{"subject": "dev", "ttl_seconds": 86400}',
        b'{"subject": "dev", "roles": ["tenant_admin"]}',
        b'{"subject": "dev", "subject": "other"}',
        b"\xff\xfe",
    ],
)
def test_parse_subject_refuses_everything_else(body: bytes) -> None:
    with pytest.raises(service_module.BodyError):
        service_module.parse_subject(body)


# --- HTTP surface on a real loopback socket ---------------------------------------------------


class _Directory:
    def __init__(self, people: list[Any], failure: Exception | None = None) -> None:
        self._people = people
        self._failure = failure
        self.calls = 0

    def people(self) -> list[Any]:
        self.calls += 1
        if self._failure is not None:
            raise self._failure
        return list(self._people)

    def is_seeded(self, subject: str) -> bool:
        self.calls += 1
        if self._failure is not None:
            raise self._failure
        return any(p.subject == subject for p in self._people)


Person = service_module.Person
PEOPLE = [
    Person("dev-admin", "Acme", True, True),
    Person("dev-approver", "Acme", False, True),
    Person("dev-nobody", None, False, False),
]


class _Running:
    def __init__(self, directory: _Directory, key: ec.EllipticCurvePrivateKey) -> None:
        config = service_module.load_config(_env())
        self.directory = directory
        self.key = key
        server = service_module.build_server(
            service_module.Service(config, key, directory), ("127.0.0.1", 0)
        )
        self.port = server.server_address[1]
        self.host = f"127.0.0.1:{self.port}"
        # The allow-list must name the real port; the config is frozen, so rebuild it.
        allowed = frozenset({self.host, f"localhost:{self.port}"})
        server.RequestHandlerClass = service_module.make_handler(
            service_module.Service(
                config.__class__(**{**config.__dict__, "allowed_hosts": allowed}), key, directory
            )
        )
        self.server = server
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.thread.start()

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            sent = {"Host": self.host, **(headers or {})}
            if body is not None:
                sent.setdefault("Content-Length", str(len(body)))
            for name, value in sent.items():
                connection.putheader(name, value)
            connection.endheaders(body)
            response = connection.getresponse()
            return (
                response.status,
                {k.lower(): v for k, v in response.getheaders()},
                response.read(),
            )
        finally:
            connection.close()

    def post_token(self, subject: str, **headers: str) -> tuple[int, dict[str, str], bytes]:
        return self.request(
            "POST",
            "/tokens",
            json.dumps({"subject": subject}).encode(),
            {"Content-Type": "application/json", **headers},
        )

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def running(key: ec.EllipticCurvePrivateKey) -> Iterator[_Running]:
    instance = _Running(_Directory(PEOPLE), key)
    try:
        yield instance
    finally:
        instance.close()


def test_people_lists_subjects_tenant_names_and_role_labels_only(running: _Running) -> None:
    status, headers, body = running.request("GET", "/people")

    assert status == 200
    assert headers["cache-control"] == "no-store"
    assert headers["content-type"] == "application/json"
    assert json.loads(body) == {
        "data": [
            {"subject": "dev-admin", "tenant_name": "Acme", "roles": ["tenant_admin", "approver"]},
            {"subject": "dev-approver", "tenant_name": "Acme", "roles": ["approver"]},
            {"subject": "dev-nobody", "tenant_name": None, "roles": []},
        ]
    }


def test_a_token_for_a_seeded_subject(running: _Running, key: ec.EllipticCurvePrivateKey) -> None:
    status, headers, body = running.post_token("dev-approver")

    assert status == 200
    assert headers["cache-control"] == "no-store"
    payload = json.loads(body)
    assert set(payload) == {"access_token", "token_type", "expires_at"}
    assert payload["token_type"] == "Bearer"  # noqa: S105 -- a token type, not a secret
    claims = jwt.decode(
        payload["access_token"],
        key.public_key(),
        algorithms=["ES256"],
        audience=AUDIENCE,
        issuer=ISSUER,
    )
    assert set(claims) == TOKEN_CLAIMS
    assert claims["sub"] == "dev-approver"
    assert claims["exp"] - claims["iat"] == 900
    expires = datetime.fromtimestamp(claims["exp"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert payload["expires_at"] == expires


def test_a_seeded_person_with_no_role_still_gets_a_token(running: _Running) -> None:
    # M7-06 signs in this way and expects 403 insufficient_role from the API, not from here.
    assert running.post_token("dev-nobody")[0] == 200


def test_an_unknown_subject_is_404_with_no_token(running: _Running) -> None:
    status, headers, body = running.post_token("never-seeded")

    assert status == 404
    assert headers["content-type"] == "application/problem+json"
    problem = json.loads(body)
    assert problem["code"] == "unknown_subject"
    assert problem["type"] == "urn:agentpay:problem:unknown-subject"
    assert "access_token" not in problem
    assert b"never-seeded" not in body


@pytest.mark.parametrize(
    "host",
    ["evil.example.test", "evil.example.test:8095", "127.0.0.1", "127.0.0.1:1", "", "localhost"],
)
def test_a_foreign_host_is_403_before_anything_else(running: _Running, host: str) -> None:
    for method, path, body in (
        ("GET", "/people", None),
        ("POST", "/tokens", b'{"subject": "dev-admin"}'),
        ("GET", "/nowhere", None),
    ):
        status, _headers, response = running.request(
            method, path, body, {"Host": host, "Content-Type": "application/json"}
        )
        assert status == 403, (method, path, host)
        assert json.loads(response)["code"] == "host_not_allowed"
    assert running.directory.calls == 0


@pytest.mark.parametrize("order", ["allowed_first", "foreign_first", "both_allowed"])
def test_more_than_one_host_header_is_400_before_anything_else(
    running: _Running, order: str
) -> None:
    hosts = {
        "allowed_first": [running.host, "evil.example.test"],
        "foreign_first": ["evil.example.test", running.host],
        "both_allowed": [running.host, running.host],
    }[order]
    body = b'{"subject": "dev-admin"}'
    for method, path, payload in (("GET", "/people", None), ("POST", "/tokens", body)):
        connection = http.client.HTTPConnection("127.0.0.1", running.port, timeout=5)
        try:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for host in hosts:
                connection.putheader("Host", host)
            if payload is not None:
                connection.putheader("Content-Type", "application/json")
                connection.putheader("Content-Length", str(len(payload)))
            connection.endheaders(payload)
            response = connection.getresponse()
            status, media_type, content = (
                response.status,
                response.getheader("Content-Type"),
                response.read(),
            )
        finally:
            connection.close()
        assert status == 400, (method, path, hosts, content)
        assert media_type == "application/problem+json"
        assert json.loads(content)["code"] == "duplicate_host"
        assert b"access_token" not in content
    assert running.directory.calls == 0


@pytest.mark.parametrize(
    "content_type",
    [
        None,
        "text/plain",
        "application/json; charset=utf-8",
        "Application/JSON",
        "multipart/form-data",
    ],
)
def test_tokens_needs_exactly_application_json(running: _Running, content_type: str | None) -> None:
    headers = {} if content_type is None else {"Content-Type": content_type}
    status, _headers, body = running.request(
        "POST", "/tokens", b'{"subject": "dev-admin"}', headers
    )
    assert status == 415
    assert json.loads(body)["code"] == "unsupported_media_type"
    assert running.directory.calls == 0


def test_a_body_over_one_kib_is_refused_without_reading_it(running: _Running) -> None:
    body = json.dumps({"subject": "dev-admin", "pad": "x" * 1100}).encode()
    status, _headers, response = running.request(
        "POST", "/tokens", body, {"Content-Type": "application/json"}
    )
    assert status == 422
    assert json.loads(response)["code"] == "validation_error"
    assert running.directory.calls == 0


def test_the_caller_cannot_choose_the_lifetime_or_a_claim(running: _Running) -> None:
    for extra in ({"ttl_seconds": 86400}, {"exp": 9999999999}, {"roles": ["tenant_admin"]}):
        body = json.dumps({"subject": "dev-admin", **extra}).encode()
        status, _headers, _ = running.request(
            "POST", "/tokens", body, {"Content-Type": "application/json"}
        )
        assert status == 422
    assert running.directory.calls == 0


def test_no_cors_headers_are_ever_sent(running: _Running) -> None:
    origin = {"Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST"}
    responses = [
        running.request("OPTIONS", "/tokens", None, origin),
        running.request("GET", "/people", None, {"Origin": "http://localhost:3000"}),
        running.post_token("dev-admin", Origin="http://localhost:3000"),
    ]
    for _status, headers, _body in responses:
        assert not [h for h in headers if h.startswith("access-control-")]
    assert responses[0][0] == 405


def test_unknown_paths_and_methods(running: _Running) -> None:
    assert running.request("GET", "/tokens")[0] == 405
    assert running.request("DELETE", "/people")[0] == 405
    assert running.request("GET", "/people?x=1")[0] == 404
    assert running.request("GET", "/healthz")[0] == 404


def test_a_database_failure_is_503_and_mints_nothing(key: ec.EllipticCurvePrivateKey) -> None:
    failing = _Running(_Directory([], failure=psycopg.OperationalError("down")), key)
    try:
        listed = failing.request("GET", "/people")
        minted = failing.post_token("dev-admin")
    finally:
        failing.close()
    assert listed[0] == minted[0] == 503
    assert json.loads(minted[2])["code"] == "directory_unavailable"
    assert "access_token" not in json.loads(minted[2])


def test_the_token_is_never_logged_but_subject_and_jti_are(
    running: _Running, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    token = json.loads(running.post_token("dev-approver")[2])["access_token"]

    jti = jwt.decode(token, options={"verify_signature": False})["jti"]
    signature = token.rsplit(".", 1)[1]
    messages = [r.getMessage() for r in caplog.records]
    assert any("subject=dev-approver" in m and f"jti={jti}" in m for m in messages)
    for record in caplog.records:
        everything = record.getMessage() + repr(record.__dict__)
        assert signature not in everything
        assert token not in everything


def test_the_server_header_names_no_python_version(running: _Running) -> None:
    _status, headers, _ = running.request("GET", "/people")
    assert headers["server"].strip() == "dev-token-service"


# --- isolation and deployment guards (ADR-164 (1), (2); CONSOLE §4.5) -------------------------


def test_the_script_imports_nothing_from_agentpay_or_apps() -> None:
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not imported & {"agentpay", "apps", "scripts"}
    assert "importlib" not in imported and "__import__" not in SCRIPT.read_text(encoding="utf-8")


def test_the_api_image_does_not_contain_the_script() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    copies = [line for line in dockerfile.splitlines() if line.strip().startswith("COPY")]
    assert not [line for line in copies if "scripts" in line or line.split()[1] == "."]


class _ComposeLoader(yaml.SafeLoader):
    """SafeLoader that reads Compose's ``!reset`` tag as the plain value it wraps."""


def _reset(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return loader.construct_scalar(node)  # type: ignore[arg-type]


_ComposeLoader.add_constructor("!reset", _reset)


def _compose(path: str) -> dict[str, Any]:
    text = (REPO_ROOT / path).read_text(encoding="utf-8")
    loaded = yaml.load(text, Loader=_ComposeLoader)  # noqa: S506 -- SafeLoader subclass
    assert isinstance(loaded, dict)
    return loaded


def test_compose_defines_the_service_only_in_the_local_profile() -> None:
    services = _compose("compose.yaml")["services"]
    service = services["dev-token-service"]
    assert service["profiles"] == ["local"]
    assert service["environment"]["AGENTPAY_ENVIRONMENT"] == "local"
    for name, other in services.items():
        if name != "dev-token-service":
            assert "dev-token-service" not in other.get("depends_on", {}), name
    overlay = _compose("infra/compose.dev-auth.yaml")["services"]
    assert set(overlay) == {"api"}, "the overlay must not define or enable the token service"


def test_compose_publishes_the_service_on_localhost_8095_only() -> None:
    service = _compose("compose.yaml")["services"]["dev-token-service"]
    assert service["ports"] == ["127.0.0.1:${DEV_TOKEN_SERVICE_PUBLISHED_PORT:-8095}:8095"]


def test_only_the_token_service_mounts_the_private_key_and_it_is_read_only() -> None:
    services = _compose("compose.yaml")["services"]
    overlay = _compose("infra/compose.dev-auth.yaml")["services"]
    mounts = services["dev-token-service"]["volumes"]
    assert all(m["read_only"] is True for m in mounts)
    assert {m["source"] for m in mounts} == {
        "./scripts/dev_token_service.py",
        "./.local/dev-jwt/private.pem",
    }
    for name, service in [*services.items(), *(("overlay " + k, v) for k, v in overlay.items())]:
        if name == "dev-token-service":
            continue
        for mount in service.get("volumes", []):
            source = mount["source"] if isinstance(mount, dict) else str(mount)
            assert "private.pem" not in source, name


def _recipes() -> dict[str, list[str]]:
    recipes: dict[str, list[str]] = {}
    current = None
    for line in (REPO_ROOT / "Makefile").read_text(encoding="utf-8").splitlines():
        head = line.split(":", 1)[0]
        if line and not line[0].isspace() and ":" in line and "=" not in head and " " not in head:
            current = head
            recipes.setdefault(current, [])
        elif line.startswith("\t") and current is not None:
            recipes[current].append(line)
    return recipes


def test_no_default_make_target_or_ci_workflow_starts_the_local_profile() -> None:
    recipes = _recipes()
    for target in (
        "up",
        "obs-up",
        "test",
        "test-integration",
        "check",
        "ci-local",
        "demo",
        "bench",
    ):
        assert target in recipes, target
        assert not any("profile local" in r or "DEV_AUTH_COMPOSE" in r for r in recipes[target])
    assert any("DEV_AUTH_COMPOSE" in r for r in recipes["dev-auth-up"])
    for workflow in (REPO_ROOT / ".github" / "workflows").glob("*.y*ml"):
        text = workflow.read_text(encoding="utf-8")
        assert "profile local" not in text, workflow.name
        assert "dev_token_service" not in text and "TOKEN_SERVICE_PASSWORD" not in text
