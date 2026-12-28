"""Local dev token service for the console's dev sign-in (ADR-164, ADR-166, CONSOLE §4.3-§4.5).

LOCAL DEVELOPMENT ONLY. It mints a human token for any person the admin CLI seeded,
administrators included, so it must be unreachable outside this machine. Compose runs it only
in the ``local`` profile (``make dev-auth-up``); the hosted target never builds, ships or routes
it, and the API image does not contain it (Compose mounts this file read-only).

    GET  /people   seeded people for the configured issuer: subject, tenant name, role labels
    POST /tokens   {"subject": "<seeded subject>"}
                   -> {"access_token": "<ES256 JWT>", "token_type": "Bearer", "expires_at": ...}

Rules (ADR-164):

- Refuses to start unless ``AGENTPAY_ENVIRONMENT`` is exactly ``local`` (unset is not local),
  the private key file is a readable P-256 private key, the token lifetime is 60-3600 s, and
  the database role can connect. Exit 2: configuration; exit 3: database.
- Every request whose ``Host`` header is not in ``DEV_TOKEN_SERVICE_ALLOWED_HOSTS`` gets ``403``
  before anything else (a DNS-rebinding page would otherwise be same-origin with the service).
  No CORS headers are ever sent. A request with more than one ``Host`` header is ``400``
  (``duplicate_host``, RFC 9112 §3.2) ahead of that check; a request with none is ``403``.
- ``POST /tokens`` needs ``Content-Type: application/json`` exactly (``415`` otherwise) and a body
  of at most 1 KiB that is exactly ``{"subject": <1-255 characters, no control characters>}``
  (``422`` otherwise). A subject without a ``human_principals`` row for the issuer is ``404`` and
  nothing is minted. The caller cannot choose the lifetime or any claim.
- Tokens: header ``alg: ES256``; claims ``iss``, ``aud``, ``sub``, ``iat``, ``nbf = iat``, ``exp``,
  random ``jti``. Never a role, tenant, scope or ``platform_admin`` claim: the API reads
  authority from its own tables (ADR-056) and the console must not read it from the token.
- Logs the subject and ``jti`` of each token, never the token. Responses are
  ``Cache-Control: no-store``; errors are ``application/problem+json``.

It imports nothing from ``agentpay`` and reads only the variables below, so it needs none of
the API's secrets. It connects as ``agentpay_token_service`` (column SELECT on three identity
tables, nothing else; DATA_MODEL §21.4); each statement is its own read-only autocommit read,
and no database work happens while a token is signed or a response is written.

Settings (environment):
    AGENTPAY_ENVIRONMENT                     must be ``local``
    AGENTPAY_HUMAN_JWT_ISSUER, _AUDIENCE     the values the API verifies
    AGENTPAY_POSTGRES_HOST, _PORT, _DB       the API's database
    AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD the role's password (local literal in Compose)
    DEV_TOKEN_PRIVATE_KEY_FILE               default /run/secrets/dev-jwt-private.pem
    DEV_TOKEN_TTL_SECONDS                    default 900, 60-3600
    DEV_TOKEN_SERVICE_ALLOWED_HOSTS          comma list, default
                                             127.0.0.1:8095,localhost:8095,dev-token-service:8095
    DEV_TOKEN_SERVICE_BIND                   default 127.0.0.1; 0.0.0.0 only with
                                             DEV_TOKEN_SERVICE_IN_CONTAINER=true (Compose, whose
                                             host port is published on 127.0.0.1 only)
    DEV_TOKEN_SERVICE_PORT                   default 8095

    uv run python scripts/dev_token_service.py
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import FrameType
from typing import Any, Protocol

import jwt
import psycopg
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROLE = "agentpay_token_service"
DEFAULT_PRIVATE_KEY_FILE = "/run/secrets/dev-jwt-private.pem"
DEFAULT_TTL_SECONDS = 900
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 3600
DEFAULT_ALLOWED_HOSTS = "127.0.0.1:8095,localhost:8095,dev-token-service:8095"
DEFAULT_PORT = 8095
MAX_BODY_BYTES = 1024
MAX_PEOPLE = 500
JSON_MEDIA_TYPE = "application/json"
PROBLEM_MEDIA_TYPE = "application/problem+json"
EXIT_CONFIGURATION = 2
EXIT_DATABASE = 3
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f]")

# DATA_MODEL §21.4: the only two statements. Named columns only (the grants refuse SELECT *).
PEOPLE_SQL = """
SELECT hp.subject, t.name AS tenant_name, tm.tenant_admin, tm.approver
FROM agentpay.human_principals hp
LEFT JOIN agentpay.tenant_memberships tm ON tm.human_principal_id = hp.id
LEFT JOIN agentpay.tenants t ON t.id = tm.tenant_id
WHERE hp.issuer = %(issuer)s
ORDER BY t.name NULLS LAST, hp.subject
LIMIT %(limit)s
"""
SEEDED_SQL = (
    "SELECT 1 FROM agentpay.human_principals WHERE issuer = %(issuer)s AND subject = %(subject)s"
)

logger = logging.getLogger("dev_token_service")


class ConfigurationError(Exception):
    """The service must not start. The message names settings, never values of secrets."""


@dataclass(frozen=True)
class Config:
    issuer: str
    audience: str
    private_key_file: Path
    ttl_seconds: int
    allowed_hosts: frozenset[str]
    bind: str
    port: int
    postgres_host: str
    postgres_port: int
    postgres_db: str
    postgres_password: str


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigurationError(f"{name} must be set")
    return value


def _integer(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    text = env.get(name, "").strip()
    if not text:
        return default
    try:
        value = int(text)
    except ValueError:
        raise ConfigurationError(f"{name} must be a whole number") from None
    if not low <= value <= high:
        raise ConfigurationError(f"{name} must be {low} to {high}")
    return value


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_config(env: Mapping[str, str]) -> Config:
    """Every start-up refusal that needs no file or database, in order."""
    environment = env.get("AGENTPAY_ENVIRONMENT")
    if environment != "local":
        shown = "unset" if environment is None else repr(environment)
        raise ConfigurationError(
            f"AGENTPAY_ENVIRONMENT is {shown}; the dev token service runs only when it is 'local'"
        )
    ttl = _integer(
        env, "DEV_TOKEN_TTL_SECONDS", DEFAULT_TTL_SECONDS, MIN_TTL_SECONDS, MAX_TTL_SECONDS
    )
    hosts = frozenset(
        h.strip().lower()
        for h in env.get("DEV_TOKEN_SERVICE_ALLOWED_HOSTS", DEFAULT_ALLOWED_HOSTS).split(",")
        if h.strip()
    )
    if not hosts or "*" in hosts:
        raise ConfigurationError("DEV_TOKEN_SERVICE_ALLOWED_HOSTS must list host:port values")
    bind = env.get("DEV_TOKEN_SERVICE_BIND", "127.0.0.1").strip()
    in_container = env.get("DEV_TOKEN_SERVICE_IN_CONTAINER", "").strip().lower() == "true"
    # A comparison that refuses 0.0.0.0 outside the container, not a bind.
    if not _is_loopback(bind) and not (in_container and bind == "0.0.0.0"):  # noqa: S104  # nosec B104
        raise ConfigurationError(
            "DEV_TOKEN_SERVICE_BIND must be a loopback address (0.0.0.0 only inside the Compose "
            "container, with DEV_TOKEN_SERVICE_IN_CONTAINER=true)"
        )
    return Config(
        issuer=_required(env, "AGENTPAY_HUMAN_JWT_ISSUER"),
        audience=_required(env, "AGENTPAY_HUMAN_JWT_AUDIENCE"),
        private_key_file=Path(env.get("DEV_TOKEN_PRIVATE_KEY_FILE", DEFAULT_PRIVATE_KEY_FILE)),
        ttl_seconds=ttl,
        allowed_hosts=hosts,
        bind=bind,
        port=_integer(env, "DEV_TOKEN_SERVICE_PORT", DEFAULT_PORT, 1, 65535),
        postgres_host=env.get("AGENTPAY_POSTGRES_HOST", "localhost"),
        postgres_port=_integer(env, "AGENTPAY_POSTGRES_PORT", 5432, 1, 65535),
        postgres_db=env.get("AGENTPAY_POSTGRES_DB", "agentpay"),
        postgres_password=_required(env, "AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD"),
    )


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError):
        raise ConfigurationError(
            f"DEV_TOKEN_PRIVATE_KEY_FILE: no readable private key at {path}"
        ) from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ConfigurationError("DEV_TOKEN_PRIVATE_KEY_FILE: the key must be a P-256 private key")
    return key


@dataclass(frozen=True)
class Person:
    subject: str
    tenant_name: str | None
    tenant_admin: bool
    approver: bool

    @property
    def roles(self) -> list[str]:
        # Display labels only, in the order /v1/humans/me uses (DATA_MODEL §21.3).
        return [
            r
            for r, held in (("tenant_admin", self.tenant_admin), ("approver", self.approver))
            if held
        ]


class Directory(Protocol):
    def people(self) -> list[Person]: ...

    def is_seeded(self, subject: str) -> bool: ...


class PostgresDirectory:
    """One short read-only autocommit connection per call; nothing held between requests."""

    def __init__(self, config: Config) -> None:
        self._config = config

    def _connect(self) -> psycopg.Connection[Any]:
        return psycopg.connect(
            host=self._config.postgres_host,
            port=self._config.postgres_port,
            dbname=self._config.postgres_db,
            user=ROLE,
            password=self._config.postgres_password,
            autocommit=True,
            connect_timeout=5,
            options="-c default_transaction_read_only=on -c statement_timeout=2000",
        )

    def people(self) -> list[Person]:
        with self._connect() as connection:
            rows = connection.execute(
                PEOPLE_SQL, {"issuer": self._config.issuer, "limit": MAX_PEOPLE}
            ).fetchall()
        return [
            Person(str(subject), None if name is None else str(name), bool(admin), bool(approver))
            for subject, name, admin, approver in rows
        ]

    def is_seeded(self, subject: str) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                SEEDED_SQL, {"issuer": self._config.issuer, "subject": subject}
            ).fetchone()
        return row is not None


@dataclass(frozen=True)
class IssuedToken:
    token: str
    token_id: str
    expires_at: datetime


def mint_token(
    key: ec.EllipticCurvePrivateKey,
    *,
    issuer: str,
    audience: str,
    subject: str,
    now: datetime,
    ttl_seconds: int,
) -> IssuedToken:
    # Whole seconds: NumericDate drops fractions, so expires_at equals exp exactly.
    issued_at = now.astimezone(UTC).replace(microsecond=0)
    expires_at = issued_at + timedelta(seconds=ttl_seconds)
    token_id = secrets.token_urlsafe(16)
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": expires_at,
        "jti": token_id,
    }
    return IssuedToken(jwt.encode(claims, key, algorithm="ES256"), token_id, expires_at)


class BodyError(Exception):
    pass


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise BodyError("duplicate key")
    return dict(pairs)


def parse_subject(body: bytes) -> str:
    """The subject from a body that is exactly ``{"subject": "<1-255 chars>"}``."""
    try:
        parsed = json.loads(body.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, ValueError, BodyError):
        raise BodyError("not a JSON object") from None
    if not isinstance(parsed, dict) or set(parsed) != {"subject"}:
        raise BodyError("exactly one member, subject")
    subject = parsed["subject"]
    if not isinstance(subject, str) or not 1 <= len(subject) <= 255:
        raise BodyError("subject must be a string of 1 to 255 characters")
    if _CONTROL_CHARACTERS.search(subject):
        raise BodyError("subject has a control character")
    return subject


@dataclass
class Service:
    config: Config
    key: ec.EllipticCurvePrivateKey
    directory: Directory
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)


def _problem(status: HTTPStatus, code: str, detail: str) -> tuple[HTTPStatus, str, bytes]:
    body = {
        "type": "urn:agentpay:problem:" + code.replace("_", "-"),
        "title": status.phrase,
        "status": int(status),
        "detail": detail,
        "code": code,
    }
    return status, PROBLEM_MEDIA_TYPE, json.dumps(body).encode()


def _ok(payload: dict[str, Any]) -> tuple[HTTPStatus, str, bytes]:
    return HTTPStatus.OK, JSON_MEDIA_TYPE, json.dumps(payload).encode()


def make_handler(service: Service) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "dev-token-service"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # The request line carries a method and a path only; tokens are only in bodies.
            logger.info("request %s", format % args)

        def _send(self, result: tuple[HTTPStatus, str, bytes]) -> None:
            status, media_type, body = result
            self.send_response(status)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _host_allowed(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            return host in service.config.allowed_hosts

        def _dispatch(self, method: str) -> tuple[HTTPStatus, str, bytes]:
            # RFC 9112 §3.2: more than one Host is malformed. Refuse it before the allow-list,
            # which reads only the first copy, so a proxy reading another copy cannot be steered.
            if len(self.headers.get_all("Host") or []) > 1:
                self.close_connection = True
                return _problem(
                    HTTPStatus.BAD_REQUEST, "duplicate_host", "Exactly one Host header is allowed."
                )
            if not self._host_allowed():
                self.close_connection = True
                return _problem(HTTPStatus.FORBIDDEN, "host_not_allowed", "Host is not allowed.")
            route = (method, self.path)
            if route == ("GET", "/people"):
                return self._people()
            if route == ("POST", "/tokens"):
                return self._tokens()
            if self.path in ("/people", "/tokens"):
                return _problem(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "Not allowed.")
            return _problem(HTTPStatus.NOT_FOUND, "not_found", "Not found.")

        def _people(self) -> tuple[HTTPStatus, str, bytes]:
            try:
                people = service.directory.people()
            except psycopg.Error as error:
                logger.error("directory read failed (%s)", type(error).__name__)
                return _unavailable()
            return _ok(
                {
                    "data": [
                        {"subject": p.subject, "tenant_name": p.tenant_name, "roles": p.roles}
                        for p in people
                    ]
                }
            )

        def _tokens(self) -> tuple[HTTPStatus, str, bytes]:
            if self.headers.get("Content-Type") != JSON_MEDIA_TYPE:
                self.close_connection = True
                return _problem(
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                    "unsupported_media_type",
                    "Content-Type must be application/json.",
                )
            length_text = self.headers.get("Content-Length", "")
            if not length_text.isdigit() or int(length_text) > MAX_BODY_BYTES:
                self.close_connection = True
                return _invalid_body()
            try:
                subject = parse_subject(self.rfile.read(int(length_text)))
            except BodyError:
                return _invalid_body()
            try:
                seeded = service.directory.is_seeded(subject)
            except psycopg.Error as error:
                logger.error("directory read failed (%s)", type(error).__name__)
                return _unavailable()
            if not seeded:
                return _problem(
                    HTTPStatus.NOT_FOUND,
                    "unknown_subject",
                    "No person with that subject is seeded for this issuer.",
                )
            issued = mint_token(
                service.key,
                issuer=service.config.issuer,
                audience=service.config.audience,
                subject=subject,
                now=service.clock(),
                ttl_seconds=service.config.ttl_seconds,
            )
            logger.info("token issued subject=%s jti=%s", subject, issued.token_id)
            return _ok(
                {
                    "access_token": issued.token,
                    "token_type": "Bearer",  # nosec B105 -- the OAuth token type, not a secret
                    "expires_at": issued.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )

        def do_GET(self) -> None:
            self._send(self._dispatch("GET"))

        def do_POST(self) -> None:
            self._send(self._dispatch("POST"))

        def do_PUT(self) -> None:
            self.close_connection = True
            self._send(self._dispatch("PUT"))

        def do_DELETE(self) -> None:
            self.close_connection = True
            self._send(self._dispatch("DELETE"))

        def do_OPTIONS(self) -> None:
            self.close_connection = True
            self._send(self._dispatch("OPTIONS"))

    return Handler


def _invalid_body() -> tuple[HTTPStatus, str, bytes]:
    return _problem(
        HTTPStatus.UNPROCESSABLE_ENTITY,
        "validation_error",
        'The body must be {"subject": "<1 to 255 characters>"}, at most 1 KiB, and nothing else.',
    )


def _unavailable() -> tuple[HTTPStatus, str, bytes]:
    return _problem(
        HTTPStatus.SERVICE_UNAVAILABLE,
        "directory_unavailable",
        "The list of seeded people cannot be read right now.",
    )


def build_server(service: Service, address: tuple[str, int]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(address, make_handler(service))
    server.daemon_threads = True
    return server


def _refuse(message: str, code: int) -> int:
    print(f"dev token service: refusing to start: {message}", file=sys.stderr)
    return code


def _stop(_signal: int, _frame: FrameType | None) -> None:
    raise KeyboardInterrupt


def main(env: Mapping[str, str] | None = None) -> int:
    values = os.environ if env is None else env
    try:
        config = load_config(values)
        key = load_private_key(config.private_key_file)
    except ConfigurationError as error:
        return _refuse(str(error), EXIT_CONFIGURATION)
    directory = PostgresDirectory(config)
    try:
        directory.people()
    except psycopg.Error as error:
        return _refuse(
            f"cannot read the database as {ROLE} ({type(error).__name__})", EXIT_DATABASE
        )
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    server = build_server(Service(config, key, directory), (config.bind, config.port))
    signal.signal(signal.SIGTERM, _stop)
    logger.info("listening on %s:%d (local development only)", config.bind, config.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
