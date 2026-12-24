"""QA for agent authentication (M1-05) through the real process wiring and a real uvicorn
server, against the migrated schema as ``agentpay_app``.

The application is the one ``apps.api.main.main()`` builds (``build_app``: the keyring from
settings, the app engine, the private counter) and it is served by uvicorn with exactly the
keyword arguments ``main()`` passes to ``uvicorn.run``, so ``proxy_headers`` and uvicorn's own
path decoding are what production gets. Requests go over a socket with ``http.client``, which
sends the request target as written (no client-side re-encoding).

What the developer's file does not cover:

- QA-M1-18-5 against uvicorn's decoding: percent-encoded ``?``, NUL, LF, CR, DEL, bad UTF-8,
  encoded surrogates, bidi controls, ``%25``, ``%2F`` and very long paths, for R1, R3 and R4;
- ADR-068: ``X-Forwarded-For``, ``Forwarded`` and ``X-Real-IP`` never change the stored
  address;
- fail closed when the role loses a privilege, or cannot log in at all;
- R16's stored ``path`` is the route template even when the raw path holds a credential;
- a request cannot choose its tenant with a header or query parameter;
- after the module, no row and no log line holds a presented secret, an issued secret, or a
  stored hash.

Defects are strict xfails (docs/TESTING.md §4).
"""

import http.client
import io
import logging
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import unquote

import psycopg
import pytest
import sqlalchemy as sa
import uvicorn
from fastapi import Depends, FastAPI
from psycopg.rows import dict_row

from agentpay.application.context import AdminContext
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.update_agent import UpdateAgent
from agentpay.audit.records import Actor, SecurityEventReason
from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import format_agent_credential
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.scopes import Scope
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.observability.logging import JsonFormatter
from agentpay.observability.metrics import SECURITY_EVENTS_METRIC, SecurityEventMetrics
from apps.api import main as api_main
from apps.api.app import agent_auth_services
from apps.api.auth import AgentAuthentication, AgentAuthServices

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

PEPPER = "qa-http-pepper-not-a-secret-0123456789"
PEPPER_ID = "qa1"
KEYRING = PepperKeyring(PEPPER_ID, Secret(PEPPER.encode()), {})
ME = "/v1/agents/me"
THINGS = "/v1/test-only/things/"
ONE = "/v1/test-only/one/"
SCOPED = "/v1/test-only/scoped/"
SCOPED_TEMPLATE = SCOPED + "{thing:path}"
MARKER_SECRET = "QAhttpQA" + "q" * 27 + "QAhttpQA"
assert len(MARKER_SECRET) == 43
# Secrets of every credential this module issued, and every presented marker: scanned at the end.
ISSUED_SECRETS: list[str] = []


@dataclass
class Server:
    port: int
    counter: SecurityEventMetrics
    log: io.StringIO
    uvicorn_kwargs: dict[str, Any]

    def get(
        self, target: str, headers: dict[str, str] | list[tuple[str, str]] | None = None
    ) -> tuple[int, dict[str, str], str]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.putrequest("GET", target, skip_accept_encoding=True)
            items = headers.items() if isinstance(headers, dict) else (headers or [])
            for name, value in items:
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            body = response.read().decode("utf-8")
            return (
                response.status,
                {k.lower(): v for k, v in response.getheaders()},
                body,
            )
        finally:
            connection.close()

    def count(self, reason: SecurityEventReason) -> float:
        value = self.counter.registry.get_sample_value(
            f"{SECURITY_EVENTS_METRIC}_total", {"reason": reason.value}
        )
        assert value is not None
        return value


def _with_test_routes(app: FastAPI, services: AgentAuthServices) -> None:
    auth = AgentAuthentication(services)

    @app.get(THINGS + "{thing:path}")
    def thing(
        thing: str, principal: Annotated[AgentPrincipal, Depends(auth.principal)]
    ) -> dict[str, str]:
        return {"agent_id": str(principal.agent_id)}

    @app.get(ONE + "{thing}")
    def one(
        thing: str, principal: Annotated[AgentPrincipal, Depends(auth.principal)]
    ) -> dict[str, str]:
        return {"agent_id": str(principal.agent_id)}

    @app.get(SCOPED_TEMPLATE)
    def scoped(
        thing: str,
        principal: Annotated[AgentPrincipal, Depends(auth.require_scopes(Scope.PURCHASE_READ))],
    ) -> dict[str, str]:
        return {"agent_id": str(principal.agent_id)}


@pytest.fixture(scope="module")
def server(postgres: PostgresInstance) -> Iterator[Server]:
    settings = postgres.settings(
        {
            "credential_pepper": PEPPER,
            "credential_pepper_id": PEPPER_ID,
            "log_level": "INFO",
            # M5 (ADR-124): the API also refuses to start without a grant hash key.
            "grant_hash_key": "agentpay-local-only",
            "grant_hash_key_id": "local",
        }
    )
    captured: dict[str, Any] = {}

    def capture_services(*args: Any, **kwargs: Any) -> AgentAuthServices:
        # The third positional argument is the security-event counter the process built.
        captured["counter"] = args[2]
        services = agent_auth_services(*args, **kwargs)
        captured["services"] = services
        return services

    def capture_run(app: FastAPI, **kwargs: Any) -> None:
        captured["app"], captured["kwargs"] = app, kwargs

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("apps.api.main.Settings", lambda: settings)
        patch.setattr(uvicorn, "run", capture_run)
        patch.setattr("apps.api.main.agent_auth_services", capture_services)
        api_main.main()

    app: FastAPI = captured["app"]
    _with_test_routes(app, captured["services"])
    log = io.StringIO()
    handler = logging.StreamHandler(log)
    handler.setFormatter(JsonFormatter())
    logging.getLogger().addHandler(handler)

    kwargs = dict(captured["kwargs"])
    kwargs.update(host="127.0.0.1", port=0)
    uv_server = uvicorn.Server(uvicorn.Config(app, **kwargs))
    thread = threading.Thread(target=uv_server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not uv_server.started:
        assert thread.is_alive() and time.monotonic() < deadline, "uvicorn did not start"
        time.sleep(0.05)
    port = uv_server.servers[0].sockets[0].getsockname()[1]
    try:
        yield Server(port, captured["counter"], log, captured["kwargs"])
    finally:
        uv_server.should_exit = True
        thread.join(timeout=30)
        logging.getLogger().removeHandler(handler)


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


def _tenant(app: psycopg.Connection) -> AdminContext:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"qa-http-{tenant_id}"),
    )
    return AdminContext(tenant_id, Actor.human(uuid.uuid4()), "qa-http-admin")


def _issue(engine: sa.Engine, ctx: AdminContext, scopes: list[str]) -> tuple[str, Any]:
    issued = RegisterAgent(
        sql_unit_of_work_factory(engine),
        SystemClock(),
        UuidV7Generator(),
        TokenSecretGenerator(),
        KEYRING,
    )(ctx, name=f"qa-{uuid.uuid4().hex[:8]}", scopes=scopes, credential_expires_in_days=30)
    text = issued.credential.reveal()
    assert isinstance(text, str)
    ISSUED_SECRETS.append(text[41:])
    return text, issued.agent


def _unknown() -> str:
    text = format_agent_credential(uuid.uuid4(), Secret(MARKER_SECRET)).reveal()
    assert isinstance(text, str)
    return text


def _cid() -> str:
    return f"qa-http-{uuid.uuid4().hex}"


def _rows(app: psycopg.Connection, table: str, correlation_id: str) -> list[dict[str, Any]]:
    assert table in ("security_events", "audit_events")
    with app.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            f"SELECT * FROM agentpay.{table} WHERE correlation_id = %s",  # noqa: S608 - fixed
            (correlation_id,),
        ).fetchall()


def _problem(answer: tuple[int, dict[str, str], str], status: int, code: str) -> None:
    import json

    got_status, headers, body = answer
    assert got_status == status, body
    assert headers["content-type"].startswith("application/problem+json")
    assert headers["cache-control"] == "no-store"
    assert json.loads(body)["code"] == code
    assert MARKER_SECRET not in body


# ---- The process wiring ---------------------------------------------------------------------


def test_the_server_runs_with_mains_arguments_and_no_proxy_trust(server: Server) -> None:
    assert server.uvicorn_kwargs["proxy_headers"] is False
    assert server.uvicorn_kwargs["access_log"] is False


# ---- QA-M1-18-5: hostile paths through uvicorn's decoding -----------------------------------

HOSTILE_SEGMENTS = {
    "query": "a%3Fb",
    "query-with-value": "a%3Ftoken=QAnotAsecret",
    "fragment": "a%23b",
    "nul": "a%00b",
    "lf": "a%0Ab",
    "crlf": "a%0D%0Ab",
    "del": "a%7Fb",
    "c1": "a%C2%85b",
    "bad-utf8": "a%FFb",
    "bad-utf8-pair": "a%C3%28b",
    "encoded-surrogate": "a%ED%A0%80b",
    "bidi": "a%E2%80%AEb",
    "percent": "a%25b",
    "encoded-slash": "a%2Fb",
    "space": "a%20b",
    "over-2048": "x" * 5000,
    "over-2048-escapes": "%00" * 2000,
}
HEADERS = {
    "r1": ({}, SecurityEventReason.MISSING_AUTHORIZATION, "unauthenticated"),
    "r3": (
        {"Authorization": "Bearer agp_short"},
        SecurityEventReason.MALFORMED_CREDENTIAL,
        "invalid_credential",
    ),
    "r4": (None, SecurityEventReason.UNKNOWN_CREDENTIAL, "invalid_credential"),
}


@pytest.mark.parametrize("kind", list(HEADERS))
@pytest.mark.parametrize("segment", list(HOSTILE_SEGMENTS))
def test_a_hostile_path_is_stored_counted_and_answered_401(
    server: Server, app: psycopg.Connection, segment: str, kind: str
) -> None:
    """Through ``{thing}`` (Starlette's default ``[^/]+``, which admits CR and LF, as
    ``/v1/agents/{agent_id}`` will in M1-06); a decoded ``/`` needs the ``path`` convertor."""
    prefix = THINGS if segment == "encoded-slash" else ONE
    raw = prefix + HOSTILE_SEGMENTS[segment]
    headers, reason, code = HEADERS[kind]
    cid = _cid()
    before = server.count(reason)
    sent = dict(headers) if headers is not None else {"Authorization": f"Bearer {_unknown()}"}
    sent["X-Correlation-ID"] = cid

    _problem(server.get(raw + "?access_token=" + MARKER_SECRET, sent), 401, code)

    (row,) = _rows(app, "security_events", cid)
    assert row["reason"] == reason.value
    assert server.count(reason) == before + 1
    stored = row["request_path"]
    assert len(stored) <= 2048
    assert "?" not in stored and "#" not in stored
    assert not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in stored)
    assert MARKER_SECRET not in str(row)
    decoded = unquote(raw)  # what uvicorn put in scope["path"] (errors="replace")
    if len(raw) <= 2048 // 3:
        assert unquote(stored) == decoded
    else:
        assert decoded.startswith(unquote(stored))
        assert len(stored) >= 2048 - 2


PATH_MARKER = "QApathQA" + "p" * 27 + "QApathQA"
assert len(PATH_MARKER) == 43


def _path_credential() -> str:
    text = format_agent_credential(uuid.uuid4(), Secret(PATH_MARKER)).reveal()
    assert isinstance(text, str)
    return text


# QA-M1-05-1, fixed in M1-23 (ADR-072 redaction, CHECK security_events_path_no_credential).
@pytest.mark.parametrize(
    "target",
    [
        lambda: ONE + _path_credential(),
        lambda: ONE + "a%3Faccess_token=" + _path_credential(),
        lambda: ONE + "a%3Faccess_token=" + _path_credential().upper(),
    ],
    ids=["segment", "encoded-query", "encoded-query-upper"],
)
def test_a_credential_in_the_path_is_not_stored(
    server: Server, app: psycopg.Connection, target: Callable[[], str]
) -> None:
    cid = _cid()
    status, _, body = server.get(target(), {"X-Correlation-ID": cid})
    assert status == 401, body
    (row,) = _rows(app, "security_events", cid)  # control: the row exists
    assert PATH_MARKER.lower() not in str(row).lower()


def test_a_credential_in_the_path_is_redacted_from_the_request_log(server: Server) -> None:
    """Companion to the test above: the log pipeline treats the same value as a secret."""
    cid = _cid()
    server.get(ONE + "a%3Faccess_token=" + _path_credential(), {"X-Correlation-ID": cid})
    time.sleep(0.2)
    lines = [line for line in server.log.getvalue().splitlines() if cid in line]
    assert any("request.completed" in line for line in lines)
    assert not any(PATH_MARKER in line for line in lines)


def test_a_request_target_that_is_not_a_path_never_escapes_the_table(
    server: Server, app: psycopg.Connection
) -> None:
    """An absolute-form target (``GET http://host/v1/agents/me``): whatever uvicorn makes of it,
    the answer is 401 or 404, never 5xx."""
    cid = _cid()
    status, _, body = server.get(
        f"http://evil.example{ME}", {"X-Correlation-ID": cid, "Authorization": "Basic x"}
    )
    assert status in (401, 404), body
    if status == 401:
        (row,) = _rows(app, "security_events", cid)
        assert row["request_path"].startswith("/")


# ---- ADR-068: forwarding headers never choose the address ----------------------------------


@pytest.mark.parametrize(
    "spoof",
    [
        [("X-Forwarded-For", "203.0.113.9")],
        [("X-Forwarded-For", "203.0.113.9, 198.51.100.1")],
        [("Forwarded", "for=203.0.113.10;proto=https")],
        [("X-Real-IP", "203.0.113.11")],
        [("X-Forwarded-For", "203.0.113.9"), ("X-Forwarded-Proto", "https")],
        [("X-Forwarded-For", "not-an-ip")],
    ],
    ids=["xff", "xff-chain", "forwarded", "x-real-ip", "xff-proto", "xff-garbage"],
)
def test_forwarding_headers_never_change_the_stored_client_address(
    server: Server, app: psycopg.Connection, spoof: list[tuple[str, str]]
) -> None:
    cid = _cid()
    _problem(server.get(ME, [("X-Correlation-ID", cid), *spoof]), 401, "unauthenticated")
    (row,) = _rows(app, "security_events", cid)
    assert str(row["client_address"]) == "127.0.0.1"


# ---- ADR-069 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "correlation_id",
    ["agp_" + MARKER_SECRET, "AGP_" + MARKER_SECRET, "x-aGp_" + MARKER_SECRET[:20]],
    ids=["lower", "upper", "mixed-embedded"],
)
def test_a_correlation_id_with_the_prefix_is_replaced_everywhere(
    server: Server, app: psycopg.Connection, correlation_id: str
) -> None:
    status, headers, body = server.get(
        ME, {"X-Correlation-ID": correlation_id, "Authorization": f"Bearer {_unknown()}"}
    )
    assert status == 401
    replaced = headers["x-correlation-id"]
    assert uuid.UUID(replaced)
    assert correlation_id not in body
    (row,) = _rows(app, "security_events", replaced)
    assert row["reason"] == "unknown_credential"
    assert correlation_id not in server.log.getvalue()


# ---- R16: the stored path is the template --------------------------------------------------


def test_r16_stores_the_route_template_not_a_credential_in_the_path(
    server: Server, engine: sa.Engine, app: psycopg.Connection
) -> None:
    credential, agent = _issue(engine, _tenant(app), ["purchase:create"])
    cid = _cid()
    raw = SCOPED + "agp_" + MARKER_SECRET + "%3Fx"
    _problem(
        server.get(raw, {"Authorization": f"Bearer {credential}", "X-Correlation-ID": cid}),
        403,
        "insufficient_scope",
    )
    (row,) = _rows(app, "audit_events", cid)
    assert row["action"] == "access.denied"
    assert row["tenant_id"] == agent.tenant_id
    assert row["metadata"]["path"] == SCOPED_TEMPLATE
    assert MARKER_SECRET not in str(row)
    assert _rows(app, "security_events", cid) == []


def test_r16_holding_the_scope_passes_through_the_server(
    server: Server, engine: sa.Engine, app: psycopg.Connection
) -> None:
    credential, agent = _issue(engine, _tenant(app), ["purchase:read"])
    status, _, body = server.get(SCOPED + "x", {"Authorization": f"Bearer {credential}"})
    assert status == 200, body
    assert str(agent.agent_id) in body


# ---- Tenant comes from the credential only -------------------------------------------------


def test_a_request_cannot_choose_its_tenant(
    server: Server, engine: sa.Engine, app: psycopg.Connection
) -> None:
    import json

    credential_a, agent_a = _issue(engine, _tenant(app), ["purchase:read"])
    _, agent_b = _issue(engine, _tenant(app), ["purchase:read"])
    status, _, body = server.get(
        f"{ME}?tenant_id={agent_b.tenant_id}&agent_id={agent_b.agent_id}",
        {
            "Authorization": f"Bearer {credential_a}",
            "X-Tenant-ID": str(agent_b.tenant_id),
            "X-Agent-ID": str(agent_b.agent_id),
        },
    )
    assert str(agent_b.tenant_id) not in body and str(agent_b.agent_id) not in body
    if status == 200:
        parsed = json.loads(body)
        assert (parsed["tenant_id"], parsed["agent_id"]) == (
            str(agent_a.tenant_id),
            str(agent_a.agent_id),
        )
    else:
        assert status in (400, 422), body


def test_a_suspended_agent_still_authenticates(
    server: Server, engine: sa.Engine, app: psycopg.Connection
) -> None:
    """ADR-059 (4): suspension is a policy denial from M2, not an authentication failure."""
    ctx = _tenant(app)
    credential, agent = _issue(engine, ctx, ["purchase:read"])
    UpdateAgent(sql_unit_of_work_factory(engine), SystemClock(), UuidV7Generator())(
        ctx, agent.agent_id, status=AgentStatus.SUSPENDED
    )
    status, _, body = server.get(ME, {"Authorization": f"Bearer {credential}"})
    assert status == 200, body
    assert '"status":"SUSPENDED"' in body.replace(" ", "")


# ---- Fail closed ---------------------------------------------------------------------------


@pytest.fixture
def revoke(migrator: psycopg.Connection) -> Iterator[Callable[[str, str], None]]:
    undo: list[str] = []

    def run(privilege: str, table: str) -> None:
        # A table-level REVOKE also removes column-level grants of the same privilege, so the
        # undo must restore whichever form the role had. Restoring a column grant as a
        # table-wide GRANT would widen the role for every later test in the session.
        table_level = migrator.execute(
            "SELECT 1 FROM information_schema.table_privileges WHERE grantee = 'agentpay_app'"
            " AND table_schema = 'agentpay' AND table_name = %s AND privilege_type = %s",
            (table, privilege),
        ).fetchone()
        if table_level:
            grant = f"GRANT {privilege} ON agentpay.{table} TO agentpay_app"
        else:
            columns = [
                row[0]
                for row in migrator.execute(
                    "SELECT column_name FROM information_schema.column_privileges"
                    " WHERE grantee = 'agentpay_app' AND table_schema = 'agentpay'"
                    " AND table_name = %s AND privilege_type = %s ORDER BY column_name",
                    (table, privilege),
                )
            ]
            assert columns, f"agentpay_app holds no {privilege} on {table} to revoke"
            grant = f"GRANT {privilege} ({', '.join(columns)}) ON agentpay.{table} TO agentpay_app"
        migrator.execute(f"REVOKE {privilege} ON agentpay.{table} FROM agentpay_app")
        undo.append(grant)

    try:
        yield run
    finally:
        for statement in reversed(undo):
            migrator.execute(statement)


def test_without_select_on_credentials_a_valid_credential_is_503(
    server: Server, engine: sa.Engine, app: psycopg.Connection, revoke: Any
) -> None:
    credential, _ = _issue(engine, _tenant(app), ["purchase:read"])
    revoke("SELECT", "agent_credentials")
    cid = _cid()
    _problem(
        server.get(ME, {"Authorization": f"Bearer {credential}", "X-Correlation-ID": cid}),
        503,
        "authentication_unavailable",
    )
    missing = _cid()
    _problem(server.get(ME, {"X-Correlation-ID": missing}), 401, "unauthenticated")
    assert len(_rows(app, "security_events", missing)) == 1
    assert _rows(app, "security_events", cid) == _rows(app, "audit_events", cid) == []
    log = server.log.getvalue()
    assert "authentication.unavailable" in log
    assert credential[41:] not in log


def test_without_insert_on_security_events_r4_and_r5_are_503_but_counted(
    server: Server, engine: sa.Engine, app: psycopg.Connection, revoke: Any
) -> None:
    _, agent = _issue(engine, _tenant(app), ["purchase:read"])
    wrong = format_agent_credential(agent.credential.credential_id, Secret(MARKER_SECRET)).reveal()
    assert isinstance(wrong, str)
    revoke("INSERT", "security_events")
    for presented, reason in (
        (_unknown(), SecurityEventReason.UNKNOWN_CREDENTIAL),
        (wrong, SecurityEventReason.SECRET_MISMATCH),
    ):
        before = server.count(reason)
        _problem(
            server.get(ME, {"Authorization": f"Bearer {presented}"}),
            503,
            "authentication_unavailable",
        )
        assert server.count(reason) == before + 1
    for headers, reason, code in (
        ({}, SecurityEventReason.MISSING_AUTHORIZATION, "unauthenticated"),
        (
            {"Authorization": "Basic x"},
            SecurityEventReason.MALFORMED_AUTHORIZATION,
            "invalid_credential",
        ),
        (
            {"Authorization": "Bearer agp_x"},
            SecurityEventReason.MALFORMED_CREDENTIAL,
            "invalid_credential",
        ),
    ):
        before = server.count(reason)
        _problem(server.get(ME, headers), 401, code)
        assert server.count(reason) == before + 1
    assert "security_event.not_recorded" in server.log.getvalue()


def test_without_insert_on_audit_events_r6_is_503_and_r16_stays_403(
    server: Server,
    engine: sa.Engine,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
    revoke: Any,
) -> None:
    ctx = _tenant(app)
    expired, agent = _issue(engine, ctx, ["purchase:read"])
    migrator.execute(
        "UPDATE agentpay.agent_credentials SET created_at = now() - interval '3 days',"
        " expires_at = now() - interval '1 day' WHERE id = %s",
        (agent.credential.credential_id,),
    )
    unscoped, _ = _issue(engine, ctx, ["purchase:create"])
    revoke("INSERT", "audit_events")
    _problem(
        server.get(ME, {"Authorization": f"Bearer {expired}"}), 503, "authentication_unavailable"
    )
    cid = _cid()
    _problem(
        server.get(SCOPED + "x", {"Authorization": f"Bearer {unscoped}", "X-Correlation-ID": cid}),
        403,
        "insufficient_scope",
    )
    assert _rows(app, "audit_events", cid) == []
    assert "audit.not_recorded" in server.log.getvalue()


def test_without_update_on_credentials_a_first_use_is_503_never_200(
    server: Server, engine: sa.Engine, app: psycopg.Connection, revoke: Any
) -> None:
    """The ``last_used_at`` write is part of the authentication transaction (DATA_MODEL §9.6):
    if it cannot be made, the request is refused, not served unrecorded."""
    credential, _ = _issue(engine, _tenant(app), ["purchase:read"])
    revoke("UPDATE", "agent_credentials")
    status, _, body = server.get(ME, {"Authorization": f"Bearer {credential}"})
    assert status == 503, body


def test_a_role_that_cannot_connect_fails_closed(
    server: Server, engine: sa.Engine, app: psycopg.Connection, postgres: PostgresInstance
) -> None:
    """The application role loses LOGIN and its sessions are terminated: the API's pool must
    open new connections and cannot. A valid credential is 503, R1 is 401."""
    credential, _ = _issue(engine, _tenant(app), ["purchase:read"])
    with postgres.connect_superuser() as superuser:
        superuser.execute("ALTER ROLE agentpay_app NOLOGIN")
        try:
            superuser.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                " WHERE usename = 'agentpay_app'"
            )
            status, _, body = server.get(ME, {"Authorization": f"Bearer {credential}"})
            missing = server.get(ME)
        finally:
            superuser.execute("ALTER ROLE agentpay_app LOGIN")
    assert status == 503, body
    assert "authentication_unavailable" in body
    _problem(missing, 401, "unauthenticated")
    # The API recovers once the role can log in again.
    deadline = time.monotonic() + 30
    while True:
        status, _, body = server.get(ME, {"Authorization": f"Bearer {credential}"})
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    assert status == 200, body


# ---- Nothing secret anywhere after the module ----------------------------------------------


def test_zz_no_row_or_log_line_holds_a_secret_or_a_hash(
    server: Server, app: psycopg.Connection
) -> None:
    rows = app.execute(
        "SELECT coalesce((SELECT string_agg(s::text, '|') FROM agentpay.security_events s), '')"
        " || coalesce((SELECT string_agg(a::text, '|') FROM agentpay.audit_events a), '')"
    ).fetchone()
    assert rows is not None
    text = str(rows[0])
    hashes = [
        bytes(h).hex()
        for (h,) in app.execute("SELECT credential_hash FROM agentpay.agent_credentials")
    ]
    log = server.log.getvalue()
    assert hashes
    leaking = app.execute(
        "SELECT 'security_events', s::text FROM agentpay.security_events s"
        " WHERE s::text ILIKE %(m)s UNION ALL"
        " SELECT 'audit_events', a::text FROM agentpay.audit_events a WHERE a::text ILIKE %(m)s",
        {"m": f"%{MARKER_SECRET}%"},
    ).fetchall()
    assert leaking == []
    for haystack in (text, log):
        assert MARKER_SECRET not in haystack
        assert MARKER_SECRET.upper() not in haystack
        assert PEPPER not in haystack
        for secret in ISSUED_SECRETS:
            assert secret not in haystack
        for digest in hashes:
            assert digest not in haystack
    count = app.execute(
        "SELECT count(*) FROM agentpay.security_events WHERE correlation_id ILIKE %s",
        ("%agp\\_%",),
    ).fetchone()
    assert count == (0,)
