"""QA for the M1 tenant and agent routes through the HTTP app against PostgreSQL, as
``agentpay_app`` (M1-07 identity security suite, M1-19 human-vs-agent separation; API_SPEC
§3.5 R1, R12, R17, R18, §3.6, §10; ADR-073).

The developer's ``test_admin_endpoints_http.py`` shows each rejection on one route. Here every
human route of API_SPEC §10 is attacked, and each refusal is checked in the database: the
documented record exists, it is in the caller's tenant only, and the target is unchanged.

Defects are strict xfails (docs/TESTING.md, "Known defects held as strict xfails").
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient
from httpx2 import Response
from psycopg.rows import dict_row

from agentpay.observability.logging import JsonFormatter

from . import test_admin_endpoints_http as http_suite
from .test_admin_endpoints_http import (
    Caller,
    _audit,
    _cid,
    _create_tenant,
    _register,
    seed_human,
    token,
)

pytestmark = pytest.mark.integration

# The developer suite's fixtures, wired as production wires the app (re-bound, not redefined).
engine = http_suite.engine
settings = http_suite.settings
caller = http_suite.caller
client = http_suite.client

AGENT_ROUTES: list[tuple[str, str, Callable[[dict[str, Any]], dict[str, Any] | None]]] = [
    ("GET", "/v1/agents/{agent_id}", lambda a: None),
    ("PATCH", "/v1/agents/{agent_id}", lambda a: {"name": "renamed-by-attacker"}),
    (
        "POST",
        "/v1/agents/{agent_id}/credentials/rotate",
        lambda a: {"replaces_credential_id": a["credential"]["credential_id"]},
    ),
    ("POST", "/v1/agents/{agent_id}/revoke", lambda a: None),
]
HUMAN_ROUTES = [
    ("POST", "/v1/tenants", lambda a: {"name": f"t-{uuid.uuid4().hex[:10]}"}),
    ("POST", "/v1/agents", lambda a: {"name": f"n-{uuid.uuid4().hex[:8]}", "scopes": []}),
    ("GET", "/v1/agents", lambda a: None),
    *AGENT_ROUTES,
]
ROUTE_IDS = ["post-tenants", "post-agents", "list-agents", "get", "patch", "rotate", "revoke"]


def _send(
    client: TestClient,
    method: str,
    template: str,
    agent: dict[str, Any],
    body: dict[str, Any] | None,
    headers: dict[str, str],
    params: dict[str, str] | None = None,
) -> Response:
    url = template.format(agent_id=agent["agent_id"])
    return client.request(method, url, json=body, headers=headers, params=params)


def _state(app: psycopg.Connection, agent_id: str) -> list[tuple[Any, ...]]:
    """Everything a refused request must leave unchanged about one agent."""
    agent = app.execute(
        "SELECT name, status, updated_at FROM agentpay.agents WHERE id = %s",
        (uuid.UUID(agent_id),),
    ).fetchall()
    credentials = app.execute(
        "SELECT id, credential_hash, revoked_at, revocation_reason, replaces_credential_id"
        " FROM agentpay.agent_credentials"
        " WHERE agent_id = %s ORDER BY id",
        (uuid.UUID(agent_id),),
    ).fetchall()
    return [*agent, *credentials]


def _tenant_counts(app: psycopg.Connection, tenant_id: str) -> tuple[Any, ...]:
    row = app.execute(
        "SELECT (SELECT count(*) FROM agentpay.agents WHERE tenant_id = %(t)s),"
        " (SELECT count(*) FROM agentpay.agent_credentials WHERE tenant_id = %(t)s),"
        " (SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %(t)s)",
        {"t": uuid.UUID(tenant_id)},
    ).fetchone()
    assert row is not None
    return tuple(row)


def _security_events(app: psycopg.Connection, correlation_id: str) -> list[dict[str, Any]]:
    with app.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            "SELECT * FROM agentpay.security_events WHERE correlation_id = %s", (correlation_id,)
        ).fetchall()


def _tenants_named(app: psycopg.Connection, name: str) -> int:
    row = app.execute("SELECT count(*) FROM agentpay.tenants WHERE name = %s", (name,)).fetchone()
    assert row is not None
    return int(row[0])


# ---- M1-19: an agent credential authorises no human action (R12) ------------------------------


@pytest.mark.parametrize(("method", "template", "body"), HUMAN_ROUTES, ids=ROUTE_IDS)
def test_an_agent_credential_is_refused_on_every_human_route(
    client: TestClient,
    caller: Caller,
    app: psycopg.Connection,
    method: str,
    template: str,
    body: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> None:
    tenant = _create_tenant(client, caller)
    agent = _register(client)
    before, counts = _state(app, agent["agent_id"]), _tenant_counts(app, tenant["tenant_id"])
    cid = _cid()
    headers = {"Authorization": f"Bearer {agent['credential']['secret']}", "X-Correlation-ID": cid}

    response = _send(client, method, template, agent, body(agent), headers)

    assert (response.status_code, response.json()["code"]) == (403, "principal_type_not_allowed")
    (row,) = _audit(app, cid)
    assert (row["action"], str(row["tenant_id"])) == ("access.denied", tenant["tenant_id"])
    assert (row["actor_type"], str(row["actor_id"])) == ("agent", agent["agent_id"])
    assert row["metadata"]["reason"] == "principal_type_not_allowed"
    assert _security_events(app, cid) == []
    assert _state(app, agent["agent_id"]) == before
    # Only the access.denied row was added to the tenant.
    assert _tenant_counts(app, tenant["tenant_id"]) == (counts[0], counts[1], counts[2] + 1)
    if template == "/v1/tenants":
        assert _tenants_named(app, body(agent)["name"]) == 0  # type: ignore[index]


@pytest.mark.parametrize(("method", "template", "body"), HUMAN_ROUTES, ids=ROUTE_IDS)
def test_no_authorization_is_401_on_every_human_route(
    client: TestClient,
    caller: Caller,
    app: psycopg.Connection,
    method: str,
    template: str,
    body: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> None:
    _create_tenant(client, caller)
    agent = _register(client)
    before = _state(app, agent["agent_id"])
    cid = _cid()
    client.auth = None  # type: ignore[assignment]

    response = _send(client, method, template, agent, body(agent), {"X-Correlation-ID": cid})

    assert (response.status_code, response.json()["code"]) == (401, "unauthenticated")
    (event,) = _security_events(app, cid)
    assert event["reason"] == "missing_authorization"
    assert _audit(app, cid) == []
    assert _state(app, agent["agent_id"]) == before


# ---- M1-07 / M1-19: a tenant admin of B reaches nothing of tenant A (R17, §3.6) ---------------


@pytest.mark.parametrize(
    ("method", "template", "body"), AGENT_ROUTES, ids=["get", "patch", "rotate", "revoke"]
)
def test_another_tenants_admin_gets_404_and_changes_nothing_in_the_owner_tenant(
    client: TestClient,
    caller: Caller,
    app: psycopg.Connection,
    method: str,
    template: str,
    body: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> None:
    owner = _create_tenant(client, caller)
    victim = _register(client)
    attacker_tenant = _create_tenant(client, caller)  # the caller is now admin of this one only
    before, owner_counts = _state(app, victim["agent_id"]), _tenant_counts(app, owner["tenant_id"])
    cid = _cid()

    response = _send(client, method, template, victim, body(victim), {"X-Correlation-ID": cid})

    assert (response.status_code, response.json()["code"]) == (404, "not_found")
    assert victim["agent_id"] not in response.text
    (row,) = _audit(app, cid)
    assert (row["action"], str(row["tenant_id"])) == (
        "resource.not_found",
        attacker_tenant["tenant_id"],
    )
    assert _state(app, victim["agent_id"]) == before
    assert _tenant_counts(app, owner["tenant_id"]) == owner_counts
    # The victim's credential still works: nothing was rotated or revoked.
    me = client.get(
        "/v1/agents/me", headers={"Authorization": f"Bearer {victim['credential']['secret']}"}
    )
    assert me.status_code == 200, me.text


def test_another_tenants_agents_never_appear_in_a_list(client: TestClient, caller: Caller) -> None:
    _create_tenant(client, caller)
    foreign = {_register(client)["agent_id"] for _ in range(2)}
    _create_tenant(client, caller)
    mine = {_register(client)["agent_id"]}

    listed = client.get("/v1/agents", params={"limit": 100})

    assert listed.status_code == 200, listed.text
    assert {a["agent_id"] for a in listed.json()["data"]} == mine
    assert not foreign & {a["agent_id"] for a in listed.json()["data"]}


# ---- M1-07: a client-supplied tenant_id or other server-owned field (R18) ---------------------


@pytest.mark.parametrize(
    ("method", "template", "body", "params"),
    [
        ("PATCH", "/v1/agents/{agent_id}", {"name": "x", "tenant_id": "T"}, None),
        ("PATCH", "/v1/agents/{agent_id}", {"agent_id": "A"}, None),
        (
            "POST",
            "/v1/agents/{agent_id}/credentials/rotate",
            {"replaces_credential_id": "C", "tenant_id": "T"},
            None,
        ),
        ("POST", "/v1/agents/{agent_id}/revoke", {"tenant_id": "T"}, None),
        ("GET", "/v1/agents", None, {"tenant_id": "T"}),
        ("GET", "/v1/agents/{agent_id}", None, {"tenant_id": "T"}),
    ],
    ids=["patch", "patch-agent-id", "rotate", "revoke", "list-query", "get-query"],
)
def test_a_server_owned_field_is_refused_on_every_route_and_recorded_in_the_callers_tenant(
    client: TestClient,
    caller: Caller,
    app: psycopg.Connection,
    method: str,
    template: str,
    body: dict[str, str] | None,
    params: dict[str, str] | None,
) -> None:
    other = _create_tenant(client, caller)
    tenant = _create_tenant(client, caller)
    agent = _register(client)
    before, other_counts = _state(app, agent["agent_id"]), _tenant_counts(app, other["tenant_id"])
    fill = {
        "T": other["tenant_id"],
        "A": str(uuid.uuid4()),
        "C": agent["credential"]["credential_id"],
    }

    def resolve(values: dict[str, str] | None) -> dict[str, str] | None:
        return None if values is None else {k: fill.get(v, v) for k, v in values.items()}

    cid = _cid()
    response = _send(
        client, method, template, agent, resolve(body), {"X-Correlation-ID": cid}, resolve(params)
    )

    assert (response.status_code, response.json()["code"]) == (422, "forbidden_field")
    (row,) = _audit(app, cid)
    assert (row["action"], str(row["tenant_id"])) == ("request.rejected", tenant["tenant_id"])
    expected = sorted({k for k in (body or params or {}) if k in ("tenant_id", "agent_id")})
    assert row["metadata"]["forbidden_fields"] == expected
    assert other["tenant_id"] not in str(row["metadata"])
    assert _state(app, agent["agent_id"]) == before
    assert _tenant_counts(app, other["tenant_id"]) == other_counts


def test_a_tenantless_platform_admin_sending_tenant_id_writes_a_forbidden_field_event(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    cid = _cid()
    name = f"t-{uuid.uuid4().hex[:10]}"

    response = client.post(
        "/v1/tenants",
        json={"name": name, "tenant_id": str(uuid.uuid4())},
        headers={"X-Correlation-ID": cid},
    )

    assert (response.status_code, response.json()["code"]) == (422, "forbidden_field")
    assert _tenants_named(app, name) == 0
    assert _audit(app, cid) == []
    (event,) = _security_events(app, cid)
    assert event["reason"] == "forbidden_field"
    assert event["principal_type"] == "human"
    assert event["human_subject"] == caller.platform_subject


# ---- M1-19: a human token authorises no agent action, and holds only its database roles -------


def test_a_tenant_admin_token_on_the_agent_endpoint_is_refused(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    tenant = _create_tenant(client, caller)
    assert caller.tenant_subject is not None
    cid = _cid()

    response = client.get(
        "/v1/agents/me",
        headers={
            "Authorization": f"Bearer {token(caller.tenant_subject)}",
            "X-Correlation-ID": cid,
        },
    )

    assert (response.status_code, response.json()["code"]) == (403, "principal_type_not_allowed")
    (row,) = _audit(app, cid)
    assert (row["action"], str(row["tenant_id"])) == ("access.denied", tenant["tenant_id"])
    assert row["actor_type"] == "human"


@pytest.mark.parametrize(
    ("method", "template", "body"), AGENT_ROUTES, ids=["get", "patch", "rotate", "revoke"]
)
def test_a_platform_admin_without_a_membership_cannot_administer_any_agent(
    client: TestClient,
    caller: Caller,
    app: psycopg.Connection,
    method: str,
    template: str,
    body: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> None:
    """platform_admin is not tenant authority (ADR-059): refused before any lookup."""
    _create_tenant(client, caller)
    agent = _register(client)
    before = _state(app, agent["agent_id"])
    cid = _cid()
    headers = {"Authorization": f"Bearer {token(caller.platform_subject)}", "X-Correlation-ID": cid}

    response = _send(client, method, template, agent, body(agent), headers)

    assert response.status_code == 403, response.text
    assert response.json()["code"] in ("insufficient_role", "principal_type_not_allowed")
    assert _audit(app, cid) == []
    (event,) = _security_events(app, cid)
    assert event["human_subject"] == caller.platform_subject
    assert _state(app, agent["agent_id"]) == before


def test_an_approver_of_the_same_tenant_cannot_rotate_or_revoke(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    tenant = _create_tenant(client, caller)
    agent = _register(client)
    _, approver = seed_human(app, tenant_id=uuid.UUID(tenant["tenant_id"]), approver=True)
    before = _state(app, agent["agent_id"])

    for method, template, body in AGENT_ROUTES[1:]:
        cid = _cid()
        headers = {"Authorization": f"Bearer {token(approver)}", "X-Correlation-ID": cid}
        response = _send(client, method, template, agent, body(agent), headers)
        assert (response.status_code, response.json()["code"]) == (403, "insufficient_role")
        (row,) = _audit(app, cid)
        assert row["action"] == "access.denied"

    assert _state(app, agent["agent_id"]) == before


# ---- M1-08: no raw credential in logs or rows after a full flow -------------------------------


def test_a_full_identity_flow_leaves_no_raw_credential_or_token_in_logs_or_rows(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    """Create a tenant, register, use, fail, rotate, use the old and the new, put a credential
    in the path and the correlation header, revoke, then search every log line (formatted by
    the production JSON formatter, at DEBUG) and every row of every agentpay table."""
    handler = _CapturingHandler()
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        _create_tenant(client, caller)
        agent = _register(client)
        first = agent["credential"]["secret"]
        assert caller.tenant_subject is not None
        human_token = token(caller.tenant_subject)
        wrong = first[:-5] + ("AAAAA" if not first.endswith("AAAAA") else "BBBBB")
        assert client.get("/v1/agents/me", headers={"Authorization": f"Bearer {first}"}).is_success
        assert (
            client.get("/v1/agents/me", headers={"Authorization": f"Bearer {wrong}"}).status_code
            == 401
        )
        rotated = client.post(
            f"/v1/agents/{agent['agent_id']}/credentials/rotate",
            json={"replaces_credential_id": agent["credential"]["credential_id"]},
        )
        assert rotated.status_code == 201, rotated.text
        second = rotated.json()["credential"]["secret"]
        assert (
            client.get("/v1/agents/me", headers={"Authorization": f"Bearer {first}"}).status_code
            == 401
        )
        assert client.get("/v1/agents/me", headers={"Authorization": f"Bearer {second}"}).is_success
        client.get(f"/v1/agents/{second}", headers={"X-Correlation-ID": second})
        client.get(f"/v1/agents/x%3Ftoken={second}")
        # Not sent as an agent name: a name containing agp_ is refused (ADR-089, M2-13; see
        # the credential-shaped-name test below).
        revoked = client.post(f"/v1/agents/{agent['agent_id']}/revoke")
        assert revoked.status_code == 200, revoked.text
        assert (
            client.get("/v1/agents/me", headers={"Authorization": f"Bearer {second}"}).status_code
            == 401
        )
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)

    secrets = [first, second, wrong, human_token]
    # agp_ + 36-character UUID + _ is 41 characters; the 43 after it are the secret (which may
    # itself contain '_'). A log or row must hold neither the whole value nor the secret.
    fragments = [s[41:] for s in (first, second, wrong)] + [human_token.split(".")[2]]
    assert all(len(f) >= 43 for f in fragments)
    assert handler.lines, "nothing was logged, so the search below proves nothing"
    log = "\n".join(handler.lines)
    tables = [
        str(name)
        for (name,) in app.execute(
            "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'agentpay'"
        )
    ]
    assert {"agents", "agent_credentials", "audit_events", "security_events"} <= set(tables)
    dump = "\n".join(
        str(row[0])
        for table in tables
        for row in app.execute(
            f"SELECT t::text FROM agentpay.{table} t"  # noqa: S608 - names from pg_tables
        )
    )
    for haystack, where in ((log, "log"), (dump, "rows")):
        found = [s[:12] for s in secrets + fragments if s in haystack]
        assert found == [], f"raw credential material in {where}: {found}"


class _CapturingHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.setFormatter(JsonFormatter())
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


# ---- M2-13: credential-shaped names are refused and never echoed (ADR-089, QA-M1-O1) ----------

FULL_WIDTH_AGP_ = "".join(map(chr, (0xFF41, 0xFF47, 0xFF50, 0xFF3F)))  # NFKC folds it to agp_


@pytest.mark.parametrize("shape", ["x{m}agp_y", "AGP_{m}", "{m}aGp_", FULL_WIDTH_AGP_ + "{m}"])
def test_a_credential_shaped_name_is_refused_on_create_tenant_register_and_rename(
    client: TestClient, caller: Caller, app: psycopg.Connection, shape: str
) -> None:
    tenant = _create_tenant(client, caller)
    agent = _register(client)
    marker = uuid.uuid4().hex
    name = shape.format(m=marker)
    before_counts = _tenant_counts(app, tenant["tenant_id"])
    before_agent = _state(app, agent["agent_id"])
    handler = _CapturingHandler()
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        responses = [
            client.post("/v1/tenants", json={"name": name}),
            client.post("/v1/agents", json={"name": name, "scopes": ["purchase:read"]}),
            client.patch(f"/v1/agents/{agent['agent_id']}", json={"name": name}),
        ]
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)

    for response in responses:
        assert response.status_code == 422, response.text
        assert response.headers["content-type"].startswith("application/problem+json")
        body = response.json()
        assert body["code"] == "validation_error"
        assert [error["location"] for error in body["errors"]] == [["body", "name"]]
        assert marker not in response.text
        assert "agp_" not in response.text.casefold()
    assert _tenants_named(app, name) == 0
    assert _tenant_counts(app, tenant["tenant_id"]) == before_counts
    assert _state(app, agent["agent_id"]) == before_agent
    assert handler.lines, "nothing was logged, so the search below proves nothing"
    assert not [line for line in handler.lines if marker in line]
