"""QA for task M2-08: ``GET /v1/purchase-requests`` and ``GET /v1/purchase-requests/{id}``,
written from API_SPEC §1.5, §3.6, §6.15, §6.16, ADR-065, ADR-083 (2) and ADR-090, not from
the implementation.

Order is always checked against the documented key (``created_at`` descending, then the
request ID descending) computed here from the rows PostgreSQL holds; ties on ``created_at`` are
forced by the table owner so the tie-breaker and the cursor across a tie are really exercised.
Every refusal is checked for its effect too: nothing written, or exactly the audit row the
spec names.
"""

import base64
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from agentpay.infrastructure.settings import Settings

from .test_admin_endpoints_http import engine, seed_human, settings
from .test_create_purchase_request import Env, build_purchase_app, problem, purchase

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

PATH = "/v1/purchase-requests"
SOFT_HYPHEN, ZWJ, WORD_JOINER = chr(0x00AD), chr(0x200D), chr(0x2060)
NEVER_RETURNED = {"policy_snapshot", "request_hash", "idempotency_key", "snapshot", "id"}


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as client:
        yield Env(client, app)


def bearer(secret: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {secret}"}


def create(env: Env, secret: str | None = None, **overrides: Any) -> dict[str, Any]:
    response = env.post(purchase(**overrides), key=f"qa-{uuid.uuid4().hex}", secret=secret)
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def documented_order(rows: list[dict[str, Any]]) -> list[str]:
    """``created_at`` descending, then ID descending; PostgreSQL compares UUIDs byte-wise,
    which is the order of ``uuid.UUID.int``."""
    ordered = sorted(rows, key=lambda r: (r["created_at"], uuid.UUID(str(r["id"]))), reverse=True)
    return [str(row["id"]) for row in ordered]


def stored(env: Env, tenant_id: uuid.UUID | None = None) -> list[dict[str, Any]]:
    return env.rows(
        "SELECT id, agent_id, status, decision, created_at FROM agentpay.purchase_requests"
        " WHERE tenant_id = %s",
        tenant_id or env.tenant_id,
    )


def walk(env: Env, headers: dict[str, str], query: str = "", limit: int = 1) -> list[str]:
    seen: list[str] = []
    cursor = None
    for _ in range(200):
        url = f"{PATH}?limit={limit}{query}" + (f"&cursor={cursor}" if cursor else "")
        response = env.client.get(url, headers=headers)
        assert response.status_code == 200, response.text
        body = response.json()
        assert set(body) == {"data", "next_cursor"}
        assert len(body["data"]) <= limit
        if body["next_cursor"] is not None:
            assert len(body["data"]) == limit
        seen += [item["request_id"] for item in body["data"]]
        cursor = body["next_cursor"]
        if cursor is None:
            assert len(seen) == len(set(seen)), "a request appeared on two pages"
            return seen
    raise AssertionError("pagination did not end")


def first_cursor(env: Env, headers: dict[str, str], query: str = "") -> str:
    response = env.client.get(f"{PATH}?limit=1{query}", headers=headers)
    assert response.status_code == 200, response.text
    cursor = response.json()["next_cursor"]
    assert isinstance(cursor, str)
    return cursor


def encode(payload: Any, raw: str | None = None) -> str:
    text = raw if raw is not None else json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def decode(cursor: str) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(
        base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
    )
    return payload


def counts(env: Env) -> tuple[int, int]:
    audit = env.rows("SELECT count(*) AS n FROM agentpay.audit_events")[0]["n"]
    events = env.rows("SELECT count(*) AS n FROM agentpay.security_events")[0]["n"]
    return audit, events


def without_correlation(body: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in body.items() if key != "correlation_id"}


# --- visibility -------------------------------------------------------------------------------


def test_another_agents_request_is_the_same_404_as_an_unknown_id_and_is_audited(env: Env) -> None:
    other_agent, _, other_secret = env.register()
    theirs = create(env, secret=other_secret)["request_id"]
    mine = create(env)["request_id"]
    bodies = []
    for target in (theirs, str(uuid.uuid4())):
        response = env.client.get(f"{PATH}/{target}", headers=bearer(env.secret))
        body = problem(response, 404, "not_found")
        assert theirs not in response.text and other_agent not in response.text
        bodies.append(without_correlation(body))
    assert bodies[0] == bodies[1]
    rows = env.rows(
        "SELECT actor_type, actor_id, resource_type, resource_id FROM agentpay.audit_events"
        " WHERE tenant_id = %s AND action = 'resource.not_found' ORDER BY created_at, id",
        env.tenant_id,
    )
    assert len(rows) == 2
    assert all(str(row["actor_id"]) == env.agent_id for row in rows)
    assert rows[0]["resource_id"] == uuid.UUID(theirs)
    # The owner still reads it; the agent's own list never contains the other's request.
    assert env.client.get(f"{PATH}/{theirs}", headers=bearer(other_secret)).status_code == 200
    assert walk(env, bearer(env.secret)) == [mine]
    assert walk(env, bearer(other_secret)) == [theirs]


def test_agent_with_read_only_scope_lists_its_own_and_cannot_create(env: Env) -> None:
    _, _, read_only = env.register(scopes=["purchase:read"])
    create(env)
    assert env.client.get(PATH, headers=bearer(read_only)).json() == {
        "data": [],
        "next_cursor": None,
    }
    refused = env.post(purchase(), key="qa-read-only", secret=read_only)
    problem(refused, 403, "insufficient_scope")


@pytest.mark.parametrize("value", ["{own}", "{other}", "not-a-uuid", ""])
def test_agent_sending_agent_id_is_forbidden_whatever_the_value(env: Env, value: str) -> None:
    other_agent, _, other_secret = env.register()
    create(env, secret=other_secret)
    target = value.format(own=env.agent_id, other=other_agent)
    before = len(env.audit("request.rejected"))
    for url in (f"{PATH}?agent_id={target}", f"{PATH}?status=DENIED&agent_id={target}"):
        response = env.client.get(url, headers=bearer(env.secret))
        body = problem(response, 422, "forbidden_field")
        assert "data" not in body
        assert other_agent not in response.text
    assert len(env.audit("request.rejected")) == before + 2


def test_tenant_admin_and_approver_see_the_tenant_and_other_tenants_see_nothing(env: Env) -> None:
    _, _, other_secret = env.register()
    for secret in (env.secret, other_secret, env.secret):
        create(env, secret=secret)
    _, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    _, both = seed_human(env.app, tenant_id=env.tenant_id, tenant_admin=True, approver=True)
    expected = documented_order(stored(env))
    for subject in (env.admin, approver, both):
        assert walk(env, env.human(subject)) == expected
    elsewhere = Env(env.client, env.app)
    _, foreign_approver = seed_human(env.app, tenant_id=elsewhere.tenant_id, approver=True)
    for headers in (bearer(elsewhere.secret), elsewhere.human(foreign_approver)):
        assert walk(env, headers) == []
        for request_id in expected:
            problem(env.client.get(f"{PATH}/{request_id}", headers=headers), 404, "not_found")
    # A human filter naming another tenant's agent is an empty page, not a 404.
    response = env.client.get(
        f"{PATH}?agent_id={env.agent_id}", headers=elsewhere.human(elsewhere.admin)
    )
    assert response.status_code == 200
    assert response.json() == {"data": [], "next_cursor": None}


def test_human_without_a_qualifying_role_is_403_and_sees_nothing(env: Env) -> None:
    request_id = create(env)["request_id"]
    _, outsider = seed_human(env.app)
    _, platform = seed_human(env.app, platform_admin=True)
    for subject in (outsider, platform):
        for url in (PATH, f"{PATH}/{request_id}"):
            response = env.client.get(url, headers=env.human(subject))
            body = problem(response, 403, "insufficient_role")
            assert body["required_role"] == "approver"
            assert request_id not in response.text


def test_revoked_agent_cannot_read(env: Env) -> None:
    request_id = create(env)["request_id"]
    revoked = env.client.post(f"/v1/agents/{env.agent_id}/revoke", headers=env.human(env.admin))
    assert revoked.status_code == 200, revoked.text
    for url in (PATH, f"{PATH}/{request_id}"):
        assert env.client.get(url, headers=bearer(env.secret)).status_code == 401
    # The tenant's humans still see the history.
    assert walk(env, env.human(env.admin)) == [request_id]


# --- representation ---------------------------------------------------------------------------


def test_detail_and_list_equal_the_creation_body_for_every_outcome(env: Env) -> None:
    created = [env.post(purchase(), key="qa-no-policy")]  # DENY POLICY_NOT_CONFIGURED
    env.put_policy()
    created += [
        env.post(purchase(amount_minor=2_000_000), key="qa-authorize"),
        env.post(
            purchase(amount_minor=3_000_000, description="Ünïcode — “quoted” ✓ <b>x</b>"),
            key="qa-approval",
        ),
        env.post(purchase(merchant_id="merchant-unknown-demo", currency="usd"), key="qa-deny"),
    ]
    assert [r.status_code for r in created] == [201] * 4
    assert created[0].json()["policy_version_id"] is None
    assert created[0].json()["reason_codes"] == ["POLICY_NOT_CONFIGURED"]
    # A later policy version must not change what an earlier request reports.
    env.put_policy(base_version=1, maximum=7_000_000)
    by_id = {r.json()["request_id"]: r for r in created}
    for headers in (bearer(env.secret), env.human(env.admin)):
        for request_id, response in by_id.items():
            detail = env.client.get(f"{PATH}/{request_id}", headers=headers)
            assert detail.status_code == 200
            assert detail.headers["content-type"].startswith("application/json")
            assert detail.content == response.content
            assert not NEVER_RETURNED & set(detail.json())
        listed = env.client.get(PATH, headers=headers).json()["data"]
        assert {item["request_id"]: item for item in listed} == {
            request_id: response.json() for request_id, response in by_id.items()
        }
        for item in listed:
            assert not NEVER_RETURNED & set(item)
            assert type(item["amount_minor"]) is int
    assert created[1].json()["policy_version"] == 1


def test_successful_reads_and_pagination_write_nothing(env: Env) -> None:
    ids = [create(env)["request_id"] for _ in range(3)]
    _, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    before = counts(env)
    for headers in (bearer(env.secret), env.human(env.admin), env.human(approver)):
        walk(env, headers)
        walk(env, headers, "&status=APPROVED&decision=AUTHORIZE")
        for request_id in ids:
            assert env.client.get(f"{PATH}/{request_id}", headers=headers).status_code == 200
    assert counts(env) == before


# --- filters and order ------------------------------------------------------------------------


def test_filters_narrow_by_status_decision_and_agent(env: Env) -> None:
    other_agent, _, other_secret = env.register()
    env.put_policy()
    made = [
        create(env, amount_minor=2_000_000),
        create(env, amount_minor=3_000_000),
        create(env, merchant_id="merchant-unknown-demo"),
        create(env, secret=other_secret),  # other agent has no policy: DENY
    ]
    rows = stored(env)
    admin = env.human(env.admin)

    def expect(**match: str) -> list[str]:
        return documented_order([r for r in rows if all(str(r[k]) == v for k, v in match.items())])

    cases = {
        "&status=DENIED": expect(status="DENIED"),
        "&decision=DENY": expect(decision="DENY"),
        "&decision=REQUIRE_HUMAN_APPROVAL": expect(decision="REQUIRE_HUMAN_APPROVAL"),
        f"&agent_id={other_agent}": expect(agent_id=other_agent),
        f"&agent_id={env.agent_id}&decision=DENY": expect(agent_id=env.agent_id, decision="DENY"),
        "&status=AUTHORIZED": [],
        "&status=APPROVED&decision=REQUIRE_HUMAN_APPROVAL": [],
    }
    for query, expected in cases.items():
        assert walk(env, admin, query) == expected, query
    assert len(cases["&decision=DENY"]) == 2
    # An agent's filters narrow its own requests only.
    assert walk(env, bearer(env.secret), "&decision=DENY") == [made[2]["request_id"]]
    assert walk(env, bearer(other_secret), "&decision=DENY") == [made[3]["request_id"]]
    for query in ("status=denied", "decision=deny", "status=", "decision=", "status=DENIED%20"):
        problem(env.client.get(f"{PATH}?{query}", headers=admin), 422, "validation_error")
    for query in ("status=DENIED&status=APPROVED", f"agent_id={env.agent_id.upper()}"):
        problem(env.client.get(f"{PATH}?{query}", headers=admin), 422, "validation_error")


def test_order_uses_request_id_when_created_at_ties(env: Env, migrator: psycopg.Connection) -> None:
    _, _, other_secret = env.register()
    ids = [
        create(env, secret=env.secret if n % 2 else other_secret)["request_id"] for n in range(7)
    ]
    tie = datetime(2026, 12, 1, 9, 0, 0, 123456, tzinfo=UTC)
    # Five more requests, copies of the first five under new ids, share one earlier instant; the
    # seven created ones keep their real, later times. From M4 the reopen trigger refuses any
    # UPDATE of a DENIED row (DATA_MODEL §18.4), so the tie is inserted, not written over.
    tied = [str(uuid.uuid4()) for _ in range(5)]
    for source, copy in zip(ids[:5], tied, strict=True):
        migrator.execute(
            "INSERT INTO agentpay.purchase_requests (id, tenant_id, agent_id, merchant_id,"
            " amount_minor, currency, purpose, description, status, decision, reason_codes,"
            " policy_version_id, policy_snapshot, request_hash, created_at, updated_at,"
            " expires_at)"
            " SELECT %s, tenant_id, agent_id, merchant_id, amount_minor, currency, purpose,"
            " description, status, decision, reason_codes, policy_version_id, policy_snapshot,"
            " request_hash, %s, %s, expires_at FROM agentpay.purchase_requests WHERE id = %s",
            (uuid.UUID(copy), tie, tie, uuid.UUID(source)),
        )
    rows = stored(env)
    assert len(rows) == 12
    assert sum(1 for r in rows if r["created_at"] == tie) == 5
    expected = documented_order(rows)
    assert expected[7:] == sorted(tied, key=uuid.UUID, reverse=True)
    admin = env.human(env.admin)
    for limit in (1, 2, 3, 100):
        assert walk(env, admin, limit=limit) == expected
    own = documented_order([r for r in rows if str(r["agent_id"]) == env.agent_id])
    for limit in (1, 2):
        assert walk(env, bearer(env.secret), limit=limit) == own


def test_limit_bounds_and_default(env: Env, migrator: psycopg.Connection) -> None:
    create(env)
    # 51 more rows by copying one request: the default page size is the subject, not creation.
    migrator.execute(
        "INSERT INTO agentpay.purchase_requests (id, tenant_id, agent_id, merchant_id,"
        " amount_minor, currency, purpose, description, status, decision, reason_codes,"
        " policy_version_id, policy_snapshot, request_hash, created_at, updated_at)"
        " SELECT gen_random_uuid(), tenant_id, agent_id, merchant_id,"
        " amount_minor, currency, purpose, description, status, decision, reason_codes,"
        " policy_version_id, policy_snapshot, request_hash, created_at, updated_at"
        " FROM agentpay.purchase_requests, generate_series(1, 51)"
        " WHERE tenant_id = %s",
        (env.tenant_id,),
    )
    admin = env.human(env.admin)
    default = env.client.get(PATH, headers=admin).json()
    assert len(default["data"]) == 50 and default["next_cursor"] is not None
    full = env.client.get(f"{PATH}?limit=100", headers=admin).json()
    assert len(full["data"]) == 52 and full["next_cursor"] is None
    assert [i["request_id"] for i in full["data"]] == documented_order(stored(env))
    assert len(env.client.get(f"{PATH}?limit=1", headers=admin).json()["data"]) == 1
    for value in ("0", "101", "-1", "+1", "1.0", "1e1", "%201", "", "abc", "99999999999999999999"):
        response = env.client.get(f"{PATH}?limit={value}", headers=admin)
        problem(response, 422, "validation_error")
    problem(env.client.get(f"{PATH}?limit=1&limit=2", headers=admin), 422, "validation_error")


# --- cursors ----------------------------------------------------------------------------------


def test_cursor_is_bound_to_every_filter(env: Env) -> None:
    other_agent, _, other_secret = env.register()
    for secret in (env.secret, env.secret, other_secret, other_secret):
        create(env, secret=secret)
    admin = env.human(env.admin)
    issued = {
        "": first_cursor(env, admin),
        "&decision=DENY": first_cursor(env, admin, "&decision=DENY"),
        f"&agent_id={other_agent}": first_cursor(env, admin, f"&agent_id={other_agent}"),
    }
    variants = [
        "",
        "&status=DENIED",
        "&decision=DENY",
        "&decision=AUTHORIZE",
        f"&agent_id={other_agent}",
        f"&agent_id={env.agent_id}",
        "&status=DENIED&decision=DENY",
    ]
    for issued_for, cursor in issued.items():
        for used_with in variants:
            response = env.client.get(f"{PATH}?limit=1{used_with}&cursor={cursor}", headers=admin)
            if used_with == issued_for:
                assert response.status_code == 200, (issued_for, used_with)
            else:
                body = problem(response, 400, "invalid_cursor")
                assert cursor not in response.text
                assert body.get("detail") is None or cursor not in body["detail"]
    # An agent cannot use a human's agent-filtered cursor to reach another agent's requests.
    problem(
        env.client.get(
            f"{PATH}?cursor={issued[f'&agent_id={other_agent}']}", headers=bearer(env.secret)
        ),
        400,
        "invalid_cursor",
    )


def test_cursors_of_other_lists_and_tampered_cursors_are_refused(env: Env) -> None:
    for _ in range(2):
        create(env)
    env.register()
    env.put_policy()
    env.put_policy(base_version=1, maximum=7_000_000)
    admin = env.human(env.admin)
    agent_cursor = env.client.get("/v1/agents?limit=1", headers=admin).json()["next_cursor"]
    versions = env.client.get(
        f"/v1/agents/{env.agent_id}/policies/versions?limit=1", headers=admin
    ).json()["next_cursor"]
    good = first_cursor(env, admin)
    payload = decode(good)
    assert set(payload) == {"v", "c", "i", "s", "d", "a"}

    def edited(**changes: Any) -> str:
        return encode({**payload, **changes})

    extra = dict(payload, x=1)
    tampered = [
        agent_cursor,
        versions,
        good[:-1],
        good + "A",
        good + "=",
        good.upper(),
        good.replace("-", "+").replace("_", "/") + "+/",
        "A" * 257,
        "%00",
        edited(v=2),
        edited(v="1"),
        edited(v=True),
        edited(c="2026-12-18T10:05:00Z"),
        edited(c="2026-12-18 10:05:00.000000+00:00"),
        edited(c=1734515100),
        edited(i=payload["i"].upper()),
        edited(i="not-a-uuid"),
        edited(i=None),
        edited(s="denied"),
        edited(d="MAYBE"),
        edited(a="not-a-uuid"),
        edited(a=str(uuid.uuid4()).upper()),
        encode(extra),
        encode({k: v for k, v in payload.items() if k != "a"}),
        encode(None, raw=json.dumps(payload)[:-1] + ',"v":1}'),
        encode(None, raw=json.dumps(payload).replace('"v": 1', '"v": 1.0')),
        encode(None, raw=json.dumps(payload).replace('"v": 1', '"v": NaN')),
        encode([payload]),
        encode("text"),
        base64.urlsafe_b64encode(b"\xff\xfe\x00").decode().rstrip("="),
    ]
    before = counts(env)
    for cursor in tampered:
        assert cursor is not None
        response = env.client.get(f"{PATH}?limit=1&cursor={cursor}", headers=admin)
        if response.status_code == 422:
            # Only a cursor that is not even a single query value may stop at validation.
            assert cursor in ("%00",), cursor
            continue
        problem(response, 400, "invalid_cursor")
        assert cursor not in response.text or len(cursor) < 3
    assert counts(env) == before


def test_a_cursor_never_crosses_the_principals_scope(env: Env) -> None:
    for _ in range(3):
        create(env)
    elsewhere = Env(env.client, env.app)
    foreign = [create(elsewhere)["request_id"] for _ in range(2)]
    stolen = first_cursor(env, env.human(env.admin))
    position = decode(stolen)
    far_future = encode(
        {**position, "c": "9999-12-31T23:59:59.999999Z", "i": str(uuid.UUID(int=2**128 - 1))}
    )
    expected_foreign = documented_order(stored(elsewhere))
    for headers in (elsewhere.human(elsewhere.admin), bearer(elsewhere.secret)):
        for cursor in (stolen, far_future):
            response = env.client.get(f"{PATH}?limit=100&cursor={cursor}", headers=headers)
            assert response.status_code == 200, response.text
            returned = [item["request_id"] for item in response.json()["data"]]
            assert set(returned) <= set(foreign)
            assert {item["tenant_id"] for item in response.json()["data"]} <= {
                str(elsewhere.tenant_id)
            }
        response = env.client.get(f"{PATH}?limit=100&cursor={far_future}", headers=headers)
        assert [item["request_id"] for item in response.json()["data"]] == expected_foreign
    # An agent's edited cursor stays inside its own requests.
    _, _, sibling = env.register()
    sibling_request = create(env, secret=sibling)["request_id"]
    response = env.client.get(f"{PATH}?limit=100&cursor={far_future}", headers=bearer(env.secret))
    own = {item["request_id"] for item in response.json()["data"]}
    assert sibling_request not in own and len(own) == 3


def test_detail_rejects_query_parameters(env: Env) -> None:
    request_id = create(env)["request_id"]
    for query in ("x=1", "cursor=abc", "limit=1"):
        response = env.client.get(f"{PATH}/{request_id}?{query}", headers=env.human(env.admin))
        problem(response, 422, "validation_error")
    response = env.client.get(
        f"{PATH}/{request_id}?agent_id={env.agent_id}", headers=bearer(env.secret)
    )
    assert response.status_code == 422
    assert request_id not in response.text


# --- ADR-090 extension to purpose and description ---------------------------------------------


@pytest.mark.parametrize("field", ["purpose", "description"])
@pytest.mark.parametrize(
    "text",
    [
        f"pay ag{SOFT_HYPHEN}p_ now",
        f"pay ag{ZWJ}p_ now",
        f"pay a{WORD_JOINER}gp_ now",
        "pay " + "".join(map(chr, (0xFF41, 0xFF47, 0xFF50, 0xFF3F))) + " now",
        f"pay AG{SOFT_HYPHEN}P_ now",
        f"pay ag{chr(0xE0001)}p_ now",
    ],
)
def test_hidden_credential_prefix_is_refused_and_nothing_is_written(
    env: Env, field: str, text: str
) -> None:
    before = counts(env)
    response = env.post(purchase(**{field: text}), key=f"qa-{uuid.uuid4().hex}")
    problem(response, 422, "validation_error")
    assert env.purchases() == []
    assert env.records() == []
    assert env.audit("purchase_request.created") == []
    assert counts(env)[1] == before[1]


def test_invisible_characters_without_the_prefix_are_stored_unchanged(env: Env) -> None:
    text = f"co{SOFT_HYPHEN}operate on a{ZWJ}p-sized order"
    created = create(env, purpose=text, description=f"emoji \U0001f469{ZWJ}\U0001f4bb ok")
    assert created["purpose"] == text
    row = env.rows(
        "SELECT purpose FROM agentpay.purchase_requests WHERE id = %s",
        uuid.UUID(created["request_id"]),
    )
    assert row[0]["purpose"] == text
