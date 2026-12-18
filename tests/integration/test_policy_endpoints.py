"""Policy endpoints over HTTP against the migrated schema, as ``agentpay_app`` (task M2-04b;
API_SPEC §6.11-§6.13, §13.1; DATA_MODEL §16.3, §16.9, §16.12).

Wired as ``apps.api.main.build_app`` wires it, with real ES256 human tokens. Each outcome is
checked in the response and in the rows PostgreSQL holds: versions 1..n with no gaps,
``current_version`` on the newest, one ``policy.version_created`` row written by the same
transaction as its version (same ``xmin``), and nothing written for a refused or identical
``PUT``.
"""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from agentpay.domain.canonical import policy_content_hash
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
    policy_services,
)

from .test_admin_endpoints_http import KEY, engine, seed_human, settings, token

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

MAX_WIRE = 2**53 - 1


async def _reachable() -> None:
    return None


def _app(settings: Settings, engine: sa.Engine) -> FastAPI:
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    return create_app(
        settings,
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth_services(
            uow,
            keyring,
            metrics.security_events,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
            human_verifier=human_token_verifier_from_settings(settings, SystemClock()),
        ),
        identity_admin=identity_admin_services(
            uow, keyring, metrics.rejection_record_failures, metrics.security_events
        ),
        policies=policy_services(uow, metrics.rejection_record_failures, metrics.security_events),
    )


class Env:
    """A fresh tenant with a tenant admin and one registered agent."""

    def __init__(self, client: TestClient, app: psycopg.Connection) -> None:
        self.client = client
        self.app = app
        _, platform = seed_human(app, platform_admin=True)
        response = client.post(
            "/v1/tenants",
            json={"name": f"Policy {uuid.uuid4().hex[:10]}"},
            headers=self.bearer(platform),
        )
        assert response.status_code == 201, response.text
        self.tenant_id = uuid.UUID(response.json()["tenant_id"])
        self.admin_id, self.admin = seed_human(app, tenant_id=self.tenant_id, tenant_admin=True)
        self.agent_id, self.agent_credential = self.register()

    @staticmethod
    def bearer(subject: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token(subject)}"}

    def register(self) -> tuple[str, str]:
        response = self.client.post(
            "/v1/agents",
            json={"name": f"agent-{uuid.uuid4().hex[:8]}", "scopes": ["purchase:read"]},
            headers=self.bearer(self.admin),
        )
        assert response.status_code == 201, response.text
        body = response.json()
        return body["agent_id"], body["credential"]["secret"]

    def put(
        self, body: dict[str, Any], agent_id: str | None = None, **headers: str
    ) -> Any:  # httpx Response
        return self.client.put(
            f"/v1/agents/{agent_id or self.agent_id}/policies",
            json=body,
            headers={**self.bearer(self.admin), **headers},
        )

    def get(self, path: str, agent_id: str | None = None, subject: str | None = None) -> Any:
        return self.client.get(
            f"/v1/agents/{agent_id or self.agent_id}/policies{path}",
            headers=self.bearer(subject or self.admin),
        )

    def rows(self, sql: str, *params: object) -> list[dict[str, Any]]:
        with self.app.cursor(row_factory=dict_row) as cursor:
            return cursor.execute(sql, params).fetchall()

    def versions(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT *, xmin::text AS tx FROM agentpay.policy_versions"
            " WHERE tenant_id = %s AND agent_id = %s ORDER BY version",
            self.tenant_id,
            uuid.UUID(self.agent_id),
        )

    def policy_audit(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT *, xmin::text AS tx FROM agentpay.audit_events"
            " WHERE tenant_id = %s AND action = 'policy.version_created' ORDER BY created_at",
            self.tenant_id,
        )


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(_app(settings, engine), raise_server_exceptions=False) as client:
        yield Env(client, app)


def _doc(base_version: int | None, maximum: int = 8_000_000, **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "limits": [
            {
                "currency": "INR",
                "per_transaction_max_minor": maximum,
                "daily_limit_minor": 15_000_000,
                "approval_threshold_minor": 2_500_000,
            }
        ],
        "allowed_merchants": ["merchant-flipkart-demo", "merchant-amazon-demo"],
        "base_version": base_version,
    }
    body.update(extra)
    return body


def _problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    return body


# ---- PUT -------------------------------------------------------------------------------------


def test_versions_are_1_to_n_with_no_gaps_each_audited_in_its_transaction(env: Env) -> None:
    bodies = []
    for base, maximum in ((None, 8_000_000), (1, 9_000_000), (2, 7_000_000)):
        response = env.put(_doc(base, maximum))
        assert response.status_code == 201, response.text
        assert response.headers["location"] == f"/v1/agents/{env.agent_id}/policies/current"
        bodies.append(response.json())

    assert [b["version"] for b in bodies] == [1, 2, 3]
    assert len({b["policy_id"] for b in bodies}) == 1
    rows = env.versions()
    assert [r["version"] for r in rows] == [1, 2, 3]
    assert [str(r["id"]) for r in rows] == [b["policy_version_id"] for b in bodies]
    [policy] = env.rows(
        "SELECT * FROM agentpay.spending_policies WHERE agent_id = %s", uuid.UUID(env.agent_id)
    )
    assert (str(policy["id"]), policy["current_version"]) == (bodies[0]["policy_id"], 3)
    audit = env.policy_audit()
    assert [a["tx"] for a in audit] == [r["tx"] for r in rows]
    for row, event in zip(rows, audit, strict=True):
        assert (event["actor_type"], event["actor_id"]) == ("human", env.admin_id)
        assert (event["resource_type"], event["resource_id"]) == ("policy_version", row["id"])
        assert event["metadata"] == {
            "agent_id": env.agent_id,
            "policy_id": bodies[0]["policy_id"],
            "version": row["version"],
            "content_hash": bytes(row["content_hash"]).hex(),
        }
        assert row["created_by"] == env.admin_id
        assert row["effective_at"] == row["created_at"]
    # DM-9: every version has its limits.
    limits = env.rows(
        "SELECT policy_version_id, count(*) AS n FROM agentpay.policy_limits"
        " WHERE tenant_id = %s GROUP BY 1",
        env.tenant_id,
    )
    assert {r["policy_version_id"]: r["n"] for r in limits} == {r["id"]: 1 for r in rows}


def test_the_response_and_stored_hash_follow_the_canonical_document(env: Env) -> None:
    valid_until = (datetime.now(UTC) + timedelta(days=30)).replace(microsecond=123456)
    body = _doc(
        None,
        blocked_merchants=["merchant-z-demo"],
        # Another offset on purpose: stored and answered in UTC.
        valid_until=valid_until.astimezone(timezone(timedelta(hours=5, minutes=30))).isoformat(),
    )
    body["limits"].append(
        {
            "currency": "usd",
            "per_transaction_max_minor": MAX_WIRE,
            "daily_limit_minor": MAX_WIRE,
            "approval_threshold_minor": 0,
        }
    )

    response = env.put(body)

    assert response.status_code == 201, response.text
    got = response.json()
    stamp = valid_until.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    assert got["limits"] == [
        {
            "currency": "INR",
            "per_transaction_max_minor": 8_000_000,
            "approval_threshold_minor": 2_500_000,
            "daily_limit_minor": 15_000_000,
        },
        {
            "currency": "USD",
            "per_transaction_max_minor": MAX_WIRE,
            "approval_threshold_minor": 0,
            "daily_limit_minor": MAX_WIRE,
        },
    ]
    assert got["allowed_merchants"] == ["merchant-amazon-demo", "merchant-flipkart-demo"]
    assert got["blocked_merchants"] == ["merchant-z-demo"]
    assert (got["valid_until"], got["is_expired"]) == (stamp, False)
    assert got["created_by"] == {"actor_type": "human", "actor_id": str(env.admin_id)}
    assert got["effective_at"] == got["created_at"]
    canonical = {
        "allowed_merchants": got["allowed_merchants"],
        "blocked_merchants": got["blocked_merchants"],
        "limits": [{k: limit[k] for k in sorted(limit)} for limit in got["limits"]],
        "valid_until": stamp,
    }
    [row] = env.versions()
    assert bytes(row["content_hash"]) == policy_content_hash(canonical)
    assert env.get("/current").json() == got


@pytest.mark.parametrize("base_version", [None, 1, 99])
def test_identical_document_is_200_and_creates_nothing(env: Env, base_version: int | None) -> None:
    first = env.put(_doc(None))
    assert first.status_code == 201
    # Same content in another spelling: merchant order and currency case.
    again = _doc(base_version)
    again["allowed_merchants"].reverse()
    again["limits"][0]["currency"] = "inr"

    response = env.put(again)

    assert response.status_code == 200, response.text
    assert response.json() == first.json()
    assert len(env.versions()) == 1
    assert len(env.policy_audit()) == 1


def test_stale_base_version_is_409_with_the_current_version(env: Env) -> None:
    assert env.put(_doc(None)).status_code == 201
    assert env.put(_doc(1, 9_000_000)).status_code == 201

    body = _problem(env.put(_doc(1, 7_000_000)), 409, "policy_version_conflict")

    assert body["current_version"] == 2
    assert [r["version"] for r in env.versions()] == [1, 2]
    assert len(env.policy_audit()) == 2


def test_a_base_version_for_an_agent_without_policy_is_409_with_null(env: Env) -> None:
    body = _problem(env.put(_doc(1)), 409, "policy_version_conflict")

    assert body["current_version"] is None
    assert env.versions() == []
    assert (
        env.rows(
            "SELECT * FROM agentpay.spending_policies WHERE agent_id = %s", uuid.UUID(env.agent_id)
        )
        == []
    )


def test_a_revoked_agent_is_409_and_a_suspended_one_gets_versions(env: Env) -> None:
    suspended, _ = env.register()
    patch = env.client.patch(
        f"/v1/agents/{suspended}", json={"status": "SUSPENDED"}, headers=env.bearer(env.admin)
    )
    assert patch.status_code == 200
    assert env.put(_doc(None), agent_id=suspended).status_code == 201

    revoke = env.client.post(f"/v1/agents/{env.agent_id}/revoke", headers=env.bearer(env.admin))
    assert revoke.status_code == 200
    _problem(env.put(_doc(None)), 409, "agent_revoked")
    assert env.versions() == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b["limits"][0].update(per_transaction_max_minor="8000000"),
        lambda b: b["limits"][0].update(per_transaction_max_minor=True),
        lambda b: b["limits"][0].update(daily_limit_minor=None),
        lambda b: b["limits"][0].update(approval_threshold_minor=[1]),
        lambda b: b["limits"][0].update(per_transaction_max_minor=MAX_WIRE + 1),
        lambda b: b["limits"][0].update(approval_threshold_minor=8_000_001),
        lambda b: b["limits"][0].update(currency="EUR"),
        lambda b: b["limits"][0].update(extra=1),
        lambda b: b.update(limits=[]),
        lambda b: b.update(allowed_merchants=[]),
        lambda b: b.update(allowed_merchants=["Bad Merchant"]),
        lambda b: b.update(blocked_merchants=["merchant-amazon-demo"]),
        lambda b: b.update(valid_until="2020-01-01T00:00:00Z"),
        lambda b: b.update(valid_until="2099-01-01T00:00:00"),
        lambda b: b.update(valid_until=4102444800),
        lambda b: b.update(base_version="1"),
        lambda b: b.pop("base_version"),
        lambda b: b.update(allowed_currencies=["INR"]),
    ],
)
def test_invalid_documents_are_422_validation_error_and_write_nothing(
    env: Env, mutate: Any
) -> None:
    body = _doc(None)
    mutate(body)

    _problem(env.put(body), 422, "validation_error")

    assert env.versions() == []


@pytest.mark.parametrize("token_text", ["8000000.0", "8e6", "8000000E0"])
def test_a_number_with_a_fraction_or_exponent_is_422(env: Env, token_text: str) -> None:
    raw = (
        '{"limits":[{"currency":"INR","per_transaction_max_minor":' + token_text + ","
        '"daily_limit_minor":15000000,"approval_threshold_minor":0}],'
        '"allowed_merchants":["merchant-amazon-demo"],"base_version":null}'
    )
    response = env.client.put(
        f"/v1/agents/{env.agent_id}/policies",
        content=raw,
        headers={**env.bearer(env.admin), "Content-Type": "application/json"},
    )
    _problem(response, 422, "validation_error")
    assert env.versions() == []


@pytest.mark.parametrize(
    "field", ["version", "policy_id", "content_hash", "created_by", "status", "tenant_id"]
)
def test_server_owned_fields_are_forbidden(env: Env, field: str) -> None:
    body = _problem(env.put(_doc(None, **{field: 1})), 422, "forbidden_field")
    assert body["errors"][0]["location"] == ["body", field]
    assert env.versions() == []


def test_an_idempotency_key_is_refused(env: Env) -> None:
    _problem(env.put(_doc(None), **{"Idempotency-Key": "k-1"}), 400, "idempotency_not_supported")
    assert env.versions() == []


def test_unknown_other_tenant_and_malformed_agents_are_404(env: Env) -> None:
    other = Env(env.client, env.app)
    for agent_id in (str(uuid.uuid4()), other.agent_id, "not-a-uuid"):
        _problem(env.put(_doc(None), agent_id=agent_id), 404, "not_found")
        _problem(env.get("/current", agent_id=agent_id), 404, "not_found")
        _problem(env.get("/versions", agent_id=agent_id), 404, "not_found")
    assert other.versions() == []


# ---- who may call ----------------------------------------------------------------------------


def test_an_approver_is_refused_on_every_policy_route(env: Env) -> None:
    _, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    headers = env.bearer(approver)
    base = f"/v1/agents/{env.agent_id}/policies"
    for response in (
        env.client.put(base, json=_doc(None), headers=headers),
        env.client.get(f"{base}/current", headers=headers),
        env.client.get(f"{base}/versions", headers=headers),
    ):
        _problem(response, 403, "insufficient_role")
    assert env.versions() == []


def test_an_agent_is_refused_on_every_policy_route(env: Env) -> None:
    headers = {"Authorization": f"Bearer {env.agent_credential}"}
    base = f"/v1/agents/{env.agent_id}/policies"
    for response in (
        env.client.put(base, json=_doc(None), headers=headers),
        env.client.get(f"{base}/current", headers=headers),
        env.client.get(f"{base}/versions", headers=headers),
    ):
        _problem(response, 403, "principal_type_not_allowed")
    assert env.versions() == []


# ---- GET -------------------------------------------------------------------------------------


def test_current_is_policy_not_found_until_the_first_version(env: Env) -> None:
    _problem(env.get("/current"), 404, "policy_not_found")
    created = env.put(_doc(None)).json()
    assert env.get("/current").json() == created


def test_a_revoked_agents_policy_stays_readable(env: Env) -> None:
    created = env.put(_doc(None)).json()
    env.client.post(f"/v1/agents/{env.agent_id}/revoke", headers=env.bearer(env.admin))
    assert env.get("/current").json() == created
    assert env.get("/versions").json()["data"] == [created]


def test_history_pages_newest_first_with_a_cursor(env: Env) -> None:
    assert env.get("/versions").json() == {"data": [], "next_cursor": None}
    base = None
    for maximum in range(3_000_000, 3_000_005):
        base = env.put(_doc(base, maximum)).json()["version"]

    first = env.get("/versions?limit=2").json()
    second = env.get(f"/versions?limit=2&cursor={first['next_cursor']}").json()
    last = env.get(f"/versions?limit=2&cursor={second['next_cursor']}").json()

    assert [v["version"] for v in first["data"]] == [5, 4]
    assert [v["version"] for v in second["data"]] == [3, 2]
    assert [v["version"] for v in last["data"]] == [1]
    assert last["next_cursor"] is None


@pytest.mark.parametrize("query", ["?cursor=!!", "?cursor=eyJ2IjoxfQ"])
def test_a_bad_cursor_is_400(env: Env, query: str) -> None:
    _problem(env.get(f"/versions{query}"), 400, "invalid_cursor")


@pytest.mark.parametrize("query", ["?limit=0", "?limit=101", "?limit=1.0", "?order=asc"])
def test_bad_history_queries_are_422(env: Env, query: str) -> None:
    _problem(env.get(f"/versions{query}"), 422, "validation_error")
