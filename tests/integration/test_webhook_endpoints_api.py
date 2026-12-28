"""The six webhook-endpoint routes over HTTP against the migrated schema, as ``agentpay_app``
(task M8-06b; API_SPEC §21.2-§21.5, §21.11; DATA_MODEL §22.6; ADR-179, ADR-185, ADR-187).

Wired as ``apps.api.main.build_app`` wires the identity and webhook services, with real ES256
human tokens and agent credentials. Checks every status code of §21.3-§21.5 that this wiring can
produce (``429``/``503 rate_limit_unavailable`` are the limiter's, covered in
``tests/unit/test_rate_limits.py``); the secret appears only in the two ``201`` bodies and is
stored only as a ciphertext that opens under the row's AAD; audit rows carry ``url_host`` and
never the URL or the secret; disable cancels ``PENDING`` deliveries in the same transaction.
"""

import json
import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from agentpay.domain.secret import Secret
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.infrastructure.webhook_secret_box import WebhookSecretBox
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
    webhook_services,
)

from .test_admin_endpoints_http import KEY, engine, seed_human, settings, token

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

BASE = "/v1/webhook-endpoints"
BOX_KEY = bytes(range(32))
BOX = WebhookSecretBox("it-1", Secret(BOX_KEY))
EVENT_TYPES = ["purchase_request.created", "execution.succeeded", "execution.failed"]
SECRET_SHAPE = r"whsec_[A-Za-z0-9_-]{43}"  # noqa: S105 - a pattern, not a secret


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
        webhooks=webhook_services(
            uow,
            BOX,
            metrics.rejection_record_failures,
            metrics.security_events,
            local_hosts=frozenset(),
        ),
    )


class Tenant:
    """A fresh tenant with a tenant admin, an approver-only human and one agent."""

    def __init__(self, client: TestClient, app: psycopg.Connection) -> None:
        self.client = client
        self.app = app
        _, platform = seed_human(app, platform_admin=True)
        response = client.post(
            "/v1/tenants",
            json={"name": f"Hooks {uuid.uuid4().hex[:10]}"},
            headers=self.human(platform),
        )
        assert response.status_code == 201, response.text
        self.tenant_id = uuid.UUID(response.json()["tenant_id"])
        _, self.admin = seed_human(app, tenant_id=self.tenant_id, tenant_admin=True)
        _, self.approver = seed_human(app, tenant_id=self.tenant_id, approver=True)
        response = client.post(
            "/v1/agents",
            json={"name": f"agent-{uuid.uuid4().hex[:8]}", "scopes": ["purchase:create"]},
            headers=self.human(self.admin),
        )
        assert response.status_code == 201, response.text
        self.agent_secret = response.json()["credential"]["secret"]

    @staticmethod
    def human(subject: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token(subject)}"}

    @property
    def admin_headers(self) -> dict[str, str]:
        return self.human(self.admin)

    def create(self, url: str | None = None, event_types: list[str] | None = None) -> Any:
        return self.client.post(
            BASE,
            json={
                "url": url or f"https://hooks-{uuid.uuid4().hex[:8]}.example.com/agentpay",
                "event_types": EVENT_TYPES if event_types is None else event_types,
            },
            headers=self.admin_headers,
        )

    def created(self, url: str | None = None) -> dict[str, Any]:
        response = self.create(url)
        assert response.status_code == 201, response.text
        body: dict[str, Any] = response.json()
        return body

    def audit(self, action: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM agentpay.audit_events WHERE tenant_id = %s"
        params: list[object] = [self.tenant_id]
        if action is not None:
            sql += " AND action = %s"
            params.append(action)
        with self.app.cursor(row_factory=dict_row) as cursor:
            return cursor.execute(sql + " ORDER BY created_at, id", params).fetchall()

    def endpoint_row(self, endpoint_id: str) -> dict[str, Any]:
        with self.app.cursor(row_factory=dict_row) as cursor:
            row = cursor.execute(
                "SELECT * FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND id = %s",
                (self.tenant_id, endpoint_id),
            ).fetchone()
        assert row is not None
        return row

    def add_delivery(
        self, endpoint_id: str, *, event_type: str = "execution.succeeded", minutes_ago: int = 0
    ) -> uuid.UUID:
        delivery_id = uuid.uuid4()
        created_at = datetime.now(UTC) - timedelta(minutes=minutes_ago)
        self.app.execute(
            "INSERT INTO agentpay.webhook_deliveries (id, tenant_id, endpoint_id, event_id,"
            " event_type, body, status, attempt_count, next_attempt_at, created_at)"
            " VALUES (%s, %s, %s, %s, %s, %s, 'PENDING', 0, %s, %s)",
            (
                delivery_id,
                self.tenant_id,
                endpoint_id,
                uuid.uuid4(),
                event_type,
                '{"type":"' + event_type + '"}',
                created_at,
                created_at,
            ),
        )
        return delivery_id

    def mark_succeeded(self, delivery_id: uuid.UUID) -> None:
        # As the sender's S1 claim and S3 record would (DATA_MODEL §22.7).
        self.app.execute(
            "UPDATE agentpay.webhook_deliveries SET attempt_count = 1, last_attempt_at = now()"
            " WHERE id = %s",
            (delivery_id,),
        )
        self.app.execute(
            "UPDATE agentpay.webhook_deliveries SET status = 'SUCCEEDED', next_attempt_at = NULL,"
            " completed_at = now(), last_response_status = 200 WHERE id = %s",
            (delivery_id,),
        )

    def delivery_status(self, delivery_id: uuid.UUID) -> str:
        row = self.app.execute(
            "SELECT status FROM agentpay.webhook_deliveries WHERE id = %s", (delivery_id,)
        ).fetchone()
        assert row is not None
        return str(row[0])


@pytest.fixture
def client(settings: Settings, engine: sa.Engine) -> Iterator[TestClient]:
    with TestClient(_app(settings, engine), raise_server_exceptions=False) as client:
        yield client


@pytest.fixture
def tenant(client: TestClient, app: psycopg.Connection) -> Tenant:
    return Tenant(client, app)


def _problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    return body


def _open(tenant: Tenant, endpoint_id: str, secret_id: str, column: str = "secret") -> str:
    row = tenant.endpoint_row(endpoint_id)
    opened = BOX.open(
        tenant_id=tenant.tenant_id,
        endpoint_id=uuid.UUID(endpoint_id),
        secret_id=uuid.UUID(secret_id),
        ciphertext=bytes(row[f"{column}_ciphertext"]),
        key_id=row[f"{column}_key_id"],
    ).reveal()
    assert isinstance(opened, str)
    return opened


# ---- POST /v1/webhook-endpoints (§21.3) ------------------------------------------------------


def test_create_201_returns_the_secret_once_and_stores_only_a_bound_ciphertext(
    tenant: Tenant,
) -> None:
    response = tenant.create("HTTPS://Hooks.Example.COM:443?x=1", EVENT_TYPES)

    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert response.headers["location"] == f"{BASE}/{body['webhook_endpoint_id']}"
    assert set(body) == {
        "webhook_endpoint_id",
        "url",
        "event_types",
        "status",
        "secret_id",
        "secret_created_at",
        "previous_secret_expires_at",
        "created_at",
        "disabled_at",
        "secret",
    }
    assert body["url"] == "https://hooks.example.com/?x=1"
    assert body["event_types"] == sorted(EVENT_TYPES)
    assert (body["status"], body["previous_secret_expires_at"], body["disabled_at"]) == (
        "ACTIVE",
        None,
        None,
    )
    assert re.fullmatch(SECRET_SHAPE, body["secret"])
    # Stored sealed under the row's AAD, never in plaintext (ADR-179).
    row = tenant.endpoint_row(body["webhook_endpoint_id"])
    assert body["secret"].encode() not in bytes(row["secret_ciphertext"])
    assert _open(tenant, body["webhook_endpoint_id"], body["secret_id"]) == body["secret"]
    assert row["slot"] == 1
    # Audit: url_host, event types and secret ID; never the URL or the secret.
    (audit,) = tenant.audit("webhook_endpoint.created")
    assert audit["resource_type"] == "webhook_endpoint"
    assert str(audit["resource_id"]) == body["webhook_endpoint_id"]
    assert audit["actor_type"] == "human"
    assert audit["metadata"] == {
        "url_host": "hooks.example.com",
        "event_types": sorted(EVENT_TYPES),
        "secret_id": body["secret_id"],
    }
    stored = json.dumps([dict(a, created_at=None) for a in tenant.audit()], default=str)
    assert body["secret"] not in stored and "x=1" not in stored


def test_the_secret_is_absent_from_every_read_after_the_201(tenant: Tenant) -> None:
    body = tenant.created()
    endpoint_id = body["webhook_endpoint_id"]
    reads = [
        tenant.client.get(BASE, headers=tenant.admin_headers),
        tenant.client.get(f"{BASE}/{endpoint_id}", headers=tenant.admin_headers),
        tenant.client.get(f"{BASE}/{endpoint_id}/deliveries", headers=tenant.admin_headers),
        tenant.client.post(f"{BASE}/{endpoint_id}/disable", headers=tenant.admin_headers),
    ]
    for response in reads:
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        assert body["secret"] not in response.text
        assert '"secret"' not in response.text


def test_create_idempotency_key_is_400(tenant: Tenant) -> None:
    response = tenant.client.post(
        BASE,
        json={"url": "https://a.example.com/", "event_types": EVENT_TYPES},
        headers={**tenant.admin_headers, "Idempotency-Key": "k-1"},
    )
    _problem(response, 400, "idempotency_not_supported")
    assert tenant.audit("webhook_endpoint.created") == []


def test_unauthenticated_is_401(client: TestClient) -> None:
    for method, path in _six_routes(str(uuid.uuid4())):
        _problem(client.request(method, path), 401, "unauthenticated")


def _six_routes(endpoint_id: str) -> list[tuple[str, str]]:
    return [
        ("POST", BASE),
        ("GET", BASE),
        ("GET", f"{BASE}/{endpoint_id}"),
        ("GET", f"{BASE}/{endpoint_id}/deliveries"),
        ("POST", f"{BASE}/{endpoint_id}/disable"),
        ("POST", f"{BASE}/{endpoint_id}/rotate-secret"),
    ]


def test_w9_an_agent_is_403_and_an_approver_is_403_on_all_six_routes(tenant: Tenant) -> None:
    endpoint_id = tenant.created()["webhook_endpoint_id"]
    agent = {"Authorization": f"Bearer {tenant.agent_secret}"}
    approver = tenant.human(tenant.approver)
    for method, path in _six_routes(endpoint_id):
        body = _problem(
            tenant.client.request(method, path, headers=agent), 403, "principal_type_not_allowed"
        )
        assert body["allowed_principal_types"] == ["human"]
        body = _problem(
            tenant.client.request(method, path, headers=approver), 403, "insufficient_role"
        )
        assert body["required_role"] == "tenant_admin"
    # Nothing changed: still ACTIVE with its first secret.
    row = tenant.endpoint_row(endpoint_id)
    assert (row["status"], row["previous_secret_id"]) == ("ACTIVE", None)


def test_create_url_conflict_is_409_and_a_disabled_url_is_free_again(tenant: Tenant) -> None:
    first = tenant.created("https://dup.example.com/hook")
    _problem(
        tenant.create("https://DUP.example.com:443/hook"), 409, "webhook_endpoint_url_conflict"
    )
    tenant.client.post(
        f"{BASE}/{first['webhook_endpoint_id']}/disable", headers=tenant.admin_headers
    )
    assert tenant.create("https://dup.example.com/hook").status_code == 201


def test_create_the_eleventh_active_endpoint_is_409_limit(tenant: Tenant) -> None:
    endpoints = [tenant.created() for _ in range(10)]
    body = _problem(tenant.create(), 409, "webhook_endpoint_limit_reached")
    assert body["max_active_endpoints"] == 10
    slots = sorted(tenant.endpoint_row(e["webhook_endpoint_id"])["slot"] for e in endpoints)
    assert slots == list(range(1, 11))
    # Disabling one frees its slot for the next create.
    freed = endpoints[3]["webhook_endpoint_id"]
    tenant.client.post(f"{BASE}/{freed}/disable", headers=tenant.admin_headers)
    replacement = tenant.created()
    assert tenant.endpoint_row(replacement["webhook_endpoint_id"])["slot"] == 4


def test_create_413_and_415(tenant: Tenant, settings: Settings) -> None:
    padding = "a" * settings.max_request_body_bytes
    response = tenant.client.post(
        BASE,
        content=json.dumps({"url": f"https://a.example.com/{padding}", "event_types": EVENT_TYPES}),
        headers={**tenant.admin_headers, "Content-Type": "application/json"},
    )
    _problem(response, 413, "payload_too_large")
    response = tenant.client.post(
        BASE, content=b"url=x", headers={**tenant.admin_headers, "Content-Type": "text/plain"}
    )
    _problem(response, 415, "unsupported_media_type")


@pytest.mark.parametrize(
    "payload",
    [
        {"url": "https://a.example.com/", "event_types": EVENT_TYPES, "extra": 1},
        {"url": "https://a.example.com/", "event_types": ["execution.failed", "execution.failed"]},
        {"url": "https://a.example.com/", "event_types": ["policy.version_created"]},
        {"url": "https://a.example.com/", "event_types": []},
        {"url": "https://a.example.com/", "event_types": [t for t in EVENT_TYPES] * 4},
        {"url": "https://bücher.example.com/", "event_types": EVENT_TYPES},
        {"url": "https://a.example.com/" + "p" * 2_048, "event_types": EVENT_TYPES},
        {"url": "https://a.example.com/whsec_x", "event_types": EVENT_TYPES},
        {"url": "not a url", "event_types": EVENT_TYPES},
        {"url": 7, "event_types": EVENT_TYPES},
        {"event_types": EVENT_TYPES},
    ],
    ids=[
        "unknown-member",
        "duplicate-type",
        "unknown-type",
        "no-types",
        "too-many-types",
        "non-ascii",
        "over-long",
        "secret-prefix",
        "not-a-url",
        "not-a-string",
        "missing-url",
    ],
)
def test_create_validation_error_is_422_and_unechoed(
    tenant: Tenant, payload: dict[str, Any]
) -> None:
    response = tenant.client.post(BASE, json=payload, headers=tenant.admin_headers)
    _problem(response, 422, "validation_error")
    url = payload.get("url")
    if isinstance(url, str):
        assert url not in response.text
    assert tenant.audit("webhook_endpoint.created") == []


@pytest.mark.parametrize("field", ["tenant_id", "secret", "secret_id", "status", "signature"])
def test_create_server_owned_member_is_422_forbidden_field(tenant: Tenant, field: str) -> None:
    response = tenant.client.post(
        BASE,
        json={"url": "https://a.example.com/", "event_types": EVENT_TYPES, field: "x"},
        headers=tenant.admin_headers,
    )
    _problem(response, 422, "forbidden_field")
    (rejected,) = tenant.audit("request.rejected")
    assert rejected["metadata"]["forbidden_fields"] == [field]


@pytest.mark.parametrize(
    ("url", "rule"),
    [
        ("http://hooks.example.com/", "scheme"),
        ("https://127.0.0.1/", "address"),
        ("https://[::1]/", "address"),
        ("https://[::ffff:127.0.0.1]/", "address"),
        ("https://169.254.169.254/", "address"),
        ("https://10.0.0.1/", "address"),
        ("https://2130706433/", "host"),
        ("https://0x7f.1/", "host"),
        ("https://localhost/", "host"),
        ("https://a.internal/", "host"),
        ("https://user:pw@example.com/", "userinfo"),
        ("https://example.com/#frag", "fragment"),
    ],
)
def test_w4_create_refused_url_is_422_webhook_url_not_allowed(
    tenant: Tenant, url: str, rule: str
) -> None:
    body = _problem(tenant.create(url), 422, "webhook_url_not_allowed")
    assert body["url_rule"] == rule
    assert url not in json.dumps(body)
    assert tenant.audit("webhook_endpoint.created") == []


def test_create_validation_comes_before_the_url_policy(tenant: Tenant) -> None:
    # A refused URL with a bad event type is a validation_error (step 6 order, §21.2).
    _problem(tenant.create("http://hooks.example.com/", ["nope"]), 422, "validation_error")


# ---- reads (§21.4) ---------------------------------------------------------------------------


def test_list_is_newest_first_with_a_cursor_and_a_status_filter(tenant: Tenant) -> None:
    created = [tenant.created()["webhook_endpoint_id"] for _ in range(3)]
    tenant.client.post(f"{BASE}/{created[0]}/disable", headers=tenant.admin_headers)

    first = tenant.client.get(BASE, params={"limit": "2"}, headers=tenant.admin_headers)
    assert first.status_code == 200, first.text
    page = first.json()
    assert [e["webhook_endpoint_id"] for e in page["data"]] == created[::-1][:2]
    second = tenant.client.get(
        BASE, params={"limit": "2", "cursor": page["next_cursor"]}, headers=tenant.admin_headers
    )
    assert [e["webhook_endpoint_id"] for e in second.json()["data"]] == [created[0]]
    assert second.json()["next_cursor"] is None

    active = tenant.client.get(BASE, params={"status": "ACTIVE"}, headers=tenant.admin_headers)
    assert [e["webhook_endpoint_id"] for e in active.json()["data"]] == created[:0:-1]
    # A cursor issued for another filter is refused.
    _problem(
        tenant.client.get(
            BASE,
            params={"status": "DISABLED", "limit": "1", "cursor": page["next_cursor"]},
            headers=tenant.admin_headers,
        ),
        400,
        "invalid_cursor",
    )


@pytest.mark.parametrize(
    ("params", "code"),
    [
        ({"status": "PAUSED"}, "validation_error"),
        ({"limit": "0"}, "validation_error"),
        ({"other": "x"}, "validation_error"),
        ({"tenant_id": str(uuid.uuid4())}, "forbidden_field"),
        ({"agent_id": str(uuid.uuid4())}, "forbidden_field"),
    ],
)
def test_list_query_refusals_are_422(tenant: Tenant, params: dict[str, str], code: str) -> None:
    _problem(tenant.client.get(BASE, params=params, headers=tenant.admin_headers), 422, code)


def test_list_bad_cursor_is_400(tenant: Tenant) -> None:
    response = tenant.client.get(BASE, params={"cursor": "%%%"}, headers=tenant.admin_headers)
    _problem(response, 400, "invalid_cursor")


def test_get_200_and_404_bodies_are_identical_for_unknown_malformed_and_foreign(
    client: TestClient, app: psycopg.Connection
) -> None:
    owner, other = Tenant(client, app), Tenant(client, app)
    body = owner.created()
    endpoint_id = body["webhook_endpoint_id"]
    response = owner.client.get(f"{BASE}/{endpoint_id}", headers=owner.admin_headers)
    assert response.status_code == 200
    expected = {k: v for k, v in body.items() if k != "secret"}
    assert response.json() == expected

    bodies = []
    for target in (endpoint_id, str(uuid.uuid4()), "not-a-uuid"):
        problem = _problem(
            client.get(f"{BASE}/{target}", headers=other.admin_headers), 404, "not_found"
        )
        bodies.append({k: v for k, v in problem.items() if k != "correlation_id"})
    assert bodies[0] == bodies[1] == bodies[2]
    # R17 recorded in the caller's tenant, as a webhook_endpoint, without the malformed text.
    rows = other.audit("resource.not_found")
    assert [r["resource_type"] for r in rows] == ["webhook_endpoint", "webhook_endpoint", None]
    _problem(
        client.get(f"{BASE}/{endpoint_id}", params={"x": "1"}, headers=owner.admin_headers),
        422,
        "validation_error",
    )


def test_deliveries_list_filters_pages_and_hides_send_details(tenant: Tenant) -> None:
    endpoint_id = tenant.created()["webhook_endpoint_id"]
    old = tenant.add_delivery(endpoint_id, event_type="execution.failed", minutes_ago=3)
    middle = tenant.add_delivery(endpoint_id, minutes_ago=2)
    new = tenant.add_delivery(endpoint_id, minutes_ago=1)
    tenant.mark_succeeded(middle)
    path = f"{BASE}/{endpoint_id}/deliveries"

    response = tenant.client.get(path, params={"limit": "2"}, headers=tenant.admin_headers)
    assert response.status_code == 200, response.text
    page = response.json()
    assert [d["delivery_id"] for d in page["data"]] == [str(new), str(middle)]
    assert set(page["data"][0]) == {
        "delivery_id",
        "event_id",
        "event_type",
        "status",
        "attempt_count",
        "created_at",
        "last_attempt_at",
        "next_attempt_at",
        "last_response_status",
        "last_failure",
        "completed_at",
    }
    rest = tenant.client.get(
        path, params={"limit": "2", "cursor": page["next_cursor"]}, headers=tenant.admin_headers
    )
    assert [d["delivery_id"] for d in rest.json()["data"]] == [str(old)]

    succeeded = tenant.client.get(
        path, params={"status": "SUCCEEDED"}, headers=tenant.admin_headers
    )
    assert [d["delivery_id"] for d in succeeded.json()["data"]] == [str(middle)]
    assert succeeded.json()["data"][0]["last_response_status"] == 200
    failed_type = tenant.client.get(
        path, params={"event_type": "execution.failed"}, headers=tenant.admin_headers
    )
    assert [d["delivery_id"] for d in failed_type.json()["data"]] == [str(old)]
    for params in ({"status": "QUEUED"}, {"event_type": "policy.version_created"}, {"z": "1"}):
        _problem(
            tenant.client.get(path, params=params, headers=tenant.admin_headers),
            422,
            "validation_error",
        )
    _problem(
        tenant.client.get(path, params={"cursor": "abc"}, headers=tenant.admin_headers),
        400,
        "invalid_cursor",
    )


def test_deliveries_of_another_tenants_endpoint_is_404(
    client: TestClient, app: psycopg.Connection
) -> None:
    owner, other = Tenant(client, app), Tenant(client, app)
    endpoint_id = owner.created()["webhook_endpoint_id"]
    owner.add_delivery(endpoint_id)
    _problem(
        client.get(f"{BASE}/{endpoint_id}/deliveries", headers=other.admin_headers),
        404,
        "not_found",
    )


# ---- disable (§21.5.1) -----------------------------------------------------------------------


def test_disable_cancels_pending_deliveries_clears_secrets_and_audits_once(tenant: Tenant) -> None:
    body = tenant.created()
    endpoint_id = body["webhook_endpoint_id"]
    rotated = tenant.client.post(
        f"{BASE}/{endpoint_id}/rotate-secret",
        json={"current_secret_id": body["secret_id"]},
        headers=tenant.admin_headers,
    ).json()
    pending = [tenant.add_delivery(endpoint_id) for _ in range(2)]
    done = tenant.add_delivery(endpoint_id)
    tenant.mark_succeeded(done)

    response = tenant.client.post(f"{BASE}/{endpoint_id}/disable", headers=tenant.admin_headers)

    assert response.status_code == 200, response.text
    view = response.json()
    assert (view["status"], view["secret_id"], view["previous_secret_expires_at"]) == (
        "DISABLED",
        rotated["secret_id"],
        None,
    )
    assert view["disabled_at"] is not None
    assert [tenant.delivery_status(d) for d in pending] == ["CANCELLED", "CANCELLED"]
    assert tenant.delivery_status(done) == "SUCCEEDED"
    row = tenant.endpoint_row(endpoint_id)
    for column in (
        "secret_ciphertext",
        "secret_key_id",
        "previous_secret_id",
        "previous_secret_ciphertext",
        "previous_secret_key_id",
        "previous_secret_expires_at",
    ):
        assert row[column] is None, column
    (audit,) = tenant.audit("webhook_endpoint.disabled")
    assert audit["metadata"] == {"cancelled_delivery_count": 2}

    again = tenant.client.post(f"{BASE}/{endpoint_id}/disable", headers=tenant.admin_headers)
    assert again.status_code == 200
    assert again.json() == view
    assert len(tenant.audit("webhook_endpoint.disabled")) == 1


def test_disable_refusals(client: TestClient, app: psycopg.Connection) -> None:
    owner, other = Tenant(client, app), Tenant(client, app)
    endpoint_id = owner.created()["webhook_endpoint_id"]
    path = f"{BASE}/{endpoint_id}/disable"
    _problem(client.post(path, json={"x": 1}, headers=owner.admin_headers), 422, "validation_error")
    _problem(
        client.post(path, headers={**owner.admin_headers, "Idempotency-Key": "k"}),
        400,
        "idempotency_not_supported",
    )
    _problem(
        client.post(
            path, content=b"x", headers={**owner.admin_headers, "Content-Type": "text/plain"}
        ),
        415,
        "unsupported_media_type",
    )
    _problem(client.post(path, headers=other.admin_headers), 404, "not_found")
    assert owner.endpoint_row(endpoint_id)["status"] == "ACTIVE"


# ---- rotate (§21.5.2) ------------------------------------------------------------------------


def test_rotate_201_keeps_the_previous_secret_for_an_hour_and_audits(tenant: Tenant) -> None:
    body = tenant.created()
    endpoint_id = body["webhook_endpoint_id"]
    before = datetime.now(UTC)

    response = tenant.client.post(
        f"{BASE}/{endpoint_id}/rotate-secret",
        json={"current_secret_id": body["secret_id"]},
        headers=tenant.admin_headers,
    )

    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    rotated = response.json()
    assert rotated["secret"] != body["secret"]
    assert rotated["secret_id"] != body["secret_id"]
    expires = datetime.fromisoformat(rotated["previous_secret_expires_at"].replace("Z", "+00:00"))
    assert (
        before + timedelta(seconds=3_590) <= expires <= datetime.now(UTC) + timedelta(seconds=3_600)
    )
    # Both ciphertexts open under their own secret IDs (current moved to previous, ADR-179).
    assert _open(tenant, endpoint_id, rotated["secret_id"]) == rotated["secret"]
    assert _open(tenant, endpoint_id, body["secret_id"], "previous_secret") == body["secret"]
    (audit,) = tenant.audit("webhook_endpoint.secret_rotated")
    assert audit["metadata"] == {
        "secret_id": rotated["secret_id"],
        "previous_secret_id": body["secret_id"],
        "previous_secret_expires_at": rotated["previous_secret_expires_at"],
    }
    stored = json.dumps(tenant.audit(), default=str)
    assert body["secret"] not in stored and rotated["secret"] not in stored


def test_rotate_lost_response_sequence_discards_the_oldest_secret(tenant: Tenant) -> None:
    """§21.5.2: A -> B (response lost); a retry naming A is 409; rotating naming B makes C
    current, B previous, and discards A at once."""
    a = tenant.created()
    endpoint_id = a["webhook_endpoint_id"]
    path = f"{BASE}/{endpoint_id}/rotate-secret"
    b = tenant.client.post(
        path, json={"current_secret_id": a["secret_id"]}, headers=tenant.admin_headers
    ).json()
    retry = tenant.client.post(
        path, json={"current_secret_id": a["secret_id"]}, headers=tenant.admin_headers
    )
    _problem(retry, 409, "webhook_secret_rotation_conflict")
    current = tenant.client.get(f"{BASE}/{endpoint_id}", headers=tenant.admin_headers).json()
    assert current["secret_id"] == b["secret_id"]
    c = tenant.client.post(
        path, json={"current_secret_id": b["secret_id"]}, headers=tenant.admin_headers
    )
    assert c.status_code == 201
    row = tenant.endpoint_row(endpoint_id)
    assert str(row["secret_id"]) == c.json()["secret_id"]
    assert str(row["previous_secret_id"]) == b["secret_id"]
    assert a["secret_id"] not in {str(row["secret_id"]), str(row["previous_secret_id"])}


def test_rotate_refusals(client: TestClient, app: psycopg.Connection) -> None:
    owner, other = Tenant(client, app), Tenant(client, app)
    body = owner.created()
    endpoint_id = body["webhook_endpoint_id"]
    path = f"{BASE}/{endpoint_id}/rotate-secret"
    good = {"current_secret_id": body["secret_id"]}
    for payload in ({}, {"current_secret_id": "NOT-A-UUID"}, {**good, "extra": 1}):
        _problem(
            client.post(path, json=payload, headers=owner.admin_headers), 422, "validation_error"
        )
    _problem(
        client.post(
            path, json={**good, "secret_id": body["secret_id"]}, headers=owner.admin_headers
        ),
        422,
        "forbidden_field",
    )
    _problem(
        client.post(path, json=good, headers={**owner.admin_headers, "Idempotency-Key": "k"}),
        400,
        "idempotency_not_supported",
    )
    _problem(client.post(path, json=good, headers=other.admin_headers), 404, "not_found")
    _problem(
        client.post(f"{BASE}/nope/rotate-secret", json=good, headers=owner.admin_headers),
        404,
        "not_found",
    )
    client.post(f"{BASE}/{endpoint_id}/disable", headers=owner.admin_headers)
    _problem(
        client.post(path, json=good, headers=owner.admin_headers), 409, "webhook_endpoint_disabled"
    )
    assert owner.audit("webhook_endpoint.secret_rotated") == []
