"""QA attacks on the six webhook routes (task M8-06e; API_SPEC §21.2-§21.5, §21.9, §21.11;
DATA_MODEL §22.5-§22.6; W4, W7, W8, W9, W11, W13, W14; FAILURE_MATRIX F-127, F-128).

What is real: PostgreSQL (Testcontainers), the production API builder
(``apps.api.main.build_app``) served by uvicorn on a loopback port, ES256 human JWTs and real
agent credentials. Concurrency runs many client threads over separate connections and then
asks PostgreSQL what happened. Secrets are hunted in every response after the ``201``, every
stored row of every table that could hold text, and every log record the API emitted.
Activates when M8-06b merges ``apps.api.routers.webhook_endpoints``.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import psycopg
import pytest

pytest.importorskip("apps.api.routers.webhook_endpoints")

from tests.integration.conftest import (
    PostgresInstance,
    _isolated_from_local_configuration,
    app,
    postgres,
)
from tests.integration.m5_qa_support import _Uvicorn, jwt_key_file, m5_settings
from tests.integration.m8_webhook_qa_support import (
    DELIVERY_KEYS,
    ENDPOINT_KEYS,
    EVENT_TYPES,
    MAX_ACTIVE_ENDPOINTS,
    OVERLAP_SECONDS,
    QA_KEY,
    QA_KEY_ID,
    SECRET_PATTERN,
    SECRET_PREFIX_ANYCASE,
    SeededEndpoint,
    add_delivery,
    cancel_own_leftovers,
    endpoint_row,
    invariant_violations,
    reference_open,
    rows,
)
from tests.integration.test_admin_endpoints_http import seed_human, token

__all__ = ["_isolated_from_local_configuration", "app", "jwt_key_file", "postgres"]

pytestmark = pytest.mark.integration

BASE = "/v1/webhook-endpoints"
TYPES = ["purchase_request.created", "grant.issued", "execution.succeeded"]
ROUTES = [
    ("POST", BASE),
    ("GET", BASE),
    ("GET", BASE + "/{id}"),
    ("POST", BASE + "/{id}/disable"),
    ("POST", BASE + "/{id}/rotate-secret"),
    ("GET", BASE + "/{id}/deliveries"),
]


# ---- wiring ------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def api(postgres: PostgresInstance, jwt_key_file: Path) -> Iterator[str]:
    from apps.api.main import build_app

    settings = m5_settings(
        postgres,
        jwt_key_file,
        {
            "webhook_encryption_key": QA_KEY,
            "webhook_encryption_key_id": QA_KEY_ID,
            "rate_limit_backend": "disabled",
        },
    )
    with _Uvicorn(build_app(settings)) as port:
        yield f"http://127.0.0.1:{port}"


@pytest.fixture
def http(api: str) -> Iterator[httpx.Client]:
    with httpx.Client(base_url=api, trust_env=False, timeout=60) as client:
        yield client


@pytest.fixture(autouse=True)
def _clean_after(app: psycopg.Connection) -> Iterator[None]:
    yield
    assert invariant_violations(app) == []
    cancel_own_leftovers(app)


def bearer(subject: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token(subject)}"}


class Tenant:
    """A tenant with a tenant admin, an approver-only human and an agent with every scope."""

    def __init__(self, http: httpx.Client, app: psycopg.Connection) -> None:
        self.http, self.app = http, app
        _, platform = seed_human(app, platform_admin=True)
        created = http.post(
            "/v1/tenants", json={"name": f"QA WH {uuid.uuid4().hex[:10]}"}, headers=bearer(platform)
        )
        assert created.status_code == 201, created.text
        self.id = uuid.UUID(created.json()["tenant_id"])
        _, self.admin = seed_human(app, tenant_id=self.id, tenant_admin=True)
        _, self.approver = seed_human(app, tenant_id=self.id, approver=True)
        agent = http.post(
            "/v1/agents",
            json={
                "name": f"agent-{uuid.uuid4().hex[:8]}",
                "scopes": [
                    "execution:create",
                    "execution:read",
                    "purchase:create",
                    "purchase:read",
                ],
            },
            headers=self.as_admin(),
        )
        assert agent.status_code == 201, agent.text
        self.agent_secret = agent.json()["credential"]["secret"]

    def as_admin(self) -> dict[str, str]:
        return bearer(self.admin)

    def create(self, url: str | None = None, types: list[str] | None = None, **extra: Any) -> Any:
        body: dict[str, Any] = {
            "url": url or f"https://hooks.example.com/{uuid.uuid4().hex}",
            "event_types": TYPES if types is None else types,
            **extra,
        }
        return self.http.post(BASE, json=body, headers=self.as_admin())

    def created(self, url: str | None = None, types: list[str] | None = None) -> dict[str, Any]:
        response = self.create(url, types)
        assert response.status_code == 201, response.text
        body: dict[str, Any] = response.json()
        return body

    def seeded(self, body: dict[str, Any]) -> SeededEndpoint:
        return SeededEndpoint(
            self.id,
            uuid.UUID(body["webhook_endpoint_id"]),
            body["url"],
            uuid.UUID(body["secret_id"]),
            body["secret"],
        )

    def rotate(self, endpoint_id: str, current: str, headers: dict[str, str] | None = None) -> Any:
        return self.http.post(
            f"{BASE}/{endpoint_id}/rotate-secret",
            json={"current_secret_id": current},
            headers=headers or self.as_admin(),
        )

    def disable(self, endpoint_id: str, headers: dict[str, str] | None = None) -> Any:
        return self.http.post(f"{BASE}/{endpoint_id}/disable", headers=headers or self.as_admin())

    def audit(self, action: str) -> list[dict[str, Any]]:
        return rows(
            self.app,
            "SELECT *, xmin::text AS tx FROM agentpay.audit_events WHERE tenant_id = %s"
            " AND action = %s ORDER BY created_at",
            self.id,
            action,
        )


@pytest.fixture
def tenant(http: httpx.Client, app: psycopg.Connection) -> Tenant:
    return Tenant(http, app)


def problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body: dict[str, Any] = response.json()
    assert body["code"] == code, body
    return body


def path_of(template: str, endpoint_id: str) -> str:
    return template.replace("{id}", endpoint_id)


def call(http: httpx.Client, method: str, path: str, headers: dict[str, str]) -> Any:
    if method == "GET":
        return http.get(path, headers=headers)
    body: dict[str, Any] | None = None
    if path.endswith("rotate-secret"):
        body = {"current_secret_id": str(uuid.uuid4())}
    elif path == BASE:
        body = {"url": f"https://hooks.example.com/{uuid.uuid4().hex}", "event_types": TYPES}
    return http.post(path, json=body, headers=headers) if body else http.post(path, headers=headers)


def tenant_text_everywhere(app: psycopg.Connection, tenant_id: uuid.UUID) -> str:
    """Every stored row of the tenant that could hold text, as text."""
    parts: list[str] = []
    for table in (
        "webhook_endpoints",
        "webhook_deliveries",
        "audit_events",
        "security_events",
        "outbox_events",
        "idempotency_records",
    ):
        exists = app.execute(
            "SELECT 1 FROM information_schema.columns WHERE table_schema = 'agentpay'"
            " AND table_name = %s AND column_name = 'tenant_id'",
            (table,),
        ).fetchone()
        if exists:
            found = app.execute(
                f"SELECT t::text FROM agentpay.{table} t WHERE t.tenant_id = %s",  # noqa: S608
                (tenant_id,),
            ).fetchall()
            parts += [row[0] for row in found]
    return "\n".join(parts)


# ---- create: contract and W4 over HTTP ---------------------------------------------------------


def test_create_returns_the_secret_once_with_no_store(tenant: Tenant) -> None:
    response = tenant.create("HTTPS://Hooks.Example.COM:443", list(reversed(TYPES)))
    assert response.status_code == 201, response.text
    body = response.json()
    assert set(body) == ENDPOINT_KEYS | {"secret"}
    assert SECRET_PATTERN.fullmatch(body["secret"])
    assert body["url"] == "https://hooks.example.com/"
    assert body["event_types"] == sorted(TYPES)
    assert body["status"] == "ACTIVE"
    assert body["previous_secret_expires_at"] is None
    assert body["disabled_at"] is None
    assert response.headers["location"] == f"{BASE}/{body['webhook_endpoint_id']}"
    assert "no-store" in response.headers["cache-control"]


def test_create_audits_host_types_and_secret_id_only(tenant: Tenant) -> None:
    body = tenant.created("https://hooks.example.com/path?token=receiver-side-value")
    (row,) = tenant.audit("webhook_endpoint.created")
    assert row["resource_type"] == "webhook_endpoint"
    assert str(row["resource_id"]) == body["webhook_endpoint_id"]
    assert row["actor_type"] == "human"
    assert set(row["metadata"]) == {"url_host", "event_types", "secret_id"}
    assert row["metadata"]["url_host"] == "hooks.example.com"
    assert row["metadata"]["secret_id"] == body["secret_id"]
    text = str(row)
    assert "receiver-side-value" not in text
    assert body["secret"] not in text
    # No xmin comparison here: W-C inserts inside a savepoint (DATA_MODEL §22.6), so the row's
    # xmin is the subtransaction's XID even though both commit together.


W4_NOT_ALLOWED = [
    ("http://hooks.example.com/x", "scheme"),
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
    ("https://hooks.example.com/x#frag", "fragment"),
]


@pytest.mark.parametrize(("url", "rule"), W4_NOT_ALLOWED)
def test_w4_registration_refuses_internal_targets(tenant: Tenant, url: str, rule: str) -> None:
    body = problem(tenant.create(url), 422, "webhook_url_not_allowed")
    assert body["url_rule"] == rule
    assert url not in str(body) and "pw@" not in str(body)
    assert (
        rows(
            tenant.app, "SELECT id FROM agentpay.webhook_endpoints WHERE tenant_id = %s", tenant.id
        )
        == []
    )
    assert tenant.audit("webhook_endpoint.created") == []


@pytest.mark.parametrize(
    "url",
    [
        "https://hooks.example.com/" + "a" * 2030,
        "https://b\u00fccher.example/",
        "https://hooks.example.com/?k=whsec_paste",
        "not a url",
    ],
)
def test_w4_overlong_non_ascii_and_secret_shaped_urls_are_validation_errors(
    tenant: Tenant, url: str
) -> None:
    body = problem(tenant.create(url), 422, "validation_error")
    assert "whsec_paste" not in str(body)


@pytest.mark.parametrize(
    "types",
    [[], ["grant.issued", "grant.issued"], ["policy.version_created"], ["grant.revoked"], ["x"]],
)
def test_bad_event_types_are_validation_errors(tenant: Tenant, types: list[str]) -> None:
    problem(tenant.create(types=types), 422, "validation_error")


def test_all_ten_event_types_are_accepted(tenant: Tenant) -> None:
    assert tenant.created(types=list(EVENT_TYPES))["event_types"] == sorted(EVENT_TYPES)


@pytest.mark.parametrize(
    "field",
    [
        "tenant_id", "status", "secret", "secret_id", "webhook_endpoint_id", "created_at",
        "disabled_at", "previous_secret_expires_at", "previous_secret_id", "secret_created_at",
        "attempt_count", "signature", "delivery_id", "last_failure",
    ],
)  # fmt: skip
def test_server_owned_fields_are_forbidden(tenant: Tenant, field: str) -> None:
    problem(tenant.create(**{field: "x"}), 422, "forbidden_field")


def test_a_body_tenant_id_cannot_redirect_creation(tenant: Tenant, http: httpx.Client) -> None:
    other = Tenant(http, tenant.app)
    problem(tenant.create(tenant_id=str(other.id)), 422, "forbidden_field")
    assert (
        rows(tenant.app, "SELECT id FROM agentpay.webhook_endpoints WHERE tenant_id = %s", other.id)
        == []
    )


def test_unknown_member_is_validation_error(tenant: Tenant) -> None:
    problem(tenant.create(callback="x"), 422, "validation_error")


@pytest.mark.parametrize("route", [r for r in ROUTES if r[0] == "POST"])
def test_idempotency_key_on_a_post_is_refused(tenant: Tenant, route: tuple[str, str]) -> None:
    endpoint = tenant.created()
    path = path_of(route[1], endpoint["webhook_endpoint_id"])
    payload: dict[str, Any] | None = None
    if path.endswith("rotate-secret"):
        payload = {"current_secret_id": endpoint["secret_id"]}
    elif path == BASE:
        payload = {"url": "https://hooks.example.com/idem", "event_types": TYPES}
    response = tenant.http.post(
        path, json=payload, headers={**tenant.as_admin(), "Idempotency-Key": "k-1"}
    )
    problem(response, 400, "idempotency_not_supported")
    stored = endpoint_row(tenant.app, uuid.UUID(endpoint["webhook_endpoint_id"]))
    assert stored["status"] == "ACTIVE"
    assert str(stored["secret_id"]) == endpoint["secret_id"]
    assert (
        rows(
            tenant.app,
            "SELECT 1 FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND url LIKE %s",
            tenant.id,
            "%/idem",
        )
        == []
    )


def test_the_routes_write_no_outbox_event(tenant: Tenant) -> None:
    before = rows(tenant.app, "SELECT count(*) AS n FROM agentpay.outbox_events")[0]["n"]
    endpoint = tenant.created()
    tenant.rotate(endpoint["webhook_endpoint_id"], endpoint["secret_id"])
    tenant.disable(endpoint["webhook_endpoint_id"])
    after = rows(tenant.app, "SELECT count(*) AS n FROM agentpay.outbox_events")[0]["n"]
    assert after == before


# ---- W7: the secret is shown once ---------------------------------------------------------------


def test_w7_secret_never_appears_after_the_201(
    tenant: Tenant, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    created = tenant.created()
    endpoint_id = created["webhook_endpoint_id"]
    rotated = tenant.rotate(endpoint_id, created["secret_id"])
    assert rotated.status_code == 201, rotated.text
    new = rotated.json()
    secrets = [created["secret"], new["secret"]]
    assert secrets[0] != secrets[1] and SECRET_PATTERN.fullmatch(new["secret"])
    seeded = tenant.seeded(created)
    add_delivery(tenant.app, seeded)
    responses = [
        tenant.http.get(BASE, headers=tenant.as_admin()),
        tenant.http.get(f"{BASE}/{endpoint_id}", headers=tenant.as_admin()),
        tenant.http.get(f"{BASE}/{endpoint_id}/deliveries", headers=tenant.as_admin()),
        tenant.rotate(endpoint_id, created["secret_id"]),  # 409, stale
        tenant.disable(endpoint_id),
        tenant.http.get(f"{BASE}/{endpoint_id}", headers=tenant.as_admin()),
        tenant.http.get("/v1/audit-events", headers=tenant.as_admin()),
    ]
    for response in responses:
        document = response.json()
        items = document.get("data", [document]) if isinstance(document, dict) else []
        if response.request.url.path.startswith(BASE):
            assert all("secret" not in item for item in items if isinstance(item, dict))
        for value in secrets:
            assert value not in response.text
        assert not SECRET_PREFIX_ANYCASE.search(response.text)
    stored = tenant_text_everywhere(tenant.app, tenant.id)
    for value in secrets:
        assert value not in stored
        assert value[6:] not in stored
    assert not SECRET_PREFIX_ANYCASE.search(stored)
    # Control: the API's records reach this capture, so "absent from the logs" is measured.
    assert caplog.records, "no API log record was captured; the log half would be vacuous"
    logged = caplog.text + " ".join(str(r.__dict__) for r in caplog.records)
    for value in secrets:
        assert value not in logged
        assert value[6:] not in logged


def test_w7_list_and_get_carry_no_secret_member(tenant: Tenant) -> None:
    created = tenant.created()
    listed = tenant.http.get(BASE, headers=tenant.as_admin()).json()
    one = tenant.http.get(f"{BASE}/{created['webhook_endpoint_id']}", headers=tenant.as_admin())
    assert set(one.json()) == ENDPOINT_KEYS
    assert "no-store" in one.headers["cache-control"]
    assert all(set(item) == ENDPOINT_KEYS for item in listed["data"])


def test_w7_ciphertext_is_sealed_with_the_configured_key_and_row_aad(tenant: Tenant) -> None:
    created = tenant.created()
    stored = endpoint_row(tenant.app, uuid.UUID(created["webhook_endpoint_id"]))
    assert stored["secret_key_id"] == QA_KEY_ID
    sealed = bytes(stored["secret_ciphertext"])
    assert created["secret"].encode() not in sealed
    assert reference_open(sealed, tenant.id, stored["id"], stored["secret_id"]) == created["secret"]


@pytest.mark.parametrize(
    ("where", "make"),
    [
        ("agent name", lambda t: t.http.post(
            "/v1/agents", json={"name": "bot-whsec_x", "scopes": ["purchase:read"]},
            headers=t.as_admin())),
        ("agent name upper", lambda t: t.http.post(
            "/v1/agents", json={"name": "bot-WHSEC_x", "scopes": ["purchase:read"]},
            headers=t.as_admin())),
        ("purpose", lambda t: t.http.post(
            "/v1/purchase-requests",
            json={"merchant_id": "merchant-flipkart-demo", "amount_minor": 100, "currency": "INR",
                  "purpose": "pasted whsec_abc"},
            headers={"Authorization": f"Bearer {t.agent_secret}", "Idempotency-Key": "k-w7"})),
    ],
)  # fmt: skip
def test_w7_whsec_in_names_and_purpose_is_refused(tenant: Tenant, where: str, make: Any) -> None:
    response = make(tenant)
    problem(response, 422, "validation_error")
    assert "whsec_abc" not in response.text and "whsec_x" not in response.text.lower()


def test_w7_whsec_in_an_idempotency_key_is_refused(tenant: Tenant) -> None:
    response = tenant.http.post(
        "/v1/purchase-requests",
        json={"merchant_id": "merchant-flipkart-demo", "amount_minor": 100, "currency": "INR",
              "purpose": "ok"},
        headers={"Authorization": f"Bearer {tenant.agent_secret}", "Idempotency-Key": "whsec_k1"},
    )  # fmt: skip
    problem(response, 400, "invalid_idempotency_key")
    assert "whsec_k1" not in response.text


# ---- W8: cross-tenant management ----------------------------------------------------------------


def _comparable(body: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in body.items() if k not in ("correlation_id", "instance")}


@pytest.mark.parametrize("route", [r for r in ROUTES if "{id}" in r[1]])
def test_w8_another_tenants_endpoint_is_404_like_an_unknown_one(
    tenant: Tenant, http: httpx.Client, route: tuple[str, str]
) -> None:
    victim = Tenant(http, tenant.app)
    endpoint = victim.created()
    before = endpoint_row(victim.app, uuid.UUID(endpoint["webhook_endpoint_id"]))
    foreign = call(
        http, route[0], path_of(route[1], endpoint["webhook_endpoint_id"]), tenant.as_admin()
    )
    unknown = call(http, route[0], path_of(route[1], str(uuid.uuid4())), tenant.as_admin())
    garbage = call(http, route[0], path_of(route[1], "not-a-uuid"), tenant.as_admin())
    bodies = [_comparable(problem(r, 404, "not_found")) for r in (foreign, unknown, garbage)]
    assert bodies[0] == bodies[1] == bodies[2]
    after = endpoint_row(victim.app, uuid.UUID(endpoint["webhook_endpoint_id"]))
    assert after == before
    assert victim.audit("webhook_endpoint.disabled") == []
    assert victim.audit("webhook_endpoint.secret_rotated") == []


def test_w8_lists_and_delivery_reads_are_tenant_scoped(tenant: Tenant, http: httpx.Client) -> None:
    other = Tenant(http, tenant.app)
    mine, theirs = tenant.created(), other.created()
    add_delivery(other.app, other.seeded(theirs))
    listed = tenant.http.get(BASE, headers=tenant.as_admin()).json()["data"]
    assert [e["webhook_endpoint_id"] for e in listed] == [mine["webhook_endpoint_id"]]
    deliveries = tenant.http.get(
        f"{BASE}/{mine['webhook_endpoint_id']}/deliveries", headers=tenant.as_admin()
    ).json()["data"]
    assert deliveries == []


@pytest.mark.parametrize("name", ["tenant_id", "agent_id"])
def test_w8_tenant_selection_in_the_query_is_forbidden(tenant: Tenant, name: str) -> None:
    response = tenant.http.get(BASE, params={name: str(uuid.uuid4())}, headers=tenant.as_admin())
    problem(response, 422, "forbidden_field")


# ---- W9: humans with tenant_admin only ---------------------------------------------------------


@pytest.mark.parametrize("route", ROUTES)
def test_w9_an_agent_credential_is_refused_on_every_route(
    tenant: Tenant, route: tuple[str, str]
) -> None:
    endpoint = tenant.created()
    path = path_of(route[1], endpoint["webhook_endpoint_id"])
    response = call(tenant.http, route[0], path, {"Authorization": f"Bearer {tenant.agent_secret}"})
    body = problem(response, 403, "principal_type_not_allowed")
    assert body["allowed_principal_types"] == ["human"]
    assert (
        endpoint_row(tenant.app, uuid.UUID(endpoint["webhook_endpoint_id"]))["status"] == "ACTIVE"
    )


@pytest.mark.parametrize("route", ROUTES)
def test_w9_an_approver_only_human_is_refused_on_every_route(
    tenant: Tenant, route: tuple[str, str]
) -> None:
    endpoint = tenant.created()
    path = path_of(route[1], endpoint["webhook_endpoint_id"])
    body = problem(
        call(tenant.http, route[0], path, bearer(tenant.approver)), 403, "insufficient_role"
    )
    assert body["required_role"] == "tenant_admin"


def test_w9_no_token_is_401(tenant: Tenant) -> None:
    assert tenant.http.get(BASE).status_code == 401


# ---- W11 and the URL rule: limits ----------------------------------------------------------------


def test_w11_the_eleventh_active_endpoint_is_refused(tenant: Tenant) -> None:
    created = [tenant.created() for _ in range(MAX_ACTIVE_ENDPOINTS)]
    body = problem(tenant.create(), 409, "webhook_endpoint_limit_reached")
    assert body["max_active_endpoints"] == 10
    assert tenant.disable(created[0]["webhook_endpoint_id"]).status_code == 200
    assert tenant.create().status_code == 201


def test_the_same_normalised_url_is_a_conflict_until_disabled(tenant: Tenant) -> None:
    first = tenant.created("https://hooks.example.com/same")
    problem(
        tenant.create("HTTPS://HOOKS.EXAMPLE.COM:443/same"), 409, "webhook_endpoint_url_conflict"
    )
    tenant.disable(first["webhook_endpoint_id"])
    assert (
        tenant.created("https://hooks.example.com/same")["url"] == "https://hooks.example.com/same"
    )


# ---- W13: rotation ------------------------------------------------------------------------


def test_w13_rotate_moves_current_to_previous_for_one_hour(tenant: Tenant) -> None:
    created = tenant.created()
    endpoint_id = created["webhook_endpoint_id"]
    response = tenant.rotate(endpoint_id, created["secret_id"])
    assert response.status_code == 201, response.text
    assert "no-store" in response.headers["cache-control"]
    body = response.json()
    assert set(body) == ENDPOINT_KEYS | {"secret"}
    assert body["secret_id"] != created["secret_id"]
    expires = datetime.fromisoformat(body["previous_secret_expires_at"].replace("Z", "+00:00"))
    issued = datetime.fromisoformat(body["secret_created_at"].replace("Z", "+00:00"))
    assert abs((expires - issued).total_seconds() - OVERLAP_SECONDS) < 5
    stored = endpoint_row(tenant.app, uuid.UUID(endpoint_id))
    assert str(stored["previous_secret_id"]) == created["secret_id"]
    previous = bytes(stored["previous_secret_ciphertext"])
    assert (
        reference_open(previous, tenant.id, stored["id"], stored["previous_secret_id"])
        == (created["secret"])
    )
    assert (
        reference_open(
            bytes(stored["secret_ciphertext"]), tenant.id, stored["id"], stored["secret_id"]
        )
        == body["secret"]
    )
    (row,) = tenant.audit("webhook_endpoint.secret_rotated")
    assert set(row["metadata"]) == {"secret_id", "previous_secret_id", "previous_secret_expires_at"}
    assert row["metadata"]["previous_secret_id"] == created["secret_id"]


def test_w13_lost_response_sequence_discards_the_oldest_secret(tenant: Tenant) -> None:
    """§21.5.2: rotate 1 (A -> B) commits, response lost; retry naming A gets 409; rotate 2
    names B: C current, B previous, A gone at once."""
    a = tenant.created()
    endpoint_id = a["webhook_endpoint_id"]
    b = tenant.rotate(endpoint_id, a["secret_id"]).json()  # "lost"
    problem(tenant.rotate(endpoint_id, a["secret_id"]), 409, "webhook_secret_rotation_conflict")
    read = tenant.http.get(f"{BASE}/{endpoint_id}", headers=tenant.as_admin()).json()
    assert read["secret_id"] == b["secret_id"]
    c = tenant.rotate(endpoint_id, read["secret_id"])
    assert c.status_code == 201, c.text
    stored = endpoint_row(tenant.app, uuid.UUID(endpoint_id))
    assert str(stored["secret_id"]) == c.json()["secret_id"]
    assert str(stored["previous_secret_id"]) == b["secret_id"]
    assert a["secret_id"] not in str(stored)
    assert reference_open(
        bytes(stored["previous_secret_ciphertext"]), tenant.id, stored["id"],
        stored["previous_secret_id"],
    ) == b["secret"]  # fmt: skip


def test_w13_rotate_validation(tenant: Tenant) -> None:
    created = tenant.created()
    endpoint_id = created["webhook_endpoint_id"]
    problem(
        tenant.http.post(f"{BASE}/{endpoint_id}/rotate-secret", json={}, headers=tenant.as_admin()),
        422,
        "validation_error",
    )
    problem(
        tenant.http.post(
            f"{BASE}/{endpoint_id}/rotate-secret",
            json={"current_secret_id": created["secret_id"], "secret": "whsec_mine"},
            headers=tenant.as_admin(),
        ),
        422,
        "forbidden_field",
    )
    assert (
        str(endpoint_row(tenant.app, uuid.UUID(endpoint_id))["secret_id"]) == created["secret_id"]
    )


def test_w13_rotating_a_disabled_endpoint_is_409(tenant: Tenant) -> None:
    created = tenant.created()
    tenant.disable(created["webhook_endpoint_id"])
    problem(
        tenant.rotate(created["webhook_endpoint_id"], created["secret_id"]),
        409,
        "webhook_endpoint_disabled",
    )
    stored = endpoint_row(tenant.app, uuid.UUID(created["webhook_endpoint_id"]))
    assert stored["secret_ciphertext"] is None and stored["previous_secret_ciphertext"] is None


# ---- W14: disable --------------------------------------------------------------------------------


def test_w14_disable_cancels_pending_in_the_same_transaction(tenant: Tenant) -> None:
    created = tenant.created()
    seeded = tenant.seeded(created)
    pending = [add_delivery(tenant.app, seeded)[0] for _ in range(3)]
    done, _, _ = add_delivery(tenant.app, seeded)
    tenant.app.execute(
        "UPDATE agentpay.webhook_deliveries SET attempt_count = 1, last_attempt_at = now()"
        " WHERE id = %s",
        (done,),
    )
    tenant.app.execute(
        "UPDATE agentpay.webhook_deliveries SET status = 'SUCCEEDED', next_attempt_at = NULL,"
        " completed_at = now(), last_response_status = 200 WHERE id = %s",
        (done,),
    )
    response = tenant.disable(created["webhook_endpoint_id"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == ENDPOINT_KEYS
    assert body["status"] == "DISABLED" and body["disabled_at"] is not None
    statuses = {
        r["id"]: r["status"]
        for r in rows(
            tenant.app,
            "SELECT id, status, xmin::text AS tx FROM agentpay.webhook_deliveries"
            " WHERE endpoint_id = %s",
            seeded.endpoint_id,
        )
    }
    assert [statuses[p] for p in pending] == ["CANCELLED"] * 3
    assert statuses[done] == "SUCCEEDED"
    stored = endpoint_row(tenant.app, seeded.endpoint_id)
    assert stored["secret_ciphertext"] is None and stored["secret_key_id"] is None
    (row,) = tenant.audit("webhook_endpoint.disabled")
    assert row["metadata"] == {"cancelled_delivery_count": 3}
    transactions = {
        r["tx"]
        for r in rows(
            tenant.app,
            "SELECT xmin::text AS tx FROM agentpay.webhook_deliveries WHERE id = ANY(%s)"
            " UNION SELECT xmin::text FROM agentpay.webhook_endpoints WHERE id = %s",
            pending,
            seeded.endpoint_id,
        )
    }
    assert transactions == {row["tx"]}, "endpoint, deliveries and audit must commit together"


def test_w14_disabling_twice_is_200_and_writes_nothing(tenant: Tenant) -> None:
    created = tenant.created()
    first = tenant.disable(created["webhook_endpoint_id"])
    before = endpoint_row(tenant.app, uuid.UUID(created["webhook_endpoint_id"]))
    second = tenant.disable(created["webhook_endpoint_id"])
    assert second.status_code == 200
    assert second.json() == first.json()
    assert endpoint_row(tenant.app, uuid.UUID(created["webhook_endpoint_id"])) == before
    assert len(tenant.audit("webhook_endpoint.disabled")) == 1


def test_w14_disable_with_a_body_is_validation_error(tenant: Tenant) -> None:
    created = tenant.created()
    response = tenant.http.post(
        f"{BASE}/{created['webhook_endpoint_id']}/disable",
        json={"status": "DISABLED"},
        headers=tenant.as_admin(),
    )
    assert response.status_code == 422
    assert endpoint_row(tenant.app, uuid.UUID(created["webhook_endpoint_id"]))["status"] == "ACTIVE"


def test_deliveries_read_shape_and_filters(tenant: Tenant) -> None:
    created = tenant.created()
    seeded = tenant.seeded(created)
    ids = [str(add_delivery(tenant.app, seeded)[0]) for _ in range(3)]
    path = f"{BASE}/{created['webhook_endpoint_id']}/deliveries"
    listed = tenant.http.get(path, headers=tenant.as_admin()).json()
    assert {d["delivery_id"] for d in listed["data"]} == set(ids)
    for item in listed["data"]:
        assert set(item) == DELIVERY_KEYS
        assert item["status"] == "PENDING" and item["attempt_count"] == 0
    tenant.disable(created["webhook_endpoint_id"])
    cancelled = tenant.http.get(path, params={"status": "CANCELLED"}, headers=tenant.as_admin())
    assert {d["delivery_id"] for d in cancelled.json()["data"]} == set(ids)
    assert all(d["next_attempt_at"] is None for d in cancelled.json()["data"])
    pending = tenant.http.get(path, params={"status": "PENDING"}, headers=tenant.as_admin())
    assert pending.json()["data"] == []
    problem(
        tenant.http.get(path, params={"body": "1"}, headers=tenant.as_admin()),
        422,
        "validation_error",
    )


# ---- F-127, F-128: races on real PostgreSQL ------------------------------------------------------


def _race(calls: list[Any]) -> list[Any]:
    gate = threading.Barrier(len(calls))
    results: list[Any] = [None] * len(calls)

    def run(index: int) -> None:
        gate.wait()
        results[index] = calls[index]()

    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    return results


def _fresh_client(api: str) -> httpx.Client:
    return httpx.Client(base_url=api, trust_env=False, timeout=60)


def test_f127_eleven_concurrent_creates_with_nine_active(tenant: Tenant, api: str) -> None:
    for _ in range(9):
        tenant.created()
    clients = [_fresh_client(api) for _ in range(11)]
    try:
        results = _race(
            [
                lambda c=c: c.post(
                    BASE,
                    json={
                        "url": f"https://hooks.example.com/{uuid.uuid4().hex}",
                        "event_types": TYPES,
                    },
                    headers=tenant.as_admin(),
                )
                for c in clients
            ]
        )
    finally:
        for c in clients:
            c.close()
    outcome = Counter(
        (r.status_code, r.json().get("code")) if r.status_code != 201 else (201, None)
        for r in results
    )
    assert outcome == Counter({(201, None): 1, (409, "webhook_endpoint_limit_reached"): 10})
    active = rows(
        tenant.app,
        "SELECT slot FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND status = 'ACTIVE'",
        tenant.id,
    )
    assert sorted(r["slot"] for r in active) == list(range(1, 11))
    assert len(tenant.audit("webhook_endpoint.created")) == 10


def test_f127_concurrent_creates_of_one_url(tenant: Tenant, api: str) -> None:
    clients = [_fresh_client(api) for _ in range(8)]
    try:
        results = _race(
            [
                lambda c=c: c.post(
                    BASE,
                    json={"url": "https://hooks.example.com/race", "event_types": TYPES},
                    headers=tenant.as_admin(),
                )
                for c in clients
            ]
        )
    finally:
        for c in clients:
            c.close()
    codes = Counter(r.status_code for r in results)
    assert codes == Counter({201: 1, 409: 7})
    assert all(
        r.json()["code"] == "webhook_endpoint_url_conflict" for r in results if r.status_code == 409
    )
    assert len(tenant.audit("webhook_endpoint.created")) == 1


def test_f128_concurrent_rotations_naming_one_secret(tenant: Tenant, api: str) -> None:
    created = tenant.created()
    clients = [_fresh_client(api) for _ in range(8)]
    try:
        results = _race(
            [
                lambda c=c: c.post(
                    f"{BASE}/{created['webhook_endpoint_id']}/rotate-secret",
                    json={"current_secret_id": created["secret_id"]},
                    headers=tenant.as_admin(),
                )
                for c in clients
            ]
        )
    finally:
        for c in clients:
            c.close()
    codes = Counter(r.status_code for r in results)
    assert codes == Counter({201: 1, 409: 7})
    winner = next(r.json() for r in results if r.status_code == 201)
    stored = endpoint_row(tenant.app, uuid.UUID(created["webhook_endpoint_id"]))
    assert str(stored["secret_id"]) == winner["secret_id"]
    assert str(stored["previous_secret_id"]) == created["secret_id"]
    assert len(tenant.audit("webhook_endpoint.secret_rotated")) == 1


def test_f128_rotation_racing_disable(tenant: Tenant, api: str) -> None:
    for _ in range(5):
        created = tenant.created()
        endpoint_id = created["webhook_endpoint_id"]
        rotate_path = f"{BASE}/{endpoint_id}/rotate-secret"
        disable_path = f"{BASE}/{endpoint_id}/disable"
        rotate_body = {"current_secret_id": created["secret_id"]}
        with _fresh_client(api) as a, _fresh_client(api) as b:
            rotate, disable = _race(
                [
                    lambda a=a, p=rotate_path, j=rotate_body: a.post(
                        p, json=j, headers=tenant.as_admin()
                    ),
                    lambda b=b, p=disable_path: b.post(p, headers=tenant.as_admin()),
                ]
            )
        assert disable.status_code == 200
        assert rotate.status_code in (201, 409), rotate.text
        if rotate.status_code == 409:
            assert rotate.json()["code"] == "webhook_endpoint_disabled"
        stored = endpoint_row(tenant.app, uuid.UUID(endpoint_id))
        assert stored["status"] == "DISABLED"
        assert stored["secret_ciphertext"] is None and stored["previous_secret_ciphertext"] is None


# ---- §21.11.3 rate-limit classes -----------------------------------------------------------------


def test_route_classes_after_m8() -> None:
    from apps.api.rate_limits import FAILS_CLOSED, ROUTE_CLASSES, RateLimitClass

    expected = {
        ("POST", "/v1/webhook-endpoints"): RateLimitClass.AUTHORITY_GRANT,
        ("GET", "/v1/webhook-endpoints"): RateLimitClass.READ,
        ("GET", "/v1/webhook-endpoints/{webhook_endpoint_id}"): RateLimitClass.READ,
        ("POST", "/v1/webhook-endpoints/{webhook_endpoint_id}/disable"): (
            RateLimitClass.AUTHORITY_REMOVAL
        ),
        ("POST", "/v1/webhook-endpoints/{webhook_endpoint_id}/rotate-secret"): (
            RateLimitClass.AUTHORITY_REMOVAL
        ),
        ("GET", "/v1/webhook-endpoints/{webhook_endpoint_id}/deliveries"): RateLimitClass.READ,
    }
    for route, limit_class in expected.items():
        assert ROUTE_CLASSES.get(route) == limit_class, route
    assert len(ROUTE_CLASSES) == 30
    assert RateLimitClass.AUTHORITY_GRANT in FAILS_CLOSED


def test_cache_control_no_store_on_errors_too(tenant: Tenant) -> None:
    for response in (
        tenant.http.get(f"{BASE}/{uuid.uuid4()}", headers=tenant.as_admin()),
        tenant.create("https://127.0.0.1/"),
        tenant.http.get(BASE, headers=tenant.as_admin()),
    ):
        assert "no-store" in response.headers.get("cache-control", ""), response.status_code


def test_expired_previous_secret_is_projected_as_null(tenant: Tenant) -> None:
    created = tenant.created()
    tenant.rotate(created["webhook_endpoint_id"], created["secret_id"])
    tenant.app.execute(
        "UPDATE agentpay.webhook_endpoints SET previous_secret_expires_at = %s WHERE id = %s",
        (datetime.now(UTC) - timedelta(seconds=1), created["webhook_endpoint_id"]),
    )
    read = tenant.http.get(f"{BASE}/{created['webhook_endpoint_id']}", headers=tenant.as_admin())
    assert read.json()["previous_secret_expires_at"] is None
