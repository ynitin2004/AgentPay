"""``POST /v1/purchase-requests`` over HTTP against the migrated schema, as ``agentpay_app``
(task M2-07; API_SPEC §1.6, §1.7, §5.2, §6.14, §13; DATA_MODEL §16.8; F-47, F-49).

Wired as ``apps.api.main.build_app`` wires it. Every outcome is checked in the response and in
the rows PostgreSQL holds: the purchase with its decision, policy version and snapshot; the
idempotency record holding the exact response bytes; the ``purchase_request.created`` audit row
in the same transaction (same ``xmin``); and nothing at all for a refused request.
"""

import hashlib
import json
import threading
import time
import uuid
from collections.abc import Iterator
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
    purchase_services,
)

from .conftest import PostgresInstance
from .test_admin_endpoints_http import KEY, engine, seed_human, settings, token

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

PATH = "/v1/purchase-requests"
MAX_WIRE = 2**53 - 1


async def _reachable() -> None:
    return None


def build_purchase_app(settings: Settings, engine: sa.Engine) -> FastAPI:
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
        purchases=purchase_services(
            uow,
            metrics.rejection_record_failures,
            metrics.security_events,
            reservation_ttl_seconds=settings.reservation_ttl_seconds,
        ),
    )


def policy_document(base_version: int | None, maximum: int = 8_000_000) -> dict[str, Any]:
    """The API_SPEC §6.11 example policy."""
    return {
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


def purchase(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "merchant_id": "merchant-flipkart-demo",
        "amount_minor": 2_000_000,
        "currency": "INR",
        "purpose": "Replacement laptop for the design team",
    }
    body.update(overrides)
    return body


class Env:
    """A fresh tenant with a tenant admin and one agent holding ``purchase:create``."""

    def __init__(self, client: TestClient, app: psycopg.Connection) -> None:
        self.client = client
        self.app = app
        _, platform = seed_human(app, platform_admin=True)
        response = client.post(
            "/v1/tenants",
            json={"name": f"Purchases {uuid.uuid4().hex[:10]}"},
            headers=self.human(platform),
        )
        assert response.status_code == 201, response.text
        self.tenant_id = uuid.UUID(response.json()["tenant_id"])
        _, self.admin = seed_human(app, tenant_id=self.tenant_id, tenant_admin=True)
        self.agent_id, self.credential_id, self.secret = self.register()

    @staticmethod
    def human(subject: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token(subject)}"}

    def register(self, scopes: list[str] | None = None) -> tuple[str, str, str]:
        response = self.client.post(
            "/v1/agents",
            json={
                "name": f"agent-{uuid.uuid4().hex[:8]}",
                "scopes": scopes or ["purchase:create", "purchase:read"],
            },
            headers=self.human(self.admin),
        )
        assert response.status_code == 201, response.text
        body = response.json()
        return body["agent_id"], body["credential"]["credential_id"], body["credential"]["secret"]

    def put_policy(self, base_version: int | None = None, maximum: int = 8_000_000) -> str:
        response = self.client.put(
            f"/v1/agents/{self.agent_id}/policies",
            json=policy_document(base_version, maximum),
            headers=self.human(self.admin),
        )
        assert response.status_code == 201, response.text
        return str(response.json()["policy_version_id"])

    def post(
        self,
        body: Any,
        key: str | None = "key-1",
        secret: str | None = None,
        raw: bytes | None = None,
        **headers: str,
    ) -> Any:  # httpx Response
        sent = {"Authorization": f"Bearer {secret or self.secret}", **headers}
        if key is not None:
            sent["Idempotency-Key"] = key
        if raw is not None:
            sent.setdefault("Content-Type", "application/json")
            return self.client.post(PATH, content=raw, headers=sent)
        return self.client.post(PATH, json=body, headers=sent)

    def rows(self, query: str, *params: object) -> list[dict[str, Any]]:
        with self.app.cursor(row_factory=dict_row) as cursor:
            return cursor.execute(query, params).fetchall()

    def purchases(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT *, xmin::text AS tx FROM agentpay.purchase_requests"
            " WHERE tenant_id = %s ORDER BY created_at, id",
            self.tenant_id,
        )

    def records(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT *, xmin::text AS tx FROM agentpay.idempotency_records"
            " WHERE tenant_id = %s ORDER BY created_at, id",
            self.tenant_id,
        )

    def audit(self, action: str) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT *, xmin::text AS tx FROM agentpay.audit_events"
            " WHERE tenant_id = %s AND action = %s ORDER BY created_at, id",
            self.tenant_id,
            action,
        )


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as client:
        yield Env(client, app)


def problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    return body


def assert_nothing_written(env: Env) -> None:
    assert env.purchases() == []
    assert env.records() == []
    assert env.audit("purchase_request.created") == []


# ---- decisions -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("amount", "decision", "status", "codes"),
    [
        (2_000_000, "AUTHORIZE", "APPROVED", ["WITHIN_POLICY"]),
        (
            2_500_001,
            "REQUIRE_HUMAN_APPROVAL",
            "PENDING_APPROVAL",
            ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        ),
        (9_000_000, "DENY", "DENIED", ["AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
    ],
)
def test_each_decision_is_stored_with_its_version_snapshot_audit_and_response(
    env: Env, amount: int, decision: str, status: str, codes: list[str]
) -> None:
    version_id = env.put_policy()

    response = env.post(purchase(amount_minor=amount))

    assert response.status_code == 201, response.text
    assert response.headers["content-type"] == "application/json"
    assert "idempotency-replayed" not in response.headers
    body = response.json()
    assert response.headers["location"] == f"{PATH}/{body['request_id']}"
    assert body == {
        "request_id": body["request_id"],
        "tenant_id": str(env.tenant_id),
        "agent_id": env.agent_id,
        "merchant_id": "merchant-flipkart-demo",
        "amount_minor": amount,
        "currency": "INR",
        "purpose": "Replacement laptop for the design team",
        "description": None,
        "status": status,
        "decision": decision,
        "reason_codes": codes,
        "policy_version_id": version_id,
        "policy_version": 1,
        "reservation": None if decision == "DENY" else body["reservation"],
        "created_at": body["created_at"],
        "updated_at": body["created_at"],
        # M4 (API_SPEC §6.14, §16.2): the reservation's deadline, null for DENY; no approval yet.
        "expires_at": None if decision == "DENY" else body["reservation"]["expires_at"],
        "approval": None,
        # M5 (API_SPEC §17.11): no grant and no execution at creation.
        "grant": None,
        "execution": None,
    }
    # The reservation member sits between policy_version and created_at (API_SPEC §6.14).
    assert list(body)[12:15] == ["policy_version", "reservation", "created_at"]
    assert list(body)[-5:] == ["updated_at", "expires_at", "approval", "grant", "execution"]
    [row] = env.purchases()
    assert str(row["id"]) == body["request_id"]
    assert (row["decision"], row["status"], row["reason_codes"]) == (decision, status, codes)
    assert str(row["policy_version_id"]) == version_id
    [version] = env.rows(
        "SELECT content_hash FROM agentpay.policy_versions WHERE id = %s", uuid.UUID(version_id)
    )
    assert policy_content_hash(row["policy_snapshot"]) == bytes(version["content_hash"])
    [record] = env.records()
    assert record["response_status"] == 201
    assert bytes(record["response_body"]) == response.content
    assert (record["resource_id"], record["operation"]) == (row["id"], "purchase_request.create")
    assert bytes(record["request_hash"]) == bytes(row["request_hash"])
    [audit] = env.audit("purchase_request.created")
    # One transaction: claim, purchase, audit and stored response (DATA_MODEL §16.8).
    assert audit["tx"] == row["tx"] == record["tx"]
    assert (audit["actor_type"], str(audit["actor_id"])) == ("agent", env.agent_id)
    assert (audit["resource_type"], audit["resource_id"]) == ("purchase_request", row["id"])
    reservations = env.rows(
        "SELECT *, xmin::text AS tx FROM agentpay.spending_reservations WHERE tenant_id = %s",
        env.tenant_id,
    )
    buckets = env.rows(
        "SELECT *, xmin::text AS tx FROM agentpay.budget_buckets WHERE tenant_id = %s",
        env.tenant_id,
    )
    if decision == "DENY":
        # ADR-093: a policy DENY touches no bucket and holds nothing.
        assert reservations == [] and buckets == []
        reservation_id = budget_period = None
    else:
        [reservation] = reservations
        [bucket] = buckets
        # The hold, the counter and the purchase commit together (DATA_MODEL §17.5).
        assert reservation["tx"] == bucket["tx"] == row["tx"]
        assert (reservation["purchase_request_id"], reservation["amount_minor"]) == (
            row["id"],
            amount,
        )
        assert (reservation["status"], reservation["closed_at"]) == ("HELD", None)
        assert reservation["budget_period"] == row["created_at"].date()
        assert (reservation["expires_at"] - reservation["created_at"]).total_seconds() == 3600
        assert (bucket["reserved_minor"], bucket["committed_minor"]) == (amount, 0)
        assert bucket["limit_minor"] == 15_000_000
        reservation_id = str(reservation["id"])
        budget_period = reservation["budget_period"].isoformat()
        assert body["reservation"] == {
            "status": "HELD",
            "budget_period": budget_period,
            "expires_at": reservation["expires_at"].strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        }
    assert audit["metadata"] == {
        "decision": decision,
        "reason_codes": codes,
        "policy_version_id": version_id,
        "merchant_id": "merchant-flipkart-demo",
        "amount_minor": amount,
        "currency": "INR",
        "reservation_id": reservation_id,
        "budget_period": budget_period,
    }


def test_no_policy_is_a_stored_deny_without_version_or_snapshot(env: Env) -> None:
    response = env.post(purchase())

    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["decision"], body["status"]) == ("DENY", "DENIED")
    assert body["reason_codes"] == ["POLICY_NOT_CONFIGURED"]
    assert (body["policy_version_id"], body["policy_version"]) == (None, None)
    [row] = env.purchases()
    assert row["policy_version_id"] is None and row["policy_snapshot"] is None


def test_suspended_agent_is_a_stored_deny(env: Env) -> None:
    env.put_policy()
    response = env.client.patch(
        f"/v1/agents/{env.agent_id}", json={"status": "SUSPENDED"}, headers=env.human(env.admin)
    )
    assert response.status_code == 200, response.text

    body = env.post(purchase()).json()

    assert (body["decision"], body["reason_codes"]) == ("DENY", ["AGENT_SUSPENDED"])


def test_currency_is_upper_cased_and_unsupported_or_unlisted_values_deny(env: Env) -> None:
    env.put_policy()

    unsupported = env.post(purchase(currency="eur"), key="k-eur").json()
    unlisted = env.post(
        purchase(currency="usd", merchant_id="merchant-unknown-demo"), key="k-usd"
    ).json()

    assert (unsupported["currency"], unsupported["reason_codes"]) == (
        "EUR",
        ["CURRENCY_NOT_SUPPORTED"],
    )
    assert (unlisted["currency"], unlisted["reason_codes"]) == (
        "USD",
        ["CURRENCY_NOT_ALLOWED", "MERCHANT_NOT_ALLOWED"],
    )


def test_no_request_reaches_authorized_even_by_direct_insert(env: Env) -> None:
    env.put_policy()
    env.post(purchase())
    [row] = env.purchases()

    with pytest.raises(psycopg.errors.CheckViolation) as caught:
        env.app.execute(
            "INSERT INTO agentpay.purchase_requests (id, tenant_id, agent_id, merchant_id,"
            " amount_minor, currency, purpose, status, decision, reason_codes,"
            " policy_version_id, policy_snapshot, request_hash, created_at, updated_at)"
            " SELECT %s, tenant_id, agent_id, merchant_id, amount_minor, currency, purpose,"
            " 'AUTHORIZED', decision, reason_codes, policy_version_id, policy_snapshot,"
            " request_hash, created_at, updated_at FROM agentpay.purchase_requests WHERE id = %s",
            (uuid.uuid4(), row["id"]),
        )
    # From 69a91957fb9a the BEFORE INSERT trigger refuses a status a request is never born in,
    # before purchase_requests_status_valid and purchase_requests_decision_status (which also
    # refuse it) are evaluated.
    assert caught.value.diag.constraint_name == "purchase_requests_created_status"


# ---- idempotency (API_SPEC §5.2) -------------------------------------------------------------


def test_replay_is_byte_identical_with_the_replayed_header_and_writes_nothing(env: Env) -> None:
    env.put_policy()
    first = env.post(purchase(amount_minor=2_500_001))

    # Key order, whitespace and currency case do not change the canonical hash.
    raw = (
        b'{ "purpose": "Replacement laptop for the design team", "currency": "inr",'
        b' "amount_minor": 2500001,  "merchant_id": "merchant-flipkart-demo" }'
    )
    again = env.post(None, raw=raw)

    assert again.status_code == 201, again.text
    assert again.content == first.content
    assert again.headers["idempotency-replayed"] == "true"
    assert again.headers["location"] == first.headers["location"]
    assert len(env.purchases()) == 1
    assert len(env.records()) == 1
    assert len(env.audit("purchase_request.created")) == 1


def test_replay_after_a_policy_change_returns_the_original_decision(env: Env) -> None:
    env.put_policy()
    first = env.post(purchase(amount_minor=9_000_000))
    env.put_policy(base_version=1, maximum=9_500_000)

    again = env.post(purchase(amount_minor=9_000_000))

    assert again.content == first.content
    assert again.json()["decision"] == "DENY"


def test_different_payload_same_key_is_409_and_audited_with_the_key_hash(env: Env) -> None:
    env.put_policy()
    first = env.post(purchase(), key="reused-key")
    [record_before] = env.records()

    response = env.post(purchase(amount_minor=2_000_001), key="reused-key")

    problem(response, 409, "idempotency_key_conflict")
    assert "reused-key" not in response.text
    assert len(env.purchases()) == 1
    [record_after] = env.records()
    assert record_after == record_before
    [conflict] = env.audit("purchase_request.idempotency_conflict")
    assert str(conflict["resource_id"]) == first.json()["request_id"]
    assert conflict["metadata"] == {
        "idempotency_key_sha256": hashlib.sha256(b"reused-key").hexdigest()
    }
    assert conflict["tx"] != record_after["tx"]


def test_an_expired_record_is_taken_over_by_a_new_purchase(
    env: Env, superuser: psycopg.Connection
) -> None:
    """F-49: the janitor has not run; the record is past its 24 h and counts as absent."""
    env.put_policy()
    first = env.post(purchase())
    superuser.execute(
        "UPDATE agentpay.idempotency_records SET created_at = created_at - interval '25 hours',"
        " expires_at = expires_at - interval '25 hours' WHERE tenant_id = %s",
        (env.tenant_id,),
    )

    second = env.post(purchase(amount_minor=3_000_000))

    assert second.status_code == 201, second.text
    assert "idempotency-replayed" not in second.headers
    assert second.json()["request_id"] != first.json()["request_id"]
    assert len(env.purchases()) == 2
    [record] = env.records()
    assert str(record["resource_id"]) == second.json()["request_id"]
    assert bytes(record["response_body"]) == second.content


def test_same_key_in_another_agent_or_tenant_is_independent(
    env: Env, settings: Settings, engine: sa.Engine, app: psycopg.Connection
) -> None:
    env.put_policy()
    other_agent, _, other_secret = env.register()
    other_tenant = Env(env.client, app)

    responses = [
        env.post(purchase(), key="shared"),
        env.post(purchase(), key="shared", secret=other_secret),
        other_tenant.post(purchase(), key="shared"),
    ]

    assert [r.status_code for r in responses] == [201, 201, 201]
    assert all("idempotency-replayed" not in r.headers for r in responses)
    owners = [(r.json()["tenant_id"], r.json()["agent_id"]) for r in responses]
    assert owners == [
        (str(env.tenant_id), env.agent_id),
        (str(env.tenant_id), other_agent),
        (str(other_tenant.tenant_id), other_tenant.agent_id),
    ]


# ---- input (API_SPEC §1.6 step 6, §1.7, ADR-089) ---------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b'"6499900"',
        b"6499900.0",
        b"6.4999e6",
        b"6499900e0",
        b"true",
        b"null",
        b"[1]",
        b"0",
        b"-5",
        str(MAX_WIRE + 1).encode(),
    ],
)
def test_amount_minor_must_be_a_json_integer_in_range(env: Env, raw: bytes) -> None:
    env.put_policy()
    body = (
        b'{"merchant_id": "merchant-flipkart-demo", "currency": "INR",'
        b' "purpose": "Laptop", "amount_minor": ' + raw + b"}"
    )

    response = env.post(None, raw=body)

    problem(response, 422, "validation_error")
    assert_nothing_written(env)


def test_the_largest_wire_amount_is_accepted(env: Env) -> None:
    env.put_policy()

    body = env.post(purchase(amount_minor=MAX_WIRE)).json()

    assert (body["amount_minor"], body["reason_codes"]) == (
        MAX_WIRE,
        ["AMOUNT_EXCEEDS_TRANSACTION_MAX"],
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("purpose", "pay with agp_0190 now"),
        ("purpose", "AGP_"),
        ("description", "x agp_ y"),
        # ADR-120: the grant-token prefix, in any case, also hidden by a soft hyphen.
        ("purpose", "pay with grt_0190 now"),
        ("purpose", "GRT_"),
        ("description", "x g\u00adrt_ y"),
    ],
)
def test_credential_shaped_text_is_refused_and_never_echoed(
    env: Env, field: str, value: str, caplog: pytest.LogCaptureFixture
) -> None:
    env.put_policy()

    response = env.post(purchase(**{field: value}))

    body = problem(response, 422, "validation_error")
    assert body["errors"][0]["location"] == ["body", field]
    assert value not in response.text
    assert value not in caplog.text
    assert_nothing_written(env)


@pytest.mark.parametrize(
    "body",
    [
        purchase(tenant_id=str(uuid.uuid4())),
        purchase(agent_id=str(uuid.uuid4())),
        purchase(status="AUTHORIZED"),
        purchase(decision="AUTHORIZE"),
        purchase(policy_version_id=str(uuid.uuid4())),
    ],
)
def test_server_owned_fields_are_refused_and_recorded(env: Env, body: dict[str, Any]) -> None:
    response = env.post(body)

    problem(response, 422, "forbidden_field")
    assert_nothing_written(env)
    [rejected] = env.audit("request.rejected")
    assert (rejected["actor_type"], str(rejected["actor_id"])) == ("agent", env.agent_id)


def test_validation_failures_do_not_consume_the_key(env: Env) -> None:
    env.put_policy()
    problem(env.post(purchase(currency="IN")), 422, "validation_error")
    problem(env.post(purchase(extra="x")), 422, "validation_error")

    response = env.post(purchase())

    assert response.status_code == 201, response.text
    assert "idempotency-replayed" not in response.headers


@pytest.mark.parametrize(
    ("key", "code"),
    [
        (None, "idempotency_key_required"),
        ("", "invalid_idempotency_key"),
        ("k" * 129, "invalid_idempotency_key"),
        ("has space", "invalid_idempotency_key"),
        ("xAGP_y", "invalid_idempotency_key"),
        ("xGRT_y", "invalid_idempotency_key"),
        ("grt_looks-like-a-grant", "invalid_idempotency_key"),
    ],
)
def test_idempotency_key_rules(env: Env, key: str | None, code: str) -> None:
    response = env.post(purchase(), key=key)

    problem(response, 400, code)
    if key:
        assert key not in response.text
    assert_nothing_written(env)


def test_order_of_checks_media_type_then_key_then_fields(env: Env) -> None:
    problem(
        env.post(None, key=None, raw=b"{}", **{"Content-Type": "text/plain"}),
        415,
        "unsupported_media_type",
    )
    problem(env.post({"tenant_id": "x"}, key=None), 400, "idempotency_key_required")


def test_a_repeated_idempotency_key_header_is_refused(env: Env) -> None:
    response = env.client.post(
        PATH,
        json=purchase(),
        headers=[  # type: ignore[arg-type]
            ("Authorization", f"Bearer {env.secret}"),
            ("Idempotency-Key", "a"),
            ("Idempotency-Key", "b"),
        ],
    )

    problem(response, 400, "invalid_idempotency_key")


# ---- identity (API_SPEC §6.14 Identity, ADR-083) ---------------------------------------------


def test_human_and_wrong_scope_callers_are_refused(env: Env) -> None:
    human = env.client.post(
        PATH, json=purchase(), headers={**env.human(env.admin), "Idempotency-Key": "k"}
    )
    problem(human, 403, "principal_type_not_allowed")
    _, _, read_only = env.register(scopes=["purchase:read"])
    scoped = problem(env.post(purchase(), secret=read_only), 403, "insufficient_scope")
    assert scoped["required_scopes"] == ["purchase:create"]
    assert_nothing_written(env)


def test_revocation_committed_while_creation_waits_is_a_401(
    env: Env, postgres: PostgresInstance
) -> None:
    """F-47: a revoke holding the agent row lock commits while creation waits at §16.8 step 1;
    creation then sees the revoked agent and answers 401 with nothing written."""
    env.put_policy()
    agent_id = uuid.UUID(env.agent_id)
    result: dict[str, Any] = {}
    with postgres.connect_app() as revoker:
        revoker.autocommit = False
        revoker.execute("SELECT 1 FROM agentpay.agents WHERE id = %s FOR UPDATE", (agent_id,))
        worker = threading.Thread(target=lambda: result.setdefault("r", env.post(purchase())))
        worker.start()
        _wait_for_lock_waiter(postgres, "agents")
        revoker.execute(
            "UPDATE agentpay.agent_credentials SET revoked_at = now(),"
            " revocation_reason = 'AGENT_REVOKED' WHERE agent_id = %s AND revoked_at IS NULL",
            (agent_id,),
        )
        revoker.execute(
            "UPDATE agentpay.agents SET status = 'REVOKED', revoked_at = now(),"
            " updated_at = now() WHERE id = %s",
            (agent_id,),
        )
        revoker.commit()
        worker.join(timeout=10)

    response = result["r"]
    problem(response, 401, "credential_revoked")
    assert response.headers["www-authenticate"].startswith("Bearer")
    assert_nothing_written(env)
    [rejected] = env.audit("auth.rejected")
    assert rejected["metadata"] == {"reason": "agent_revoked"}
    assert str(rejected["resource_id"]) == env.credential_id


def _wait_for_lock_waiter(postgres: PostgresInstance, table: str) -> None:
    """Until a statement on ``table`` with ``FOR SHARE`` waits on a lock (a row-lock wait is a
    ``transactionid`` lock in ``pg_locks``, so the statement text identifies it)."""
    deadline = time.monotonic() + 5
    with postgres.connect_superuser() as observer:
        while time.monotonic() < deadline:
            waiting = observer.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
                " AND query ILIKE %s",
                (f"%{table}%FOR SHARE%",),
            ).fetchone()
            if waiting is not None and waiting[0] > 0:
                return
            time.sleep(0.02)
    raise AssertionError(f"no transaction waited on {table}")


def test_the_body_never_chooses_tenant_or_agent(env: Env, app: psycopg.Connection) -> None:
    env.put_policy()
    other = Env(env.client, app)

    body = env.post(purchase()).json()

    assert (body["tenant_id"], body["agent_id"]) == (str(env.tenant_id), env.agent_id)
    assert other.purchases() == []
    assert json.loads(env.records()[0]["response_body"])["tenant_id"] == str(env.tenant_id)
