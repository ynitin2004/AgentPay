"""QA M3-04: the budget step of ``POST /v1/purchase-requests`` probed over HTTP with real agent
credentials against real PostgreSQL, as ``agentpay_app`` (DATA_MODEL §17.5, §17.7, §17.9, §17.11,
§17.12; API_SPEC §6.14-§6.16, §7.6, §13.3 B, §13.4; ADR-092 to ADR-095; FAILURE_MATRIX F-51,
F-52, F-59, F-60).

Written from the spec, independently of the developer's ``test_create_purchase_budget.py``.
Every test ends by running the DATA_MODEL §17.9 reconciliation queries over its tenant(s); a
returned row is a failure.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agentpay.application.create_purchase_request import CreatePurchaseRequest
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.settings import Settings

from .conftest import PostgresInstance
from .test_admin_endpoints_http import engine, settings
from .test_create_purchase_request import PATH, Env, build_purchase_app, problem, purchase

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

MERCHANT = "merchant-flipkart-demo"
THRESHOLD = 2_500_000
MAXIMUM = 8_000_000
TIMESTAMP = "%Y-%m-%dT%H:%M:%S.%fZ"

# DATA_MODEL §17.9 (a), scoped to one tenant.
RECONCILE_BUCKETS = """
SELECT b.tenant_id, b.agent_id, b.currency, b.budget_period,
       b.limit_minor, b.reserved_minor, b.committed_minor,
       COALESCE(s.held_minor, 0) AS held_sum, COALESCE(s.committed_sum, 0) AS committed_sum
  FROM agentpay.budget_buckets b
  LEFT JOIN (SELECT tenant_id, agent_id, currency, budget_period,
                    sum(amount_minor) FILTER (WHERE status = 'HELD')      AS held_minor,
                    sum(amount_minor) FILTER (WHERE status = 'COMMITTED') AS committed_sum
               FROM agentpay.spending_reservations
              GROUP BY tenant_id, agent_id, currency, budget_period) s
    USING (tenant_id, agent_id, currency, budget_period)
 WHERE b.tenant_id = %(t)s
   AND (b.reserved_minor  <> COALESCE(s.held_minor, 0)
    OR b.committed_minor <> COALESCE(s.committed_sum, 0)
    OR b.reserved_minor + b.committed_minor > b.limit_minor)
"""

# DATA_MODEL §17.9 (b), scoped to one tenant. :since = epoch: every purchase here is from M3.
RECONCILE_DECISIONS = """
SELECT pr.tenant_id, pr.id, pr.decision, r.id AS reservation_id
  FROM agentpay.purchase_requests pr
  LEFT JOIN agentpay.spending_reservations r ON r.purchase_request_id = pr.id
 WHERE pr.tenant_id = %(t)s
   AND ((pr.decision = 'DENY' AND r.id IS NOT NULL)
    OR (pr.decision <> 'DENY' AND r.id IS NULL))
"""


def assert_reconciled(app: psycopg.Connection, tenant_id: uuid.UUID) -> None:
    buckets = app.execute(RECONCILE_BUCKETS, {"t": tenant_id}).fetchall()
    decisions = app.execute(RECONCILE_DECISIONS, {"t": tenant_id}).fetchall()
    assert (buckets, decisions) == ([], []), (buckets, decisions)


def limit_entry(
    currency: str = "INR",
    daily: int = 15_000_000,
    maximum: int = MAXIMUM,
    threshold: int = THRESHOLD,
) -> dict[str, Any]:
    return {
        "currency": currency,
        "per_transaction_max_minor": maximum,
        "daily_limit_minor": daily,
        "approval_threshold_minor": threshold,
    }


def put_policy(
    env: Env,
    entries: list[dict[str, Any]],
    base_version: int | None,
    agent_id: str | None = None,
    blocked: list[str] | None = None,
) -> None:
    document: dict[str, Any] = {
        "limits": entries,
        "allowed_merchants": [MERCHANT],
        "base_version": base_version,
    }
    if blocked is not None:
        document["blocked_merchants"] = blocked
    response = env.client.put(
        f"/v1/agents/{agent_id or env.agent_id}/policies",
        json=document,
        headers=env.human(env.admin),
    )
    assert response.status_code == 201, response.text


def created(response: Any) -> dict[str, Any]:
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def buckets(env: Env) -> list[dict[str, Any]]:
    return env.rows(
        "SELECT *, xmin::text AS tx FROM agentpay.budget_buckets"
        " WHERE tenant_id = %s ORDER BY agent_id, currency",
        env.tenant_id,
    )


def reservations(env: Env) -> list[dict[str, Any]]:
    return env.rows(
        "SELECT *, xmin::text AS tx FROM agentpay.spending_reservations"
        " WHERE tenant_id = %s ORDER BY created_at, id",
        env.tenant_id,
    )


def is_budget_denial(body: dict[str, Any]) -> bool:
    return (body["decision"], body["status"], body["reason_codes"], body["reservation"]) == (
        "DENY",
        "DENIED",
        ["DAILY_LIMIT_EXCEEDED"],
        None,
    )


def walk_keys(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from walk_keys(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from walk_keys(inner)


def agent_headers(env: Env) -> dict[str, str]:
    return {"Authorization": f"Bearer {env.secret}"}


@pytest.fixture
def client(settings: Settings, engine: sa.Engine) -> Iterator[TestClient]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as c:
        yield c


@pytest.fixture
def env(client: TestClient, app: psycopg.Connection) -> Iterator[Env]:
    environment = Env(client, app)
    yield environment
    assert_reconciled(app, environment.tenant_id)


# --- Boundaries and the final decision (API_SPEC §13.3 B, §13.4; ADR-093; F-60) -------------


def test_exactly_at_the_limit_is_admitted_and_one_minor_unit_over_is_denied_alone(
    env: Env,
) -> None:
    put_policy(env, [limit_entry(daily=5_000_000)], None)
    created(env.post(purchase(amount_minor=2_000_000), key="a"))
    created(env.post(purchase(amount_minor=2_000_000), key="b"))

    over = created(env.post(purchase(amount_minor=1_000_001), key="over"))
    exact = created(env.post(purchase(amount_minor=1_000_000), key="exact"))
    after = created(env.post(purchase(amount_minor=1), key="one-more"))

    assert is_budget_denial(over), over
    assert (exact["decision"], exact["status"], exact["reason_codes"]) == (
        "AUTHORIZE",
        "APPROVED",
        ["WITHIN_POLICY"],
    )
    assert exact["reservation"]["status"] == "HELD"
    assert is_budget_denial(after), after
    [bucket] = buckets(env)
    assert (bucket["limit_minor"], bucket["reserved_minor"], bucket["committed_minor"]) == (
        5_000_000,
        5_000_000,
        0,
    )
    held = {str(r["purchase_request_id"]) for r in reservations(env)}
    assert over["request_id"] not in held and after["request_id"] not in held
    assert exact["request_id"] in held and len(held) == 3
    # Stored as the response says.
    [row] = env.rows(
        "SELECT decision, status, reason_codes FROM agentpay.purchase_requests WHERE id = %s",
        uuid.UUID(over["request_id"]),
    )
    assert (row["decision"], row["status"], row["reason_codes"]) == (
        "DENY",
        "DENIED",
        ["DAILY_LIMIT_EXCEEDED"],
    )


def test_a_single_request_above_threshold_and_above_the_daily_limit_is_denied_not_pending(
    env: Env,
) -> None:
    # Daily limit below the per-transaction maximum: a fresh bucket, nothing used yet.
    put_policy(env, [limit_entry(daily=3_000_000)], None)

    body = created(env.post(purchase(amount_minor=3_000_001), key="big"))

    assert is_budget_denial(body), body
    assert reservations(env) == []
    # The bucket made at 5a for a request denied at 5c stays, with zero counters (§17.5).
    [bucket] = buckets(env)
    assert (bucket["reserved_minor"], bucket["committed_minor"]) == (0, 0)
    pending = created(env.post(purchase(amount_minor=3_000_000), key="fits"))
    assert (pending["status"], pending["reservation"]["status"]) == ("PENDING_APPROVAL", "HELD")


def test_a_pending_approval_holds_its_amount_with_a_held_reservation(env: Env) -> None:
    put_policy(env, [limit_entry()], None)

    body = created(env.post(purchase(amount_minor=THRESHOLD + 1), key="pending"))

    assert (body["decision"], body["status"], body["reason_codes"]) == (
        "REQUIRE_HUMAN_APPROVAL",
        "PENDING_APPROVAL",
        ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    )
    assert body["reservation"]["status"] == "HELD"
    [reservation] = reservations(env)
    assert str(reservation["purchase_request_id"]) == body["request_id"]
    assert (reservation["amount_minor"], reservation["currency"], reservation["status"]) == (
        THRESHOLD + 1,
        "INR",
        "HELD",
    )
    assert reservation["closed_at"] is None
    [bucket] = buckets(env)
    assert bucket["reserved_minor"] == THRESHOLD + 1


# --- Hard policy denials take no bucket lock (ADR-093) --------------------------------------


HARD_DENIALS = [
    (purchase(merchant_id="merchant-unknown-demo"), ["MERCHANT_NOT_ALLOWED"]),
    (purchase(merchant_id="merchant-blocked-demo"), ["MERCHANT_BLOCKED"]),
    (purchase(amount_minor=MAXIMUM + 1), ["AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
    (purchase(currency="USD"), ["CURRENCY_NOT_ALLOWED"]),
    (purchase(currency="EUR"), ["CURRENCY_NOT_SUPPORTED"]),
]


def test_hard_denials_take_no_bucket_lock_and_create_no_bucket_or_reservation(
    env: Env, postgres: PostgresInstance
) -> None:
    put_policy(env, [limit_entry()], None, blocked=["merchant-blocked-demo"])
    created(env.post(purchase(), key="first"))
    [before] = buckets(env)

    with postgres.connect_app() as holder:
        holder.autocommit = False
        # The INR bucket row locked, and an uncommitted first insert of today's USD bucket:
        # a denial that touched either would wait the 2 s lock timeout and answer 503.
        holder.execute(
            "SELECT 1 FROM agentpay.budget_buckets WHERE tenant_id = %s FOR UPDATE",
            (env.tenant_id,),
        )
        holder.execute(
            "INSERT INTO agentpay.budget_buckets (id, tenant_id, agent_id, currency,"
            " budget_period, limit_minor, reserved_minor, committed_minor, created_at,"
            " updated_at) VALUES (%s, %s, %s, 'USD', %s, 1, 0, 0, %s, %s)",
            (
                uuid.uuid4(),
                env.tenant_id,
                uuid.UUID(env.agent_id),
                datetime.now(UTC).date(),
                datetime.now(UTC),
                datetime.now(UTC),
            ),
        )
        answers = []
        for index, (body, _) in enumerate(HARD_DENIALS):
            started = time.monotonic()
            response = env.post(body, key=f"deny-{index}")
            answers.append((response, time.monotonic() - started))
        holder.rollback()

    for (response, elapsed), (_, codes) in zip(answers, HARD_DENIALS, strict=True):
        body = created(response)
        assert (body["decision"], body["status"], body["reason_codes"]) == (
            "DENY",
            "DENIED",
            codes,
        ), body
        assert body["reservation"] is None
        assert elapsed < 1.5, f"{codes} waited {elapsed:.2f}s: it touched a bucket"
    [after] = buckets(env)
    assert after == before
    assert len(reservations(env)) == 1


def test_suspended_agent_and_missing_policy_touch_no_bucket(env: Env) -> None:
    no_policy = created(env.post(purchase(), key="none"))
    assert (no_policy["reason_codes"], no_policy["reservation"]) == (
        ["POLICY_NOT_CONFIGURED"],
        None,
    )
    put_policy(env, [limit_entry()], None)
    suspended = env.client.patch(
        f"/v1/agents/{env.agent_id}",
        json={"status": "SUSPENDED"},
        headers=env.human(env.admin),
    )
    assert suspended.status_code == 200, suspended.text

    body = created(env.post(purchase(), key="suspended"))

    assert body["reason_codes"][0] == "AGENT_SUSPENDED" and body["reservation"] is None
    assert buckets(env) == [] and reservations(env) == []


@pytest.mark.parametrize(
    ("body", "codes"),
    [
        (purchase(amount_minor=MAXIMUM + 1), ["AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
        (purchase(merchant_id="merchant-unknown-demo"), ["MERCHANT_NOT_ALLOWED"]),
        (purchase(currency="USD"), ["CURRENCY_NOT_ALLOWED"]),
    ],
)
def test_a_hard_denial_on_an_exhausted_budget_lists_only_the_policy_codes(
    env: Env, body: dict[str, Any], codes: list[str]
) -> None:
    put_policy(env, [limit_entry(daily=2_000_000)], None)
    created(env.post(purchase(amount_minor=2_000_000), key="fill"))
    assert is_budget_denial(created(env.post(purchase(amount_minor=1), key="full")))
    [before] = buckets(env)

    denied = created(env.post(body, key="hard"))

    assert (denied["decision"], denied["reason_codes"], denied["reservation"]) == (
        "DENY",
        codes,
        None,
    )
    [after] = buckets(env)
    assert after["tx"] == before["tx"]


# --- Policy change mid-day (ADR-092, F-59) --------------------------------------------------


def test_lowered_limit_refuses_next_request_keeps_holds_and_raised_limit_admits(
    env: Env,
) -> None:
    put_policy(env, [limit_entry(daily=10_000_000)], None)
    first = created(env.post(purchase(amount_minor=2_000_000), key="a"))
    second = created(env.post(purchase(amount_minor=2_000_000), key="b"))
    [bucket] = buckets(env)
    assert bucket["limit_minor"] == 10_000_000

    # Lowered below today's usage (4_000_000).
    put_policy(env, [limit_entry(daily=3_000_000)], 1)
    refused = created(env.post(purchase(amount_minor=1), key="c"))

    assert is_budget_denial(refused), refused
    [after_lower] = buckets(env)
    assert after_lower["tx"] == bucket["tx"], "a refused request rewrote the bucket"
    assert [r["status"] for r in reservations(env)] == ["HELD", "HELD"]
    agent = agent_headers(env)
    for earlier in (first, second):
        detail = env.client.get(f"{PATH}/{earlier['request_id']}", headers=agent).json()
        assert (detail["status"], detail["reservation"]["status"]) == ("APPROVED", "HELD")

    # Lowered, but still room for exactly one more unit: admitted, limit recorded as judged.
    put_policy(env, [limit_entry(daily=4_000_001)], 2)
    one = created(env.post(purchase(amount_minor=1), key="d"))
    assert one["reservation"]["status"] == "HELD"
    [after_fit] = buckets(env)
    assert (after_fit["limit_minor"], after_fit["reserved_minor"]) == (4_000_001, 4_000_001)

    # Raised: the next request is judged against the new limit.
    put_policy(env, [limit_entry(daily=6_000_001)], 3)
    raised = created(env.post(purchase(amount_minor=2_000_000), key="e"))
    assert raised["decision"] == "AUTHORIZE" and raised["reservation"]["status"] == "HELD"
    [after_raise] = buckets(env)
    assert (after_raise["limit_minor"], after_raise["reserved_minor"]) == (6_000_001, 6_000_001)


# --- Idempotency (F-53) ---------------------------------------------------------------------


def test_replays_and_altered_payloads_never_reserve_again(env: Env) -> None:
    put_policy(env, [limit_entry(daily=10_000_000)], None)
    first = env.post(purchase(amount_minor=2_000_000), key="k")
    created(first)
    [bucket] = buckets(env)

    replays = [env.post(purchase(amount_minor=2_000_000), key="k") for _ in range(3)]
    altered = env.post(purchase(amount_minor=2_000_001), key="k")
    # A lowered limit after the fact does not change a replay (ADR-094: replay = creation).
    put_policy(env, [limit_entry(daily=1)], 1)
    late = env.post(purchase(amount_minor=2_000_000), key="k")

    for replay in (*replays, late):
        assert replay.status_code == 201 and replay.content == first.content
        assert replay.headers["idempotency-replayed"] == "true"
    problem(altered, 409, "idempotency_key_conflict")
    assert len(reservations(env)) == 1 and len(env.purchases()) == 1
    [after] = buckets(env)
    assert after["tx"] == bucket["tx"] and after["reserved_minor"] == 2_000_000


# --- 503 budget_busy (ADR-095 (5), F-51) ----------------------------------------------------


def test_locked_bucket_is_503_budget_busy_reveals_nothing_and_consumes_no_key(
    env: Env, postgres: PostgresInstance
) -> None:
    put_policy(env, [limit_entry(daily=7_654_321)], None)
    created(env.post(purchase(amount_minor=1_234_567), key="first"))
    snapshot = (
        buckets(env),
        reservations(env),
        env.purchases(),
        env.records(),
        env.audit("purchase_request.created"),
    )

    with postgres.connect_app() as holder:
        holder.autocommit = False
        # A settle-style row lock (UPDATE), not only SELECT ... FOR UPDATE.
        holder.execute(
            "UPDATE agentpay.budget_buckets SET updated_at = updated_at WHERE tenant_id = %s",
            (env.tenant_id,),
        )
        started = time.monotonic()
        busy = env.post(purchase(amount_minor=1_111_111), key="busy")
        elapsed = time.monotonic() - started
        holder.rollback()

    body = problem(busy, 503, "budget_busy")
    assert busy.headers["content-type"].startswith("application/problem+json")
    assert busy.headers["retry-after"] == "1"
    assert elapsed >= 1.8, f"answered after {elapsed:.2f}s, before the 2 s lock timeout"
    text = busy.text
    for secret in ("7654321", "1234567", "1111111", "limit", "reserved", "remaining"):
        assert secret not in text, (secret, text)
    assert re.search(r"\d", body["detail"]) is None
    assert set(body) <= {"type", "title", "status", "detail", "code", "correlation_id", "instance"}
    after = (
        buckets(env),
        reservations(env),
        env.purchases(),
        env.records(),
        env.audit("purchase_request.created"),
    )
    assert after == snapshot

    retry = env.post(purchase(amount_minor=1_111_111), key="busy")
    assert retry.status_code == 201 and "idempotency-replayed" not in retry.headers
    assert retry.json()["reservation"]["status"] == "HELD"
    [bucket] = buckets(env)
    assert bucket["reserved_minor"] == 1_234_567 + 1_111_111


# --- The reservation member (API_SPEC §6.14-§6.16) ------------------------------------------


def test_reservation_member_is_exactly_status_period_expiry_everywhere(env: Env) -> None:
    put_policy(env, [limit_entry()], None)
    approved = created(env.post(purchase(), key="approved"))
    pending = created(env.post(purchase(amount_minor=THRESHOLD + 1), key="pending"))
    denied = created(env.post(purchase(amount_minor=MAXIMUM + 1), key="denied"))
    budget_denied_env_policy = [limit_entry(daily=1)]
    put_policy(env, budget_denied_env_policy, 1)
    budget_denied = created(env.post(purchase(amount_minor=2), key="budget-denied"))
    assert is_budget_denial(budget_denied)

    agent = agent_headers(env)
    admin = env.human(env.admin)
    views: list[dict[str, Any]] = [approved, pending, denied, budget_denied]
    for item in (approved, pending, denied, budget_denied):
        for headers in (agent, admin):
            detail = env.client.get(f"{PATH}/{item['request_id']}", headers=headers)
            assert detail.status_code == 200, detail.text
            assert detail.json() == item
            views.append(detail.json())
    for headers in (agent, admin):
        page = env.client.get(PATH, headers=headers)
        assert page.status_code == 200, page.text
        listed = {i["request_id"]: i for i in page.json()["data"]}
        assert listed == {i["request_id"]: i for i in (approved, pending, denied, budget_denied)}
        views.extend(page.json()["data"])

    rows = {str(r["purchase_request_id"]): r for r in reservations(env)}
    assert set(rows) == {approved["request_id"], pending["request_id"]}
    for view in views:
        assert "reservation" in view
        if view["decision"] == "DENY":
            assert view["reservation"] is None
            continue
        member = view["reservation"]
        assert set(member) == {"status", "budget_period", "expires_at"}, member
        row = rows[view["request_id"]]
        created_at = datetime.strptime(view["created_at"], TIMESTAMP).replace(tzinfo=UTC)
        expires_at = datetime.strptime(member["expires_at"], TIMESTAMP).replace(tzinfo=UTC)
        assert member["status"] == "HELD"
        assert member["budget_period"] == created_at.date().isoformat()
        assert member["budget_period"] == row["budget_period"].isoformat()
        assert expires_at == row["expires_at"] == row["created_at"] + timedelta(seconds=3600)
        assert expires_at - created_at == timedelta(seconds=3600)
        # Nothing reveals the limit, counters, the bucket or the reservation's identity.
        keys = set(walk_keys(view))
        assert not {k for k in keys if re.search("limit|remain|reserved|committed|bucket", k)}
        assert "reservation_id" not in keys
        assert str(row["id"]) not in json.dumps(view)


@pytest.mark.parametrize("ttl", [300, 86_400])
def test_reservation_ttl_setting_sets_expires_at(
    settings: Settings, engine: sa.Engine, app: psycopg.Connection, ttl: int
) -> None:
    configured = settings.model_copy(update={"reservation_ttl_seconds": ttl})
    with TestClient(build_purchase_app(configured, engine), raise_server_exceptions=False) as c:
        env = Env(c, app)
        put_policy(env, [limit_entry()], None)
        body = created(env.post(purchase(), key="ttl"))
    [row] = reservations(env)
    assert row["expires_at"] - row["created_at"] == timedelta(seconds=ttl)
    expires_at = datetime.strptime(body["reservation"]["expires_at"], TIMESTAMP)
    created_at = datetime.strptime(body["created_at"], TIMESTAMP)
    assert expires_at - created_at == timedelta(seconds=ttl)
    assert_reconciled(app, env.tenant_id)


@pytest.mark.parametrize("value", ["299", "86401", "0", "-1", "3600.5", "abc"])
def test_reservation_ttl_out_of_range_refuses_startup(
    postgres: PostgresInstance, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("AGENTPAY_RESERVATION_TTL_SECONDS", value)
    with pytest.raises(ValidationError, match="reservation_ttl_seconds"):
        postgres.settings()


@pytest.mark.parametrize(("value", "expected"), [("300", 300), ("86400", 86_400), (None, 3600)])
def test_reservation_ttl_in_range_is_read_from_the_environment(
    postgres: PostgresInstance,
    monkeypatch: pytest.MonkeyPatch,
    value: str | None,
    expected: int,
) -> None:
    if value is not None:
        monkeypatch.setenv("AGENTPAY_RESERVATION_TTL_SECONDS", value)
    assert postgres.settings().reservation_ttl_seconds == expected


@pytest.mark.parametrize("ttl", [299, 86_401, True, 3600.0])
def test_use_case_refuses_an_out_of_range_ttl_when_wired(engine: sa.Engine, ttl: Any) -> None:
    with pytest.raises(ValueError, match="reservation_ttl_seconds"):
        CreatePurchaseRequest(
            sql_unit_of_work_factory(engine),
            SystemClock(),
            UuidV7Generator(),
            lambda _view: b"",
            reservation_ttl_seconds=ttl,
        )


# --- Server-owned fields (API_SPEC §6.14 "Never settable", §6.15) ---------------------------


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("reservation", None),
        ("reservation", {"status": "HELD", "budget_period": "2026-12-18"}),
        ("reservation_id", None),
        ("reservation_id", str(uuid.uuid4())),
        ("budget_period", "2000-01-01"),
        ("budget_period", None),
    ],
)
def test_client_reservation_fields_are_forbidden_and_take_no_lock(
    env: Env, name: str, value: Any
) -> None:
    put_policy(env, [limit_entry()], None)

    response = env.post(purchase(**{name: value}), key="forbidden")

    body = problem(response, 422, "forbidden_field")
    assert name in json.dumps(body)
    assert buckets(env) == [] and reservations(env) == [] and env.purchases() == []
    # Key not consumed.
    assert created(env.post(purchase(), key="forbidden"))["reservation"]["status"] == "HELD"


@pytest.mark.parametrize(
    ("query", "code"),
    [
        ("reservation_status=HELD", "validation_error"),
        pytest.param(
            "budget_period=2026-12-18",
            "validation_error",
            marks=pytest.mark.xfail(
                strict=True,
                reason="QA-M3-04-1: API_SPEC §6.15 says budget_period as a query parameter is"
                " 422 validation_error (unknown parameter); the API answers forbidden_field"
                " because budget_period is in SERVER_OWNED_FIELDS (§1.4 applies that set to"
                " query strings too). Spec conflict: fix the code or §6.15, then this case.",
            ),
        ),
        ("reservation_id=" + str(uuid.uuid4()), "forbidden_field"),
        ("reservation=HELD", "forbidden_field"),
    ],
)
def test_list_refuses_reservation_filters(env: Env, query: str, code: str) -> None:
    put_policy(env, [limit_entry()], None)
    response = env.client.get(f"{PATH}?{query}", headers=agent_headers(env))
    problem(response, 422, code)


# --- Identity and tenant isolation ----------------------------------------------------------


def test_wrong_scope_and_human_principal_cannot_create_or_touch_a_bucket(env: Env) -> None:
    put_policy(env, [limit_entry()], None)
    _, _, reader_secret = env.register(scopes=["purchase:read"])

    no_scope = env.post(purchase(), key="scope", secret=reader_secret)
    human = env.client.post(
        PATH,
        json=purchase(),
        headers={**env.human(env.admin), "Idempotency-Key": "human"},
    )

    problem(no_scope, 403, "insufficient_scope")
    assert human.status_code == 403, human.text
    assert buckets(env) == [] and reservations(env) == [] and env.purchases() == []


def test_body_tenant_and_agent_cannot_choose_the_bucket(env: Env, client: TestClient) -> None:
    other = Env(client, env.app)
    put_policy(env, [limit_entry()], None)
    for field, value in (("tenant_id", other.tenant_id), ("agent_id", other.agent_id)):
        problem(env.post(purchase(**{field: str(value)}), key=field), 422, "forbidden_field")
    assert buckets(env) == [] and buckets(other) == []


def _register_named(env: Env, name: str) -> tuple[str, str]:
    response = env.client.post(
        "/v1/agents",
        json={"name": name, "scopes": ["purchase:create", "purchase:read"]},
        headers=env.human(env.admin),
    )
    assert response.status_code == 201, response.text
    body = response.json()
    return body["agent_id"], body["credential"]["secret"]


def test_tenants_and_agents_with_the_same_names_never_share_a_bucket(
    env: Env, client: TestClient, app: psycopg.Connection
) -> None:
    other = Env(client, app)
    agents = {}
    for tenant in (env, other):
        for name in ("qa-shopper", "qa-second"):
            agent_id, secret = _register_named(tenant, name)
            put_policy(tenant, [limit_entry(daily=2_000_000)], None, agent_id=agent_id)
            agents[(tenant.tenant_id, name)] = (agent_id, secret)

    a_id, a_secret = agents[(env.tenant_id, "qa-shopper")]
    created(env.post(purchase(amount_minor=2_000_000), key="fill", secret=a_secret))
    assert is_budget_denial(created(env.post(purchase(amount_minor=1), key="x", secret=a_secret)))

    # Same agent name, same currency, same key, other tenant; and a sibling agent: unaffected.
    _, b_secret = agents[(other.tenant_id, "qa-shopper")]
    _, sibling = agents[(env.tenant_id, "qa-second")]
    for tenant, secret in ((other, b_secret), (env, sibling)):
        body = created(tenant.post(purchase(amount_minor=2_000_000), key="fill", secret=secret))
        assert (body["decision"], body["reservation"]["status"]) == ("AUTHORIZE", "HELD")

    rows = app.execute(
        "SELECT tenant_id, agent_id, reserved_minor FROM agentpay.budget_buckets"
        " WHERE tenant_id = ANY(%s) AND currency = 'INR'",
        ([env.tenant_id, other.tenant_id],),
    ).fetchall()
    assert len(rows) == 3 and {r[2] for r in rows} == {2_000_000}
    assert len({(r[0], r[1]) for r in rows}) == 3
    # A reservation's bucket is its own agent's in its own tenant (BR-5).
    mismatched = app.execute(
        "SELECT r.id FROM agentpay.spending_reservations r JOIN agentpay.purchase_requests p"
        " ON p.id = r.purchase_request_id WHERE r.tenant_id = ANY(%s)"
        " AND (p.tenant_id, p.agent_id) <> (r.tenant_id, r.agent_id)",
        ([env.tenant_id, other.tenant_id],),
    ).fetchall()
    assert mismatched == []
    # The other tenant's agent cannot see this tenant's request.
    [mine] = env.rows(
        "SELECT id FROM agentpay.purchase_requests WHERE agent_id = %s AND decision <> 'DENY'",
        uuid.UUID(a_id),
    )
    peek = other.client.get(f"{PATH}/{mine['id']}", headers={"Authorization": f"Bearer {b_secret}"})
    problem(peek, 404, "not_found")
    assert_reconciled(app, other.tenant_id)


# --- Audit (DATA_MODEL §17.11) --------------------------------------------------------------


def test_created_audit_carries_reservation_id_and_period_in_the_same_transaction(
    env: Env,
) -> None:
    put_policy(env, [limit_entry(daily=3_000_000)], None)
    held = created(env.post(purchase(amount_minor=2_000_000), key="held"))
    budget_denied = created(env.post(purchase(amount_minor=2_000_000), key="budget"))
    policy_denied = created(env.post(purchase(amount_minor=MAXIMUM + 1), key="policy"))

    rows = {str(r["resource_id"]): r for r in env.audit("purchase_request.created")}
    [reservation] = reservations(env)
    [bucket] = buckets(env)
    audit = rows[held["request_id"]]
    assert audit["metadata"]["reservation_id"] == str(reservation["id"])
    assert audit["metadata"]["budget_period"] == reservation["budget_period"].isoformat()
    assert audit["metadata"]["budget_period"] == held["reservation"]["budget_period"]
    # Purchase, reservation, counter and audit commit together.
    [purchase_row] = [p for p in env.purchases() if str(p["id"]) == held["request_id"]]
    assert audit["tx"] == reservation["tx"] == purchase_row["tx"]
    # The counter increment is in that transaction too, and the later budget denial (which
    # locked the bucket) did not rewrite it.
    assert bucket["tx"] == audit["tx"]
    assert bucket["reserved_minor"] == 2_000_000
    for denied in (budget_denied, policy_denied):
        metadata = rows[denied["request_id"]]["metadata"]
        assert (metadata["reservation_id"], metadata["budget_period"]) == (None, None)
        assert metadata["reason_codes"] == denied["reason_codes"]
    for row in rows.values():
        text = json.dumps(row["metadata"])
        assert env.secret not in text and "agp_" not in text.lower()
        assert not {k for k in row["metadata"] if re.search("limit|remain|reserved", k)}
