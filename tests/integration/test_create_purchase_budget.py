"""The budget step of ``POST /v1/purchase-requests`` over HTTP, as ``agentpay_app`` (task M3-04;
DATA_MODEL §17.5, §17.11; API_SPEC §5.2, §6.14-§6.16, §13.3 B; ADR-092, ADR-093; F-52, F-53,
F-59, F-60).

Every outcome is read back from PostgreSQL: the purchase, its reservation (or none), and the
bucket counters. The lock-timeout path is in ``test_reserve_lock_timeout.py``.
"""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from agentpay.infrastructure.db.repositories import SqlPurchaseRequestRepository
from agentpay.infrastructure.settings import Settings

from .conftest import PostgresInstance
from .test_admin_endpoints_http import engine, settings
from .test_create_purchase_request import PATH, Env, build_purchase_app, problem, purchase

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

INR_DAILY = 15_000_000
USD_DAILY = 500_000


def limits(
    inr_daily: int = INR_DAILY, usd_daily: int | None = None, maximum: int = 8_000_000
) -> list[dict[str, Any]]:
    entries = [
        {
            "currency": "INR",
            "per_transaction_max_minor": maximum,
            "daily_limit_minor": inr_daily,
            "approval_threshold_minor": 2_500_000,
        }
    ]
    if usd_daily is not None:
        entries.append(
            {
                "currency": "USD",
                "per_transaction_max_minor": 400_000,
                "daily_limit_minor": usd_daily,
                "approval_threshold_minor": 400_000,
            }
        )
    return entries


def put_policy(env: Env, entries: list[dict[str, Any]], base_version: int | None) -> None:
    response = env.client.put(
        f"/v1/agents/{env.agent_id}/policies",
        json={
            "limits": entries,
            "allowed_merchants": ["merchant-flipkart-demo"],
            "base_version": base_version,
        },
        headers=env.human(env.admin),
    )
    assert response.status_code == 201, response.text


def reservations(env: Env) -> list[dict[str, Any]]:
    return env.rows(
        "SELECT *, xmin::text AS tx FROM agentpay.spending_reservations"
        " WHERE tenant_id = %s ORDER BY created_at, id",
        env.tenant_id,
    )


def buckets(env: Env) -> list[dict[str, Any]]:
    return env.rows(
        "SELECT *, xmin::text AS tx FROM agentpay.budget_buckets"
        " WHERE tenant_id = %s ORDER BY currency",
        env.tenant_id,
    )


def created(response: Any) -> dict[str, Any]:
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as client:
        yield Env(client, app)


def test_replay_returns_the_stored_response_and_never_reserves_twice(env: Env) -> None:
    # F-53.
    put_policy(env, limits(), None)
    first = env.post(purchase(), key="k-replay")
    [bucket] = buckets(env)

    again = env.post(purchase(), key="k-replay")

    assert again.status_code == 201 and again.headers["idempotency-replayed"] == "true"
    assert again.content == first.content
    assert len(reservations(env)) == 1
    [after] = buckets(env)
    assert after["tx"] == bucket["tx"]  # the bucket row was not written again
    assert (after["reserved_minor"], after["committed_minor"]) == (2_000_000, 0)


def test_policy_deny_takes_no_bucket_lock_and_holds_nothing(
    env: Env, postgres: PostgresInstance
) -> None:
    # ADR-093: with the bucket locked elsewhere, a policy DENY still answers at once (a wait
    # would end in 503 budget_busy after the 2 s lock timeout).
    put_policy(env, limits(), None)
    created(env.post(purchase(), key="k-first"))
    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "SELECT 1 FROM agentpay.budget_buckets WHERE tenant_id = %s FOR UPDATE",
            (env.tenant_id,),
        )
        body = created(env.post(purchase(amount_minor=9_000_000), key="k-deny"))
        holder.rollback()

    assert (body["decision"], body["reason_codes"]) == ("DENY", ["AMOUNT_EXCEEDS_TRANSACTION_MAX"])
    assert body["reservation"] is None
    assert len(reservations(env)) == 1
    [denied] = env.audit("purchase_request.created")[1:]
    assert (denied["metadata"]["reservation_id"], denied["metadata"]["budget_period"]) == (
        None,
        None,
    )


def test_policy_deny_with_an_exhausted_budget_reports_only_the_policy_codes(env: Env) -> None:
    put_policy(env, limits(inr_daily=2_000_000), None)
    created(env.post(purchase(), key="k-fill"))

    body = created(env.post(purchase(merchant_id="merchant-unknown-demo"), key="k-deny"))

    assert body["reason_codes"] == ["MERCHANT_NOT_ALLOWED"]


def test_daily_limit_exceeded_is_alone_never_pending_and_holds_nothing(env: Env) -> None:
    # F-60, API_SPEC §6.14 examples: 14000000 used of 15000000.
    put_policy(env, limits(), None)
    for index, amount in enumerate((7_000_000, 7_000_000)):
        assert created(env.post(purchase(amount_minor=amount), key=f"k-{index}"))["status"] == (
            "PENDING_APPROVAL"
        )

    small = created(env.post(purchase(amount_minor=2_000_000), key="k-small"))
    large = created(env.post(purchase(amount_minor=6_499_900), key="k-large"))
    exact = created(env.post(purchase(amount_minor=1_000_000), key="k-exact"))

    for body in (small, large):
        assert (body["decision"], body["status"], body["reason_codes"]) == (
            "DENY",
            "DENIED",
            ["DAILY_LIMIT_EXCEEDED"],
        )
        assert body["reservation"] is None
    assert (exact["decision"], exact["reservation"]["status"]) == ("AUTHORIZE", "HELD")
    [bucket] = buckets(env)
    assert (bucket["reserved_minor"], bucket["limit_minor"]) == (INR_DAILY, INR_DAILY)
    held = {str(r["purchase_request_id"]) for r in reservations(env)}
    assert small["request_id"] not in held and large["request_id"] not in held
    assert len(held) == 3


def test_a_pending_approval_holds_budget(env: Env) -> None:
    put_policy(env, limits(), None)

    body = created(env.post(purchase(amount_minor=6_499_900)))

    assert (body["status"], body["reservation"]["status"]) == ("PENDING_APPROVAL", "HELD")
    [reservation] = reservations(env)
    assert str(reservation["purchase_request_id"]) == body["request_id"]
    assert buckets(env)[0]["reserved_minor"] == 6_499_900


def test_a_created_request_has_its_reservations_deadline_and_a_deny_has_none(
    env: Env, engine: sa.Engine
) -> None:
    # DATA_MODEL §18.6, AP-7 (M4-03): one instant, written to both rows by the create
    # transaction; NULL for a policy DENY and for a DAILY_LIMIT_EXCEEDED DENY (step 5c).
    put_policy(env, limits(inr_daily=9_000_000), None)
    pending = created(env.post(purchase(amount_minor=6_499_900), key="k-pending"))
    authorized = created(env.post(purchase(amount_minor=2_000_000), key="k-authorized"))
    policy_deny = created(env.post(purchase(amount_minor=9_000_000), key="k-policy-deny"))
    budget_deny = created(env.post(purchase(amount_minor=1_000_000), key="k-budget-deny"))
    assert (pending["status"], authorized["status"]) == ("PENDING_APPROVAL", "APPROVED")
    assert policy_deny["reason_codes"] == ["AMOUNT_EXCEEDS_TRANSACTION_MAX"]
    assert budget_deny["reason_codes"] == ["DAILY_LIMIT_EXCEEDED"]

    deadlines = {
        str(r["id"]): (r["expires_at"], r["reservation_expires_at"])
        for r in env.rows(
            "SELECT p.id, p.expires_at, r.expires_at AS reservation_expires_at"
            " FROM agentpay.purchase_requests p LEFT JOIN agentpay.spending_reservations r"
            " ON r.purchase_request_id = p.id AND r.tenant_id = p.tenant_id"
            " WHERE p.tenant_id = %s",
            env.tenant_id,
        )
    }

    for body in (pending, authorized):
        expires_at, reservation_expires_at = deadlines[body["request_id"]]
        assert expires_at is not None and expires_at == reservation_expires_at
    for body in (policy_deny, budget_deny):
        assert deadlines[body["request_id"]] == (None, None)
    # The purchase representation the read use cases get carries the stored value.
    with engine.connect() as connection:
        repository = SqlPurchaseRequestRepository(connection)
        for body in (pending, authorized, policy_deny, budget_deny):
            view = repository.get(env.tenant_id, uuid.UUID(body["request_id"]), agent_id=None)
            assert view is not None
            assert view.expires_at == deadlines[body["request_id"]][0]


def test_a_limit_change_applies_on_the_next_request(env: Env) -> None:
    # ADR-092, F-59: the judged version's limit decides; holds are never cut back.
    put_policy(env, limits(inr_daily=2_000_000), None)
    created(env.post(purchase(amount_minor=2_000_000), key="k-a"))
    assert created(env.post(purchase(amount_minor=1), key="k-b"))["decision"] == "DENY"

    put_policy(env, limits(inr_daily=3_000_000), 1)
    raised = created(env.post(purchase(amount_minor=1_000_000), key="k-c"))

    assert raised["decision"] == "AUTHORIZE"
    [bucket] = buckets(env)
    assert (bucket["limit_minor"], bucket["reserved_minor"]) == (3_000_000, 3_000_000)

    put_policy(env, limits(inr_daily=1_000_000), 2)
    lowered = created(env.post(purchase(amount_minor=1), key="k-d"))

    assert lowered["reason_codes"] == ["DAILY_LIMIT_EXCEEDED"]
    [after] = buckets(env)
    assert after["tx"] == bucket["tx"]
    assert [r["status"] for r in reservations(env)] == ["HELD", "HELD"]


def test_inr_and_usd_buckets_are_independent(env: Env) -> None:
    put_policy(env, limits(inr_daily=2_000_000, usd_daily=USD_DAILY), None)
    created(env.post(purchase(amount_minor=2_000_000), key="k-inr"))
    assert created(env.post(purchase(amount_minor=1), key="k-inr-2"))["decision"] == "DENY"

    usd = created(env.post(purchase(amount_minor=300_000, currency="usd"), key="k-usd"))

    assert (usd["decision"], usd["currency"], usd["reservation"]["status"]) == (
        "AUTHORIZE",
        "USD",
        "HELD",
    )
    inr_bucket, usd_bucket = buckets(env)
    assert (inr_bucket["currency"], inr_bucket["reserved_minor"], inr_bucket["limit_minor"]) == (
        "INR",
        2_000_000,
        2_000_000,
    )
    assert (usd_bucket["currency"], usd_bucket["reserved_minor"], usd_bucket["limit_minor"]) == (
        "USD",
        300_000,
        USD_DAILY,
    )
    over = created(env.post(purchase(amount_minor=200_001, currency="USD"), key="k-usd-2"))
    assert over["reason_codes"] == ["DAILY_LIMIT_EXCEEDED"]


def test_reservation_member_on_detail_and_list_reports_the_current_state(
    env: Env, postgres: PostgresInstance
) -> None:
    put_policy(env, limits(), None)
    first = env.post(purchase(), key="k-held")
    held = created(first)
    denied = created(env.post(purchase(amount_minor=9_000_000), key="k-deny"))
    agent = {"Authorization": f"Bearer {env.secret}"}

    detail = env.client.get(f"{PATH}/{held['request_id']}", headers=agent)
    assert detail.status_code == 200, detail.text
    assert detail.content == first.content
    denied_detail = env.client.get(f"{PATH}/{denied['request_id']}", headers=env.human(env.admin))
    assert denied_detail.json()["reservation"] is None

    # Expire the hold as the janitor would (M3-06), releasing its amount in the same transaction
    # so the bucket still reconciles (§17.9 (a)); the purchase row is untouched (DM-12).
    with postgres.connect_app() as janitor, janitor.transaction():
        janitor.execute(
            "UPDATE agentpay.spending_reservations SET status = 'EXPIRED', closed_at = expires_at"
            " WHERE tenant_id = %s",
            (env.tenant_id,),
        )
        janitor.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - %s"
            " WHERE tenant_id = %s",
            (2_000_000, env.tenant_id),
        )

    now = env.client.get(f"{PATH}/{held['request_id']}", headers=agent).json()
    assert now["reservation"] == {**held["reservation"], "status": "EXPIRED"}
    assert (now["status"], now["updated_at"]) == (held["status"], held["updated_at"])
    page = env.client.get(PATH, headers=agent).json()
    by_id = {item["request_id"]: item["reservation"] for item in page["data"]}
    assert by_id == {held["request_id"]: now["reservation"], denied["request_id"]: None}
    # A replay still returns the creation response (API_SPEC §5.2, ADR-094).
    replay = env.post(purchase(), key="k-held")
    assert replay.content == first.content and replay.json()["reservation"]["status"] == "HELD"


def test_reservation_and_expiry_are_in_the_evaluation_day(env: Env) -> None:
    put_policy(env, limits(), None)
    before = datetime.now(UTC)

    body = created(env.post(purchase()))

    after = datetime.now(UTC)
    assert body["reservation"]["budget_period"] in {
        before.date().isoformat(),
        after.date().isoformat(),
    }
    expires = datetime.strptime(body["reservation"]["expires_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
    created_at = datetime.strptime(body["created_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
    assert (expires - created_at).total_seconds() == 3600


@pytest.mark.parametrize(
    "field",
    [
        ("reservation", {"status": "HELD"}),
        ("reservation_id", str(uuid.uuid4())),
        ("budget_period", "2026-12-18"),
    ],
)
def test_reservation_fields_are_server_owned(env: Env, field: tuple[str, Any]) -> None:
    put_policy(env, limits(), None)
    name, value = field

    response = env.post(purchase(**{name: value}))

    problem(response, 422, "forbidden_field")
    assert reservations(env) == [] and buckets(env) == []
    [rejected] = env.audit("request.rejected")
    assert rejected["metadata"]["forbidden_fields"] == [name]
