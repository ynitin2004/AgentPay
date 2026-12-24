"""QA for re-evaluation at approve over HTTP (task M4-07; DATA_MODEL §18.7 rows A2-A15 and the
deny paragraph, §18.8, §18.10, §18.11; API_SPEC §16.3-§16.6, §16.8; ADR-028, ADR-092, ADR-093,
ADR-101, ADR-102, ADR-108, ADR-112; FAILURE_MATRIX F-13, F-68, F-69, F-70, F-71).

Written from the spec. Each case changes the policy or the agent while a request is pending,
through the public endpoints (policy ``PUT``, agent ``PATCH`` / ``revoke``), then approves or
denies over HTTP and checks, against PostgreSQL: the HTTP status and body, the request status,
the reservation and its bucket's counters, the approval row, the audit rows (exact metadata
keys, actor), and reconciliation (a)-(d) with the test's clock.

Defects are strict xfails with their QA ID (docs/TESTING.md §4). ``409
purchase_request_not_pending`` carries the request's status in ``request_status`` (ADR-112).
"""

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest

from agentpay.policy import evaluation as policy_evaluation

from .conftest import PostgresInstance
from .test_admin_endpoints_http import engine, seed_human, settings
from .test_approvals_api import PENDING_AMOUNT, TTL, World, world
from .test_create_purchase_request import problem, purchase

__all__ = ["engine", "settings", "world"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

FLIPKART = "merchant-flipkart-demo"
AMAZON = "merchant-amazon-demo"
APPROVE_AUDIT_KEYS = {
    "approval_id", "action", "outcome", "reservation_id", "reservation_status",
    "revalidation_decision", "revalidation_reason_codes", "revalidation_policy_version_id",
}  # fmt: skip
DENY_AUDIT_KEYS = {"approval_id", "action", "outcome", "reservation_id", "reservation_status"}
APPROVAL_ACTIONS = ("approval.approved", "approval.revalidation_denied", "approval.denied")


# ---- helpers ---------------------------------------------------------------------------------


def wire(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def document(
    base_version: int | None,
    *,
    maximum: int = 8_000_000,
    daily: int = 15_000_000,
    threshold: int = 2_500_000,
    currency: str = "INR",
    allowed: list[str] | None = None,
    blocked: list[str] | None = None,
    valid_until: datetime | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "limits": [
            {
                "currency": currency,
                "per_transaction_max_minor": maximum,
                "daily_limit_minor": daily,
                "approval_threshold_minor": threshold,
            }
        ],
        "allowed_merchants": [FLIPKART, AMAZON] if allowed is None else allowed,
        "base_version": base_version,
    }
    if blocked is not None:
        body["blocked_merchants"] = blocked
    if valid_until is not None:
        body["valid_until"] = wire(valid_until)
    return body


def put(world: World, **changes: Any) -> tuple[str, int]:
    """A new version for the world's agent, based on the current one: (id, number)."""
    current = world.rows(
        "SELECT max(v.version) AS version FROM agentpay.policy_versions v"
        " WHERE v.tenant_id = %s AND v.agent_id = %s",
        world.tenant_id,
        uuid.UUID(world.agent_id),
    )[0]["version"]
    response = world.client.put(
        f"/v1/agents/{world.agent_id}/policies",
        json=document(current, **changes),
        headers=world.human(world.admin),
    )
    assert response.status_code == 201, response.text
    body = response.json()
    return str(body["policy_version_id"]), int(body["version"])


def version_one(world: World) -> tuple[str, int]:
    (row,) = world.rows(
        "SELECT id::text AS id, version FROM agentpay.policy_versions"
        " WHERE tenant_id = %s AND agent_id = %s AND version = 1",
        world.tenant_id,
        uuid.UUID(world.agent_id),
    )
    return row["id"], row["version"]


def set_agent_status(world: World, status: str) -> None:
    if status == "REVOKED":
        response = world.client.post(
            f"/v1/agents/{world.agent_id}/revoke", headers=world.human(world.admin)
        )
    else:
        response = world.client.patch(
            f"/v1/agents/{world.agent_id}",
            json={"status": status},
            headers=world.human(world.admin),
        )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == status


def bucket(world: World, request_id: str) -> dict[str, Any]:
    hold = world.hold(request_id)
    (row,) = world.rows(
        "SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets"
        " WHERE tenant_id = %s AND agent_id = %s AND currency = %s AND budget_period = %s",
        world.tenant_id,
        hold["agent_id"],
        hold["currency"],
        hold["budget_period"],
    )
    return row


def tenant_audit_count(world: World) -> int:
    return len(world.all_audit())


def approval_audit(world: World) -> list[dict[str, Any]]:
    return [row for row in world.all_audit() if row["action"] in APPROVAL_ACTIONS]


def assert_denied_by_revalidation(
    world: World,
    response: Any,
    request_id: str,
    *,
    codes: list[str],
    version: tuple[str, int] | None,
    reserved_before: int,
    amount: int = PENDING_AMOUNT,
) -> None:
    """Rows A5-A12: ``200``, request ``DENIED``, hold released once, ``APPROVE``/``DENIED``
    approval with the denying revalidation, ``approval.revalidation_denied``."""
    assert response.status_code == 200, response.text
    body = response.json()
    now = world.clock.current
    assert body["status"] == "DENIED"
    assert body["reservation"]["status"] == "RELEASED"
    approval = body["approval"]
    assert approval["action"] == "APPROVE"
    assert approval["outcome"] == "DENIED"
    assert approval["revalidation"] == {
        "decision": "DENY",
        "reason_codes": codes,
        "policy_version_id": None if version is None else version[0],
        "policy_version": None if version is None else version[1],
    }
    assert approval["approver"] == {"actor_type": "human", "actor_id": str(world.approver_id)}
    assert approval["decided_at"] == wire(now)
    # The creation-time evaluation stays at top level (§16.2).
    assert body["decision"] == "REQUIRE_HUMAN_APPROVAL"
    assert body["reason_codes"] == ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]

    assert world.request_row(request_id)["status"] == "DENIED"
    hold = world.hold(request_id)
    assert (hold["status"], hold["closed_at"]) == ("RELEASED", now)
    after = bucket(world, request_id)
    assert after["reserved_minor"] == reserved_before - amount
    assert after["committed_minor"] == 0
    (row,) = world.approvals()
    assert str(row["id"]) == approval["approval_id"]
    assert (row["action"], row["outcome"]) == ("APPROVE", "DENIED")
    assert (row["revalidation_decision"], row["revalidation_reason_codes"]) == ("DENY", codes)
    assert row["revalidation_policy_version_id"] == (
        None if version is None else uuid.UUID(version[0])
    )
    assert row["approver_id"] == world.approver_id
    assert row["decided_at"] == now

    (audit,) = approval_audit(world)
    assert audit["action"] == "approval.revalidation_denied"
    assert (audit["actor_type"], audit["actor_id"]) == ("human", world.approver_id)
    assert (audit["resource_type"], str(audit["resource_id"])) == ("purchase_request", request_id)
    assert set(audit["metadata"]) == APPROVE_AUDIT_KEYS
    assert audit["metadata"]["outcome"] == "DENIED"
    assert audit["metadata"]["reservation_status"] == "RELEASED"
    assert audit["metadata"]["reservation_id"] == str(hold["id"])
    assert audit["metadata"]["revalidation_decision"] == "DENY"
    assert audit["metadata"]["revalidation_reason_codes"] == codes
    world.reconciled()


def assert_approved(
    world: World,
    response: Any,
    request_id: str,
    *,
    decision: str,
    codes: list[str],
    version: tuple[str, int],
    reserved_before: int,
) -> None:
    """Rows A13, A14: ``200``, request ``APPROVED``, hold untouched, ``approval.approved``."""
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "APPROVED"
    assert body["reservation"]["status"] == "HELD"
    approval = body["approval"]
    assert (approval["action"], approval["outcome"]) == ("APPROVE", "APPROVED")
    assert approval["revalidation"] == {
        "decision": decision,
        "reason_codes": codes,
        "policy_version_id": version[0],
        "policy_version": version[1],
    }
    hold = world.hold(request_id)
    assert (hold["status"], hold["closed_at"]) == ("HELD", None)
    assert hold["expires_at"] == world.request_row(request_id)["expires_at"]  # not extended
    assert bucket(world, request_id)["reserved_minor"] == reserved_before
    (row,) = world.approvals()
    assert (row["action"], row["outcome"], row["revalidation_decision"]) == (
        "APPROVE",
        "APPROVED",
        decision,
    )
    assert row["revalidation_reason_codes"] == codes
    (audit,) = approval_audit(world)
    assert audit["action"] == "approval.approved"
    assert set(audit["metadata"]) == APPROVE_AUDIT_KEYS
    assert audit["metadata"]["reservation_status"] == "HELD"
    assert audit["metadata"]["revalidation_policy_version_id"] == version[0]
    world.reconciled()


def pending(world: World) -> tuple[str, int]:
    """A pending request and its bucket's reserved total after it."""
    request_id = world.pending()["request_id"]
    return request_id, bucket(world, request_id)["reserved_minor"]


# ---- A13, A14: nothing that matters changed, or only the threshold ------------------------


def test_a13_unchanged_policy_is_re_evaluated_and_approved(world: World) -> None:
    request_id, reserved = pending(world)
    world.clock.advance(minutes=1)
    response = world.act("approve", request_id)
    assert_approved(
        world,
        response,
        request_id,
        decision="REQUIRE_HUMAN_APPROVAL",
        codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        version=version_one(world),
        reserved_before=reserved,
    )


@pytest.mark.parametrize(
    ("changes", "decision", "codes"),
    [
        # Threshold raised to exactly the amount: AUTHORIZE (strictly-above rule), still approved.
        ({"threshold": PENDING_AMOUNT}, "AUTHORIZE", ["WITHIN_POLICY"]),
        ({"threshold": 8_000_000}, "AUTHORIZE", ["WITHIN_POLICY"]),
        # Raised but still below the amount, and lowered: approval still needed.
        ({"threshold": PENDING_AMOUNT - 1}, "REQUIRE_HUMAN_APPROVAL",
         ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
        ({"threshold": 0}, "REQUIRE_HUMAN_APPROVAL", ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
        # Max lowered to exactly the amount (inclusive) and the daily limit to exactly
        # committed + reserved (inclusive): both still admit it.
        ({"maximum": PENDING_AMOUNT}, "REQUIRE_HUMAN_APPROVAL",
         ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
        ({"daily": PENDING_AMOUNT}, "REQUIRE_HUMAN_APPROVAL",
         ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
        # The other merchant removed and a third blocked: this one is still allowed.
        ({"allowed": [FLIPKART], "blocked": ["merchant-croma-demo"]}, "REQUIRE_HUMAN_APPROVAL",
         ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
    ],
)  # fmt: skip
def test_a13_a14_new_version_that_still_admits_the_request_is_approved_against_it(
    world: World, changes: dict[str, Any], decision: str, codes: list[str]
) -> None:
    request_id, reserved = pending(world)
    version = put(world, **changes)
    world.clock.advance(minutes=1)
    response = world.act("approve", request_id)
    assert_approved(
        world,
        response,
        request_id,
        decision=decision,
        codes=codes,
        version=version,
        reserved_before=reserved,
    )


def test_a13_suspended_then_reactivated_agent_is_judged_on_its_status_at_approve(
    world: World,
) -> None:
    request_id, reserved = pending(world)
    set_agent_status(world, "SUSPENDED")
    set_agent_status(world, "ACTIVE")
    response = world.act("approve", request_id)
    assert_approved(
        world,
        response,
        request_id,
        decision="REQUIRE_HUMAN_APPROVAL",
        codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        version=version_one(world),
        reserved_before=reserved,
    )


# ---- A5-A11: hard codes ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "codes"),
    [
        ({"blocked": [FLIPKART], "allowed": [AMAZON]}, ["MERCHANT_BLOCKED"]),
        ({"allowed": [AMAZON]}, ["MERCHANT_NOT_ALLOWED"]),
        ({"maximum": PENDING_AMOUNT - 1}, ["AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
        ({"currency": "USD"}, ["CURRENCY_NOT_ALLOWED"]),
        # Every hard code is reported, in §13.3 order; the lowered daily limit is not (B' skipped).
        ({"allowed": [AMAZON], "maximum": PENDING_AMOUNT - 1, "daily": 1},
         ["MERCHANT_NOT_ALLOWED", "AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
        ({"blocked": [FLIPKART], "allowed": [AMAZON], "maximum": 1, "threshold": 1},
         ["MERCHANT_BLOCKED", "AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
        # Currency removed skips the maximum (check 8) but not the merchant checks.
        ({"currency": "USD", "allowed": [AMAZON]},
         ["CURRENCY_NOT_ALLOWED", "MERCHANT_NOT_ALLOWED"]),
    ],
)  # fmt: skip
def test_a9_a10_a11_policy_hard_codes_deny_and_release(
    world: World, changes: dict[str, Any], codes: list[str]
) -> None:
    request_id, reserved = pending(world)
    version = put(world, **changes)
    world.clock.advance(minutes=1)
    response = world.act("approve", request_id)
    assert_denied_by_revalidation(
        world, response, request_id, codes=codes, version=version, reserved_before=reserved
    )


def test_a9_currency_no_longer_supported_by_the_platform(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A code change that drops the currency from the supported set (A9, second clause)."""
    request_id, reserved = pending(world)
    monkeypatch.setattr(policy_evaluation, "SUPPORTED_CURRENCIES", frozenset({"USD"}))
    response = world.act("approve", request_id)
    assert_denied_by_revalidation(
        world,
        response,
        request_id,
        codes=["CURRENCY_NOT_SUPPORTED"],
        version=version_one(world),
        reserved_before=reserved,
    )


@pytest.mark.parametrize("offset", [timedelta(0), timedelta(minutes=1)])
def test_a8_policy_expired_at_or_after_valid_until(world: World, offset: timedelta) -> None:
    request_id, reserved = pending(world)
    # valid_until must be after the server's own clock at PUT; the test clock is ahead of it.
    valid_until = world.clock.current + timedelta(minutes=10)
    # Other hard codes are skipped behind POLICY_EXPIRED (§13.3: skips 5-8).
    version = put(world, valid_until=valid_until, allowed=[AMAZON], maximum=1, threshold=1)
    world.clock.current = valid_until + offset
    response = world.act("approve", request_id)
    assert_denied_by_revalidation(
        world,
        response,
        request_id,
        codes=["POLICY_EXPIRED"],
        version=version,
        reserved_before=reserved,
    )


def test_a8_one_microsecond_before_valid_until_is_not_expired(world: World) -> None:
    request_id, reserved = pending(world)
    valid_until = world.clock.current + timedelta(minutes=10)
    version = put(world, valid_until=valid_until)
    world.clock.current = valid_until - timedelta(microseconds=1)
    response = world.act("approve", request_id)
    assert_approved(
        world,
        response,
        request_id,
        decision="REQUIRE_HUMAN_APPROVAL",
        codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        version=version,
        reserved_before=reserved,
    )


@pytest.mark.parametrize(
    ("status", "code"), [("SUSPENDED", "AGENT_SUSPENDED"), ("REVOKED", "AGENT_REVOKED")]
)
def test_a5_a6_agent_suspended_or_revoked_denies_and_releases(
    world: World, status: str, code: str
) -> None:
    request_id, reserved = pending(world)
    set_agent_status(world, status)
    response = world.act("approve", request_id)
    assert_denied_by_revalidation(
        world,
        response,
        request_id,
        codes=[code],
        version=version_one(world),
        reserved_before=reserved,
    )


@pytest.mark.parametrize(
    ("status", "code"), [("SUSPENDED", "AGENT_SUSPENDED"), ("REVOKED", "AGENT_REVOKED")]
)
def test_a5_a6_agent_code_comes_first_with_every_other_hard_code(
    world: World, status: str, code: str
) -> None:
    request_id, reserved = pending(world)
    version = put(world, blocked=[FLIPKART], allowed=[AMAZON], maximum=PENDING_AMOUNT - 1)
    set_agent_status(world, status)
    response = world.act("approve", request_id)
    assert_denied_by_revalidation(
        world,
        response,
        request_id,
        codes=[code, "MERCHANT_BLOCKED", "AMOUNT_EXCEEDS_TRANSACTION_MAX"],
        version=version,
        reserved_before=reserved,
    )


def test_a6_agent_suspended_and_policy_expired_reports_both(world: World) -> None:
    request_id, reserved = pending(world)
    valid_until = world.clock.current + timedelta(minutes=10)
    version = put(world, valid_until=valid_until)
    set_agent_status(world, "SUSPENDED")
    world.clock.current = valid_until
    response = world.act("approve", request_id)
    assert_denied_by_revalidation(
        world,
        response,
        request_id,
        codes=["AGENT_SUSPENDED", "POLICY_EXPIRED"],
        version=version,
        reserved_before=reserved,
    )


# ---- A12: budget re-check B' -----------------------------------------------------------------


def test_a12_daily_limit_lowered_below_committed_plus_reserved_is_daily_limit_alone(
    world: World,
) -> None:
    first, _ = pending(world)
    second, reserved = pending(world)  # bucket reserved = 2 x amount
    assert reserved == 2 * PENDING_AMOUNT
    version = put(world, daily=2 * PENDING_AMOUNT - 1)

    response = world.act("approve", first, key="first")
    assert_denied_by_revalidation(
        world,
        response,
        first,
        codes=["DAILY_LIMIT_EXCEEDED"],
        version=version,
        reserved_before=reserved,
    )
    # The first release freed exactly one hold, so the second now fits the lowered limit.
    after_first = bucket(world, second)["reserved_minor"]
    assert after_first == PENDING_AMOUNT
    approved = world.act("approve", second, key="second")
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED"
    assert approved.json()["approval"]["revalidation"]["policy_version_id"] == version[0]
    assert bucket(world, second)["reserved_minor"] == PENDING_AMOUNT
    world.reconciled()


def test_a12_exactly_at_the_lowered_limit_fits(world: World) -> None:
    _, _ = pending(world)
    second, reserved = pending(world)
    version = put(world, daily=reserved)
    response = world.act("approve", second)
    assert_approved(
        world,
        response,
        second,
        decision="REQUIRE_HUMAN_APPROVAL",
        codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        version=version,
        reserved_before=reserved,
    )


def test_a12_committed_counts_toward_b_prime(world: World, superuser: psycopg.Connection) -> None:
    """``committed + reserved``: an M3 settle (no M4 caller) moved another hold to committed."""
    request_id, reserved = pending(world)
    other = world.post(purchase(amount_minor=2_000_000), key="authorized").json()
    assert other["status"] == "APPROVED"
    # Settlement has no production caller until M5; commit the other hold as M3's operation
    # would (reservation COMMITTED, counters moved) so committed is non-zero.
    hold = world.hold(other["request_id"])
    superuser.execute(
        "UPDATE agentpay.spending_reservations SET status = 'COMMITTED', closed_at = %s"
        " WHERE id = %s",
        (world.clock.current, hold["id"]),
    )
    superuser.execute(
        "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - %s,"
        " committed_minor = committed_minor + %s, updated_at = %s"
        " WHERE tenant_id = %s AND agent_id = %s AND budget_period = %s AND currency = 'INR'",
        (2_000_000, 2_000_000, world.clock.current, world.tenant_id, hold["agent_id"],
         hold["budget_period"]),
    )  # fmt: skip
    before = bucket(world, request_id)
    assert (before["reserved_minor"], before["committed_minor"]) == (reserved, 2_000_000)
    version = put(world, daily=PENDING_AMOUNT + 2_000_000 - 1)
    response = world.act("approve", request_id)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "DENIED"
    assert body["approval"]["revalidation"]["reason_codes"] == ["DAILY_LIMIT_EXCEEDED"]
    assert body["approval"]["revalidation"]["policy_version_id"] == version[0]
    after = bucket(world, request_id)
    assert (after["reserved_minor"], after["committed_minor"]) == (0, 2_000_000)


def _set_clock(world: World, moment: datetime) -> None:
    world.clock.current = moment
    world.started = min(world.started, moment)


def test_a12_b_prime_uses_the_holds_own_day_not_todays(world: World) -> None:
    """Hold created at 23:40 UTC on day D, approved at 00:10 on D+1 (before its deadline).
    D+1's bucket is fuller than the lowered limit; D's fits exactly. Only D's counts."""
    day = (world.clock.current + timedelta(days=1)).date()
    late = datetime(day.year, day.month, day.day, 23, 40, tzinfo=UTC)
    _set_clock(world, late)
    request_id, reserved_d = pending(world)
    assert world.hold(request_id)["budget_period"] == day
    world.clock.current = late + timedelta(minutes=30)  # 00:10 on D+1
    for key, amount in (("next-1", 2_500_000), ("next-2", 1_000_000)):
        created = world.post(purchase(amount_minor=amount), key=key).json()
        assert created["status"] == "APPROVED", created
        assert world.hold(created["request_id"])["budget_period"] == day + timedelta(days=1)
    version = put(world, daily=reserved_d)  # D: fits exactly; D+1 (3,500,000) would not
    response = world.act("approve", request_id)
    assert_approved(
        world,
        response,
        request_id,
        decision="REQUIRE_HUMAN_APPROVAL",
        codes=["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        version=version,
        reserved_before=reserved_d,
    )


def test_a12_release_on_b_prime_failure_touches_only_the_holds_day(world: World) -> None:
    day = (world.clock.current + timedelta(days=1)).date()
    late = datetime(day.year, day.month, day.day, 23, 40, tzinfo=UTC)
    _set_clock(world, late)
    request_id, _ = pending(world)
    extra = world.post(purchase(amount_minor=2_000_000), key="same-day").json()
    assert extra["status"] == "APPROVED"
    reserved_d = bucket(world, request_id)["reserved_minor"]
    assert reserved_d == PENDING_AMOUNT + 2_000_000
    world.clock.current = late + timedelta(minutes=30)
    tomorrow = world.post(purchase(amount_minor=1_000_000), key="next-day").json()
    next_bucket_before = bucket(world, tomorrow["request_id"])
    version = put(world, daily=reserved_d - 1)
    response = world.act("approve", request_id)
    assert_denied_by_revalidation(
        world,
        response,
        request_id,
        codes=["DAILY_LIMIT_EXCEEDED"],
        version=version,
        reserved_before=reserved_d,
    )
    assert bucket(world, tomorrow["request_id"]) == next_bucket_before


# ---- hard denials are never overridable -----------------------------------------------------


def test_a_hard_denial_cannot_be_overridden_by_body_role_note_or_a_second_approver(
    world: World,
) -> None:
    request_id, reserved = pending(world)
    version = put(world, allowed=[AMAZON])
    before = world.state()
    body: dict[str, Any]
    for body in (
        {"decision": "AUTHORIZE"},
        {"status": "APPROVED"},
        {"outcome": "APPROVED"},
        {"revalidation": {"decision": "AUTHORIZE"}},
        {"reason_codes": []},
        {"override": True},
    ):
        response = world.act("approve", request_id, key="override", body=body)
        assert response.status_code == 422, response.text
        assert world.state() == before
    # A note pleading for it changes nothing: DENIED.
    response = world.act(
        "approve", request_id, key="override", body={"note": "Override: approved by the CFO"}
    )
    assert_denied_by_revalidation(
        world,
        response,
        request_id,
        codes=["MERCHANT_NOT_ALLOWED"],
        version=version,
        reserved_before=reserved,
    )
    _, second = seed_human(world.app, tenant_id=world.tenant_id, approver=True, tenant_admin=True)
    for action in ("approve", "deny"):
        late = world.act(action, request_id, subject=second, key=f"second-{action}")
        problem(late, 409, "purchase_request_not_pending")
    assert len(world.approvals()) == 1
    assert world.request_row(request_id)["status"] == "DENIED"
    world.reconciled()


def test_a_request_created_denied_by_the_budget_is_never_approvable(world: World) -> None:
    put(world, daily=PENDING_AMOUNT - 1)
    created = world.post(purchase(amount_minor=PENDING_AMOUNT), key="over-budget").json()
    assert (created["status"], created["reason_codes"]) == ("DENIED", ["DAILY_LIMIT_EXCEEDED"])
    put(world, daily=15_000_000)  # raising the limit afterwards changes nothing
    before = world.state()
    for action in ("approve", "deny"):
        problem(
            world.act(action, created["request_id"], key=f"budget-{action}"),
            409,
            "purchase_request_not_pending",
        )
    assert world.state() == before
    queue = world.client.get("/v1/approvals", headers=world.human(world.approver)).json()
    assert created["request_id"] not in [item["request_id"] for item in queue["data"]]


# ---- A2: not pending -------------------------------------------------------------------------


def _not_pending_targets(world: World) -> dict[str, str]:
    """One request in every non-pending status, keyed by that status' origin."""
    targets = {
        "created_denied": world.post(
            purchase(merchant_id="merchant-unknown-demo"), key="c-denied"
        ).json()["request_id"],
        "created_authorized": world.post(purchase(), key="c-authorized").json()["request_id"],
    }
    approved = world.pending()["request_id"]
    assert world.act("approve", approved, key="setup-approve").status_code == 200
    denied = world.pending()["request_id"]
    assert world.act("deny", denied, key="setup-deny").status_code == 200
    targets["approved"] = approved
    targets["denied_by_human"] = denied
    return targets


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a2_not_pending_is_409_changes_nothing_writes_no_audit_and_keeps_the_key(
    world: World, action: str
) -> None:
    put(world, daily=100_000_000)  # room for the fresh requests below
    targets = _not_pending_targets(world)
    before = world.state()
    audit_before = tenant_audit_count(world)
    for name, request_id in targets.items():
        body = problem(world.act(action, request_id, key=f"a2-{name}"), 409,
                       "purchase_request_not_pending")  # fmt: skip
        assert body["status"] == 409
        assert set(body) == {"type", "title", "status", "detail", "code", "correlation_id",
                             "request_status"}  # fmt: skip
    assert world.state() == before
    assert tenant_audit_count(world) == audit_before
    # Not consumed: each key now decides a pending request afresh (not a conflict).
    for name in targets:
        fresh = world.pending()["request_id"]
        response = world.act(action, fresh, key=f"a2-{name}")
        assert response.status_code == 200, response.text
        assert "idempotency-replayed" not in response.headers
    world.reconciled()


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a2_a3_not_pending_problem_carries_request_status(world: World, action: str) -> None:
    targets = _not_pending_targets(world)
    expected = {
        "created_denied": "DENIED",
        "created_authorized": "APPROVED",
        "approved": "APPROVED",
        "denied_by_human": "DENIED",
    }
    for name, request_id in targets.items():
        body = problem(world.act(action, request_id, key=f"rs-{name}"), 409,
                       "purchase_request_not_pending")  # fmt: skip
        assert body["status"] == 409
        assert body["request_status"] == expected[name], name
    late = world.pending()["request_id"]
    world.clock.advance(seconds=TTL)
    body = problem(world.act(action, late, key="rs-late"), 409, "purchase_request_not_pending")
    assert body["request_status"] == "EXPIRED"


# ---- A3: past the deadline -------------------------------------------------------------------


@pytest.mark.parametrize("action", ["approve", "deny"])
@pytest.mark.parametrize("past", [timedelta(0), timedelta(minutes=7)])
def test_a3_at_or_past_the_deadline_expires_inline_and_does_not_consume_the_key(
    world: World, action: str, past: timedelta
) -> None:
    request_id, reserved = pending(world)
    deadline = world.request_row(request_id)["expires_at"]
    world.clock.current = deadline + past
    audit_before = tenant_audit_count(world)

    response = world.act(action, request_id, key="late")

    body = problem(response, 409, "purchase_request_not_pending")
    assert body["status"] == 409
    assert body["request_status"] == "EXPIRED"
    row = world.request_row(request_id)
    assert row["status"] == "EXPIRED"
    hold = world.hold(request_id)
    assert hold["status"] == "EXPIRED"
    assert bucket(world, request_id)["reserved_minor"] == reserved - PENDING_AMOUNT
    assert world.approvals() == []
    new = world.all_audit()[audit_before:]
    assert sorted(r["action"] for r in new) == ["purchase_request.expired", "reservation.expired"]
    assert {r["actor_type"] for r in new} == {"system"}
    (expired,) = [r for r in new if r["action"] == "purchase_request.expired"]
    assert expired["metadata"]["source"] == "approval_call"
    assert expired["metadata"]["from_status"] == "PENDING_APPROVAL"
    assert expired["metadata"]["reservation_status"] == "EXPIRED"
    assert expired["metadata"]["reservation_id"] == str(hold["id"])
    claims = world.rows(
        "SELECT id FROM agentpay.idempotency_records WHERE tenant_id = %s"
        " AND human_principal_id IS NOT NULL",
        world.tenant_id,
    )
    assert claims == []
    # Retry with the same key: the same 409, and nothing moves twice.
    again = world.act(action, request_id, key="late")
    assert problem(again, 409, "purchase_request_not_pending")["request_status"] == "EXPIRED"
    assert bucket(world, request_id)["reserved_minor"] == reserved - PENDING_AMOUNT
    assert len(world.all_audit()) == audit_before + 2
    world.reconciled()


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a3_one_microsecond_before_the_deadline_is_still_actionable(
    world: World, action: str
) -> None:
    request_id, _ = pending(world)
    world.clock.current = world.request_row(request_id)["expires_at"] - timedelta(microseconds=1)
    response = world.act(action, request_id)
    assert response.status_code == 200, response.text
    assert response.json()["status"] == ("APPROVED" if action == "approve" else "DENIED")
    world.reconciled()


# ---- A4: pending without a HELD hold ---------------------------------------------------------


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a4_pending_request_without_a_held_reservation_is_a_500_and_changes_nothing(
    world: World, superuser: psycopg.Connection, action: str
) -> None:
    request_id, _ = pending(world)
    hold = world.hold(request_id)
    # Corrupt AP-9 as an operator would: the hold released behind the request's back.
    superuser.execute(
        "UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
        " WHERE id = %s",
        (world.clock.current, hold["id"]),
    )
    # The bucket counter is released with it, so only the request/hold pair is corrupt and later
    # tests that reconcile every bucket do not trip over this tenant.
    superuser.execute(
        "UPDATE agentpay.budget_buckets b SET reserved_minor = b.reserved_minor - r.amount_minor"
        " FROM agentpay.spending_reservations r WHERE r.id = %s"
        " AND b.tenant_id = r.tenant_id AND b.agent_id = r.agent_id"
        " AND b.budget_period = r.budget_period AND b.currency = r.currency",
        (hold["id"],),
    )
    before = world.state()
    audit_before = tenant_audit_count(world)
    response = world.act(action, request_id, key="corrupt")
    problem(response, 500, "internal_error")
    assert world.state() == before
    assert tenant_audit_count(world) == audit_before
    assert world.request_row(request_id)["status"] == "PENDING_APPROVAL"


# ---- deny under each change: never re-evaluates ---------------------------------------------


def _change(world: World, name: str) -> None:
    if name in ("SUSPENDED", "REVOKED"):
        set_agent_status(world, name)
        return
    every: dict[str, dict[str, Any]] = {
        "merchant_blocked": {"blocked": [FLIPKART], "allowed": [AMAZON]},
        "merchant_not_allowed": {"allowed": [AMAZON]},
        "max_lowered": {"maximum": 1, "threshold": 1},
        "currency_removed": {"currency": "USD"},
        "daily_lowered": {"daily": 1},
        "threshold_raised": {"threshold": 8_000_000},
        "policy_expired": {"valid_until": world.clock.current + timedelta(minutes=5)},
    }
    put(world, **every[name])
    if name == "policy_expired":
        world.clock.advance(minutes=6)


@pytest.mark.parametrize(
    "change",
    [
        "unchanged", "merchant_blocked", "merchant_not_allowed", "max_lowered",
        "currency_removed", "daily_lowered", "threshold_raised", "policy_expired",
        "SUSPENDED", "REVOKED",
    ],
)  # fmt: skip
def test_deny_under_each_change_is_denied_without_revalidation(world: World, change: str) -> None:
    request_id, reserved = pending(world)
    if change != "unchanged":
        _change(world, change)
    response = world.act("deny", request_id, body={"note": "Not this quarter"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["status"], body["reservation"]["status"]) == ("DENIED", "RELEASED")
    approval = body["approval"]
    assert (approval["action"], approval["outcome"], approval["revalidation"]) == (
        "DENY",
        "DENIED",
        None,
    )
    assert approval["note"] == "Not this quarter"
    assert world.request_row(request_id)["status"] == "DENIED"
    assert world.hold(request_id)["status"] == "RELEASED"
    assert bucket(world, request_id)["reserved_minor"] == reserved - PENDING_AMOUNT
    (row,) = world.approvals()
    assert (row["action"], row["outcome"]) == ("DENY", "DENIED")
    assert (
        row["revalidation_decision"],
        row["revalidation_reason_codes"],
        row["revalidation_policy_version_id"],
    ) == (None, None, None)
    (audit,) = approval_audit(world)
    assert audit["action"] == "approval.denied"
    assert set(audit["metadata"]) == DENY_AUDIT_KEYS
    assert audit["metadata"]["reservation_status"] == "RELEASED"
    assert "Not this quarter" not in json.dumps(audit["metadata"])
    world.reconciled()


# ---- A15: lock waits over HTTP ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "action", "busy"),
    [
        ("agent", "approve", True),
        ("agent", "deny", False),  # deny takes no agent lock (§18.7)
        ("reservation", "approve", True),
        ("reservation", "deny", True),
        ("bucket", "approve", True),  # B' locks the bucket
        ("bucket", "deny", True),  # the release locks it
    ],
)
def test_a15_a_held_lock_is_503_busy_and_nothing_changes(
    world: World, postgres: PostgresInstance, target: str, action: str, busy: bool
) -> None:
    request_id, _ = pending(world)
    hold = world.hold(request_id)
    locks: dict[str, tuple[str, tuple[Any, ...]]] = {
        "agent": ("SELECT 1 FROM agentpay.agents WHERE id = %s FOR UPDATE", (hold["agent_id"],)),
        "reservation": (
            "SELECT 1 FROM agentpay.spending_reservations WHERE id = %s FOR UPDATE",
            (hold["id"],),
        ),
        "bucket": (
            "SELECT 1 FROM agentpay.budget_buckets WHERE tenant_id = %s AND agent_id = %s"
            " AND currency = %s AND budget_period = %s FOR UPDATE",
            (world.tenant_id, hold["agent_id"], hold["currency"], hold["budget_period"]),
        ),
    }
    statement, params = locks[target]
    before = world.state()
    audit_before = tenant_audit_count(world)
    with postgres.connect_app() as holder:
        holder.autocommit = False
        assert holder.execute(statement, params).fetchone() is not None
        response = world.act(action, request_id, key="busy")
        holder.rollback()
    if not busy:
        assert response.status_code == 200, response.text
        world.reconciled()
        return
    problem(response, 503, "purchase_request_busy")
    assert response.headers["retry-after"] == "1"
    assert world.state() == before
    assert tenant_audit_count(world) == audit_before
    retry = world.act(action, request_id, key="busy")  # key not consumed
    assert retry.status_code == 200, retry.text
    assert "idempotency-replayed" not in retry.headers
    world.reconciled()
