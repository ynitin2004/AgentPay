"""QA M2-09: the policy decision matrix through ``POST /v1/purchase-requests`` against real
PostgreSQL (API_SPEC §13.3-§13.4, ADR-080, ADR-081; DATA_MODEL §16.8).

Each case sets up a policy (or none, or an expired one) and the agent's status over HTTP, sends
one purchase, and asserts the decision, status, reason codes, judged policy version and snapshot
**from the database row**, plus the audit row's copy of the decision.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from agentpay.domain.canonical import policy_content_hash

from .test_create_purchase_request import Env, engine, env, purchase, settings

__all__ = ["engine", "env", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

MAX = 8_000_000
THRESHOLD = 2_500_000
ALLOWED = ["merchant-amazon-demo", "merchant-flipkart-demo"]
BLOCKED = ["merchant-shady-demo"]


def limit(currency: str, maximum: int = MAX, threshold: int = THRESHOLD) -> dict[str, Any]:
    return {
        "currency": currency,
        "per_transaction_max_minor": maximum,
        "daily_limit_minor": 50_000_000,
        "approval_threshold_minor": threshold,
    }


def document(limits: list[dict[str, Any]], valid_until: str | None = None) -> dict[str, Any]:
    return {
        "limits": limits,
        "allowed_merchants": ALLOWED,
        "blocked_merchants": BLOCKED,
        "valid_until": valid_until,
        "base_version": None,
    }


def wire_time(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def setup(env: Env, policy: str) -> str | None:
    """PUT the named policy; return its version ID (``None`` for no policy)."""
    if policy == "none":
        return None
    expires: datetime | None = None
    limits = [limit("INR")]
    if policy == "threshold-zero":
        limits = [limit("INR", threshold=0)]
    elif policy == "threshold-is-max":
        limits = [limit("INR", threshold=MAX)]
    elif policy == "two-currencies":
        limits = [limit("INR"), limit("USD", maximum=10_000, threshold=5_000)]
    elif policy == "expired":
        expires = datetime.now(UTC) + timedelta(seconds=1.5)
    elif policy == "expires-later":
        expires = datetime.now(UTC) + timedelta(days=1)
    response = env.client.put(
        f"/v1/agents/{env.agent_id}/policies",
        json=document(limits, None if expires is None else wire_time(expires)),
        headers=env.human(env.admin),
    )
    assert response.status_code == 201, response.text
    if policy == "expired":
        assert expires is not None
        time.sleep(max(0.0, (expires - datetime.now(UTC)).total_seconds()) + 0.2)
    return str(response.json()["policy_version_id"])


def suspend(env: Env) -> None:
    response = env.client.patch(
        f"/v1/agents/{env.agent_id}", json={"status": "SUSPENDED"}, headers=env.human(env.admin)
    )
    assert response.status_code == 200, response.text


FLIP, SHADY, UNKNOWN = "merchant-flipkart-demo", "merchant-shady-demo", "merchant-unknown-demo"
APPROVE, AUTH, DENY = "REQUIRE_HUMAN_APPROVAL", "AUTHORIZE", "DENY"
STATUS = {AUTH: "APPROVED", APPROVE: "PENDING_APPROVAL", DENY: "DENIED"}

CASES: list[tuple[str, str, bool, str, int, str, str, list[str]]] = [
    # id, policy, suspended, merchant, amount, currency, decision, reasons
    ("amount-1", "standard", False, FLIP, 1, "INR", AUTH, ["WITHIN_POLICY"]),
    ("threshold-1", "standard", False, FLIP, THRESHOLD - 1, "INR", AUTH, ["WITHIN_POLICY"]),
    ("threshold", "standard", False, FLIP, THRESHOLD, "INR", AUTH, ["WITHIN_POLICY"]),
    (
        "threshold+1",
        "standard",
        False,
        FLIP,
        THRESHOLD + 1,
        "INR",
        APPROVE,
        ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    ),
    (
        "max-1",
        "standard",
        False,
        FLIP,
        MAX - 1,
        "INR",
        APPROVE,
        ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    ),
    ("max", "standard", False, FLIP, MAX, "INR", APPROVE, ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]),
    ("max+1", "standard", False, FLIP, MAX + 1, "INR", DENY, ["AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
    (
        "wire-max",
        "standard",
        False,
        FLIP,
        2**53 - 1,
        "INR",
        DENY,
        ["AMOUNT_EXCEEDS_TRANSACTION_MAX"],
    ),
    (
        "threshold-zero",
        "threshold-zero",
        False,
        FLIP,
        1,
        "INR",
        APPROVE,
        ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    ),
    (
        "threshold-is-max-at-max",
        "threshold-is-max",
        False,
        FLIP,
        MAX,
        "INR",
        AUTH,
        ["WITHIN_POLICY"],
    ),
    (
        "threshold-is-max-above",
        "threshold-is-max",
        False,
        FLIP,
        MAX + 1,
        "INR",
        DENY,
        ["AMOUNT_EXCEEDS_TRANSACTION_MAX"],
    ),
    ("lower-case-currency", "standard", False, FLIP, 1, "inr", AUTH, ["WITHIN_POLICY"]),
    # Hard reasons, alone and combined (every applicable one, catalogue order, skips honoured).
    ("suspended", "standard", True, FLIP, THRESHOLD + 1, "INR", DENY, ["AGENT_SUSPENDED"]),
    ("no-policy", "none", False, FLIP, 1, "INR", DENY, ["POLICY_NOT_CONFIGURED"]),
    (
        "no-policy-eur-suspended",
        "none",
        True,
        UNKNOWN,
        1,
        "EUR",
        DENY,
        ["AGENT_SUSPENDED", "POLICY_NOT_CONFIGURED", "CURRENCY_NOT_SUPPORTED"],
    ),
    ("expired", "expired", False, FLIP, 1, "INR", DENY, ["POLICY_EXPIRED"]),
    ("expired-skips-5-to-8", "expired", False, UNKNOWN, MAX + 1, "INR", DENY, ["POLICY_EXPIRED"]),
    (
        "expired-eur-suspended",
        "expired",
        True,
        SHADY,
        1,
        "EUR",
        DENY,
        ["AGENT_SUSPENDED", "POLICY_EXPIRED", "CURRENCY_NOT_SUPPORTED"],
    ),
    ("expires-later", "expires-later", False, FLIP, 1, "INR", AUTH, ["WITHIN_POLICY"]),
    ("unsupported", "standard", False, FLIP, MAX + 1, "EUR", DENY, ["CURRENCY_NOT_SUPPORTED"]),
    (
        "unsupported-blocked",
        "standard",
        False,
        SHADY,
        1,
        "GBP",
        DENY,
        ["CURRENCY_NOT_SUPPORTED", "MERCHANT_BLOCKED"],
    ),
    (
        "not-allowed-currency",
        "standard",
        False,
        FLIP,
        MAX + 1,
        "USD",
        DENY,
        ["CURRENCY_NOT_ALLOWED"],
    ),
    ("blocked", "standard", False, SHADY, 1, "INR", DENY, ["MERCHANT_BLOCKED"]),
    ("not-allowed-merchant", "standard", False, UNKNOWN, 1, "INR", DENY, ["MERCHANT_NOT_ALLOWED"]),
    (
        "every-reachable-hard-code",
        "standard",
        True,
        SHADY,
        MAX + 1,
        "INR",
        DENY,
        ["AGENT_SUSPENDED", "MERCHANT_BLOCKED", "AMOUNT_EXCEEDS_TRANSACTION_MAX"],
    ),
    (
        "usd-judged-by-usd-limit",
        "two-currencies",
        False,
        FLIP,
        10_001,
        "USD",
        DENY,
        ["AMOUNT_EXCEEDS_TRANSACTION_MAX"],
    ),
    (
        "usd-threshold",
        "two-currencies",
        False,
        FLIP,
        5_001,
        "USD",
        APPROVE,
        ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    ),
    (
        "inr-unaffected-by-usd",
        "two-currencies",
        False,
        FLIP,
        10_001,
        "INR",
        AUTH,
        ["WITHIN_POLICY"],
    ),
]


@pytest.mark.parametrize(
    ("policy", "suspended", "merchant", "amount", "currency", "decision", "reasons"),
    [case[1:] for case in CASES],
    ids=[case[0] for case in CASES],
)
def test_decision_matrix_is_stored_with_reasons_and_the_judged_version(
    env: Env,
    policy: str,
    suspended: bool,
    merchant: str,
    amount: int,
    currency: str,
    decision: str,
    reasons: list[str],
) -> None:
    version_id = setup(env, policy)
    if suspended:
        suspend(env)

    response = env.post(purchase(merchant_id=merchant, amount_minor=amount, currency=currency))

    assert response.status_code == 201, response.text
    assert response.json()["reason_codes"] == reasons
    [row] = env.purchases()
    assert row["decision"] == decision
    assert row["status"] == STATUS[decision]
    assert list(row["reason_codes"]) == reasons
    assert (row["amount_minor"], row["currency"]) == (amount, currency.upper())
    if version_id is None:
        assert row["policy_version_id"] is None and row["policy_snapshot"] is None
    else:
        assert str(row["policy_version_id"]) == version_id
        [judged] = env.rows(
            "SELECT content_hash FROM agentpay.policy_versions WHERE id = %s",
            row["policy_version_id"],
        )
        assert policy_content_hash(row["policy_snapshot"]) == bytes(judged["content_hash"])
    [created] = env.audit("purchase_request.created")
    assert created["resource_id"] == row["id"]
    assert created["metadata"]["decision"] == decision
    assert created["metadata"]["reason_codes"] == reasons
    assert created["metadata"]["policy_version_id"] == version_id
