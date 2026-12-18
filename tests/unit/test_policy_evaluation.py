"""Decision matrix for the M2-05 policy evaluator (API_SPEC §13.3, §13.4, OQ-M2-2/3/5/8/9)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.domain.money import Money
from agentpay.domain.purchase import HARD_REASON_CODES, Decision, ReasonCode
from agentpay.policy.document import (
    CurrencyLimit,
    PolicyDocument,
    PolicyError,
    PolicyErrorCode,
    PolicyVersion,
)
from agentpay.policy.evaluation import PolicyEvaluation, PurchaseProposal, evaluate_policy

R = ReasonCode
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
VERSION_ID = UUID("00000000-0000-4000-8000-000000000005")
MAX = 100_000
THRESHOLD = 80_000


def inr_limit(max_minor: int = MAX, threshold: int = THRESHOLD) -> CurrencyLimit:
    return CurrencyLimit(
        per_transaction_max=Money(max_minor, "INR"),
        approval_threshold=Money(threshold, "INR"),
        daily_limit=Money(500_000, "INR"),
    )


def version(
    *,
    limits: tuple[CurrencyLimit, ...] | None = None,
    allowed: tuple[str, ...] = ("shop-a",),
    blocked: tuple[str, ...] = ("shop-x",),
    valid_until: datetime | None = None,
) -> PolicyVersion:
    doc = PolicyDocument.build(
        limits=limits if limits is not None else (inr_limit(),),
        allowed_merchants=allowed,
        blocked_merchants=blocked,
        valid_until=valid_until,
    )
    return PolicyVersion(version_id=VERSION_ID, document=doc)


def run(
    *,
    amount: int = 1_000,
    currency: str = "INR",
    merchant: str = "shop-a",
    suspended: bool = False,
    policy: PolicyVersion | None = None,
    use_default_policy: bool = True,
    now: datetime = NOW,
) -> PolicyEvaluation:
    if policy is None and use_default_policy:
        policy = version()
    return evaluate_policy(
        proposal=PurchaseProposal(merchant_id=merchant, amount_minor=amount, currency=currency),
        agent_suspended=suspended,
        policy=policy,
        now=now,
    )


# --- outcomes --------------------------------------------------------------------------------


def test_within_policy_authorizes_and_records_version() -> None:
    assert run() == PolicyEvaluation(Decision.AUTHORIZE, (R.WITHIN_POLICY,), VERSION_ID)


@pytest.mark.parametrize(
    ("amount", "decision", "codes"),
    [
        (THRESHOLD - 1, Decision.AUTHORIZE, (R.WITHIN_POLICY,)),
        (THRESHOLD, Decision.AUTHORIZE, (R.WITHIN_POLICY,)),
        (THRESHOLD + 1, Decision.REQUIRE_HUMAN_APPROVAL, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,)),
        (MAX - 1, Decision.REQUIRE_HUMAN_APPROVAL, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,)),
        (MAX, Decision.REQUIRE_HUMAN_APPROVAL, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,)),
        (MAX + 1, Decision.DENY, (R.AMOUNT_EXCEEDS_TRANSACTION_MAX,)),
    ],
)
def test_boundaries_max_inclusive_threshold_strict(
    amount: int, decision: Decision, codes: tuple[ReasonCode, ...]
) -> None:
    result = run(amount=amount)
    assert (result.decision, result.reason_codes) == (decision, codes)


def test_threshold_zero_requires_approval_for_every_amount() -> None:
    policy = version(limits=(inr_limit(threshold=0),))
    assert run(amount=1, policy=policy).decision is Decision.REQUIRE_HUMAN_APPROVAL


def test_threshold_equal_to_max_never_requires_approval() -> None:
    policy = version(limits=(inr_limit(threshold=MAX),))
    assert run(amount=MAX, policy=policy).decision is Decision.AUTHORIZE
    assert run(amount=MAX + 1, policy=policy).reason_codes == (R.AMOUNT_EXCEEDS_TRANSACTION_MAX,)


# --- each hard reason alone ------------------------------------------------------------------


def test_suspended_agent_denied() -> None:
    assert run(suspended=True) == PolicyEvaluation(Decision.DENY, (R.AGENT_SUSPENDED,), VERSION_ID)


def test_no_policy_denied_without_version() -> None:
    assert run(use_default_policy=False) == PolicyEvaluation(
        Decision.DENY, (R.POLICY_NOT_CONFIGURED,), None
    )


def test_expired_policy_denied_at_and_after_valid_until_but_not_before() -> None:
    policy = version(valid_until=NOW)
    assert run(policy=policy).reason_codes == (R.POLICY_EXPIRED,)
    assert run(policy=policy, now=NOW + timedelta(seconds=1)).reason_codes == (R.POLICY_EXPIRED,)
    before = run(policy=policy, now=NOW - timedelta(microseconds=1))
    assert before.decision is Decision.AUTHORIZE
    expired = run(policy=policy)
    assert (expired.decision, expired.policy_version_id) == (Decision.DENY, VERSION_ID)


def test_unsupported_currency_denied() -> None:
    assert run(currency="EUR").reason_codes == (R.CURRENCY_NOT_SUPPORTED,)


def test_supported_currency_without_limit_not_allowed() -> None:
    assert run(currency="USD").reason_codes == (R.CURRENCY_NOT_ALLOWED,)


def test_currency_with_limit_is_allowed_per_currency() -> None:
    usd = CurrencyLimit(Money(10, "USD"), Money(5, "USD"), Money(10, "USD"))
    policy = version(limits=(inr_limit(), usd))
    assert run(currency="USD", amount=5, policy=policy).decision is Decision.AUTHORIZE
    assert run(currency="USD", amount=6, policy=policy).decision is (
        Decision.REQUIRE_HUMAN_APPROVAL
    )
    assert run(currency="USD", amount=11, policy=policy).reason_codes == (
        R.AMOUNT_EXCEEDS_TRANSACTION_MAX,
    )


def test_blocked_merchant_reports_blocked_not_also_not_allowed() -> None:
    assert run(merchant="shop-x").reason_codes == (R.MERCHANT_BLOCKED,)


def test_unlisted_merchant_not_allowed() -> None:
    assert run(merchant="shop-unknown").reason_codes == (R.MERCHANT_NOT_ALLOWED,)


def test_hard_deny_never_carries_approval_code() -> None:
    result = run(amount=THRESHOLD + 1, merchant="shop-unknown")
    assert result.reason_codes == (R.MERCHANT_NOT_ALLOWED,)


# --- combinations and skips ------------------------------------------------------------------


def test_every_applicable_reason_listed_in_spec_order() -> None:
    result = run(suspended=True, merchant="shop-x", amount=MAX + 1)
    assert result.reason_codes == (
        R.AGENT_SUSPENDED,
        R.MERCHANT_BLOCKED,
        R.AMOUNT_EXCEEDS_TRANSACTION_MAX,
    )
    assert result.decision is Decision.DENY


def test_no_policy_skips_policy_checks_but_not_currency_support() -> None:
    result = run(suspended=True, use_default_policy=False, currency="EUR", merchant="zzz")
    assert result.reason_codes == (
        R.AGENT_SUSPENDED,
        R.POLICY_NOT_CONFIGURED,
        R.CURRENCY_NOT_SUPPORTED,
    )


def test_expired_policy_skips_currency_merchant_and_amount_checks() -> None:
    policy = version(valid_until=NOW)
    result = run(policy=policy, currency="USD", merchant="shop-x", amount=MAX + 1)
    assert result.reason_codes == (R.POLICY_EXPIRED,)
    result = run(policy=policy, currency="EUR")
    assert result.reason_codes == (R.POLICY_EXPIRED, R.CURRENCY_NOT_SUPPORTED)


def test_unsupported_currency_skips_allowed_and_amount_but_not_merchant() -> None:
    result = run(currency="EUR", merchant="shop-unknown", amount=10**12)
    assert result.reason_codes == (R.CURRENCY_NOT_SUPPORTED, R.MERCHANT_NOT_ALLOWED)


def test_currency_not_allowed_skips_amount_but_not_merchant() -> None:
    result = run(currency="USD", merchant="shop-x", amount=10**12)
    assert result.reason_codes == (R.CURRENCY_NOT_ALLOWED, R.MERCHANT_BLOCKED)


# --- input validation ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("merchant", "amount", "currency"),
    [
        ("shop-a", 0, "INR"),
        ("shop-a", -1, "INR"),
        ("shop-a", 2**63, "INR"),
        ("shop-a", True, "INR"),
        ("shop-a", 1.0, "INR"),
        ("shop-a", 1, "inr"),
        ("shop-a", 1, "IN"),
        ("shop-a", 1, "ÏNR"),
        ("SHOP", 1, "INR"),
    ],
)
def test_malformed_proposal_refused(merchant: str, amount: int, currency: str) -> None:
    with pytest.raises(PolicyError):
        PurchaseProposal(merchant_id=merchant, amount_minor=amount, currency=currency)


def test_naive_evaluation_instant_refused() -> None:
    with pytest.raises(PolicyError) as exc:
        run(now=datetime(2026, 12, 18))
    assert exc.value.code is PolicyErrorCode.INVALID_TIMESTAMP


# --- properties ------------------------------------------------------------------------------

_merchants = st.sampled_from(["shop-a", "shop-b", "shop-x", "shop-unknown"])
_currencies = st.sampled_from(["INR", "USD", "EUR", "GBP"])
_amounts = st.integers(min_value=1, max_value=2**63 - 1) | st.integers(1, 2 * MAX)


@st.composite
def _policies(draw: st.DrawFn) -> PolicyVersion | None:
    if draw(st.booleans()):
        return None
    max_minor = draw(st.integers(1, 2 * MAX))
    threshold = draw(st.integers(0, max_minor))
    limits = [inr_limit(max_minor, threshold)]
    if draw(st.booleans()):
        limits.append(
            CurrencyLimit(Money(max_minor, "USD"), Money(threshold, "USD"), Money(1, "USD"))
        )
    valid_until = draw(st.none() | st.just(NOW) | st.just(NOW + timedelta(days=1)))
    return version(
        limits=tuple(limits),
        allowed=("shop-a", "shop-b"),
        blocked=draw(st.sampled_from([(), ("shop-x",)])),
        valid_until=valid_until,
    )


@given(_amounts, _currencies, _merchants, st.booleans(), _policies())
def test_property_decision_follows_reason_codes(
    amount: int, currency: str, merchant: str, suspended: bool, policy: PolicyVersion | None
) -> None:
    kwargs = {
        "amount": amount,
        "currency": currency,
        "merchant": merchant,
        "suspended": suspended,
        "policy": policy,
        "use_default_policy": False,
    }
    result = run(**kwargs)  # type: ignore[arg-type]
    assert run(**kwargs) == result  # type: ignore[arg-type]
    hard = [c for c in result.reason_codes if c in HARD_REASON_CODES]
    if hard:
        assert result.decision is Decision.DENY
        assert hard == list(result.reason_codes)
    else:
        assert result.decision is not Decision.DENY
        assert len(result.reason_codes) == 1
    assert list(result.reason_codes) == sorted(result.reason_codes, key=list(ReasonCode).index)
    assert len(set(result.reason_codes)) == len(result.reason_codes)
    assert result.policy_version_id == (policy.version_id if policy else None)
    if suspended:
        assert result.decision is Decision.DENY
    if policy is None or currency not in {"INR", "USD"}:
        assert result.decision is Decision.DENY


# --- M4: agent revoked (ADR-102 (2), DATA_MODEL §18.7) ---------------------------------------


_DEFAULT = version()


def revoked_run(
    *,
    amount: int = 1_000,
    currency: str = "INR",
    merchant: str = "shop-a",
    policy: PolicyVersion | None = _DEFAULT,
) -> PolicyEvaluation:
    return evaluate_policy(
        proposal=PurchaseProposal(merchant_id=merchant, amount_minor=amount, currency=currency),
        agent_suspended=False,
        agent_revoked=True,
        policy=policy,
        now=NOW,
    )


def test_agent_revoked_is_a_hard_code_after_suspended_in_catalogue() -> None:
    order = list(ReasonCode)
    assert order.index(R.AGENT_REVOKED) == order.index(R.AGENT_SUSPENDED) + 1
    assert order.index(R.AGENT_REVOKED) < order.index(R.POLICY_NOT_CONFIGURED)
    assert R.AGENT_REVOKED in HARD_REASON_CODES
    assert len(HARD_REASON_CODES) == 9


def test_revoked_agent_denied_alone() -> None:
    assert revoked_run() == PolicyEvaluation(Decision.DENY, (R.AGENT_REVOKED,), VERSION_ID)


def test_revoked_agent_denied_even_below_threshold_and_above_it() -> None:
    assert revoked_run(amount=1).reason_codes == (R.AGENT_REVOKED,)
    assert revoked_run(amount=THRESHOLD + 1).reason_codes == (R.AGENT_REVOKED,)


def test_revoked_agent_reports_every_other_hard_code_in_order() -> None:
    result = revoked_run(merchant="shop-x", amount=MAX + 1)
    assert result.reason_codes == (
        R.AGENT_REVOKED,
        R.MERCHANT_BLOCKED,
        R.AMOUNT_EXCEEDS_TRANSACTION_MAX,
    )
    no_policy = revoked_run(policy=None, currency="EUR")
    assert no_policy == PolicyEvaluation(
        Decision.DENY, (R.AGENT_REVOKED, R.POLICY_NOT_CONFIGURED, R.CURRENCY_NOT_SUPPORTED), None
    )


def test_agent_revoked_defaults_to_false() -> None:
    assert run() == PolicyEvaluation(Decision.AUTHORIZE, (R.WITHIN_POLICY,), VERSION_ID)


def test_suspended_and_revoked_together_refused() -> None:
    with pytest.raises(PolicyError) as exc:
        evaluate_policy(
            proposal=PurchaseProposal("shop-a", 1, "INR"),
            agent_suspended=True,
            agent_revoked=True,
            policy=version(),
            now=NOW,
        )
    assert exc.value.code is PolicyErrorCode.INVALID_PROPOSAL


@pytest.mark.parametrize("bad", [1, 0, None, "true"])
def test_agent_revoked_must_be_a_bool(bad: object) -> None:
    with pytest.raises(PolicyError):
        evaluate_policy(
            proposal=PurchaseProposal("shop-a", 1, "INR"),
            agent_suspended=False,
            agent_revoked=bad,  # type: ignore[arg-type]
            policy=version(),
            now=NOW,
        )


_agent_states = st.sampled_from([(False, False), (True, False), (False, True)])


@given(_amounts, _currencies, _merchants, _agent_states, _policies())
def test_property_no_evaluation_exceeds_nine_codes_and_agent_codes_are_exclusive(
    amount: int,
    currency: str,
    merchant: str,
    agent: tuple[bool, bool],
    policy: PolicyVersion | None,
) -> None:
    suspended, revoked = agent
    result = evaluate_policy(
        proposal=PurchaseProposal(merchant, amount, currency),
        agent_suspended=suspended,
        agent_revoked=revoked,
        policy=policy,
        now=NOW,
    )
    assert 1 <= len(result.reason_codes) <= 9
    assert len(set(result.reason_codes)) == len(result.reason_codes)
    assert list(result.reason_codes) == sorted(result.reason_codes, key=list(ReasonCode).index)
    assert (R.AGENT_SUSPENDED in result.reason_codes) is suspended
    assert (R.AGENT_REVOKED in result.reason_codes) is revoked
    assert R.DAILY_LIMIT_EXCEEDED not in result.reason_codes
    hard = [c for c in result.reason_codes if c in HARD_REASON_CODES]
    assert (result.decision is Decision.DENY) is bool(hard)
    if hard:
        assert hard == list(result.reason_codes)
