"""QA attack suite for the M2-05 policy evaluator and the M2-03-QA-1 fix.

Derived from API_SPEC §13.1-§13.4 and §14 (OQ-M2-2/3/5/8/9), plan §5 "Policy ordering",
ADR-028, not from the developer's tests. The Hypothesis property compares the evaluator with
an independent oracle written from the §13.3 table, including its "Skips" column.
"""

from __future__ import annotations

import copy
import dataclasses
import pickle
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentpay.domain.money import BIGINT_MAX, Money, MoneyError, MoneyErrorCode, PurchaseAmount
from agentpay.domain.policy import (
    HARD_REASON_CODES,
    CurrencyLimit,
    Decision,
    PolicyDocument,
    PolicyError,
    PolicyErrorCode,
    PolicyVersion,
    PurchaseProposal,
    ReasonCode,
    evaluate_policy,
)

R = ReasonCode
FULLWIDTH_INR = chr(0xFF29) + chr(0xFF2E) + chr(0xFF32)
NOW = datetime(2026, 12, 18, 6, 30, tzinfo=UTC)
VID = UUID("00000000-0000-4000-8000-0000000000aa")
CATALOGUE_ORDER = [
    R.AGENT_SUSPENDED,
    R.POLICY_NOT_CONFIGURED,
    R.POLICY_EXPIRED,
    R.CURRENCY_NOT_SUPPORTED,
    R.CURRENCY_NOT_ALLOWED,
    R.MERCHANT_BLOCKED,
    R.MERCHANT_NOT_ALLOWED,
    R.AMOUNT_EXCEEDS_TRANSACTION_MAX,
]


def limit(ccy: str, max_minor: int, threshold: int, daily: int = 1_000_000) -> CurrencyLimit:
    return CurrencyLimit(Money(max_minor, ccy), Money(threshold, ccy), Money(daily, ccy))


# INR: max 8_000_000 (Rs 80,000), threshold 2_000_000. USD: max 500, threshold 100.
INR = limit("INR", 8_000_000, 2_000_000, 50_000_000)
USD = limit("USD", 500, 100, 5_000)


def doc(
    limits: tuple[CurrencyLimit, ...] = (INR, USD),
    allowed: tuple[str, ...] = ("shop-a", "shop-b"),
    blocked: tuple[str, ...] = ("shop-x",),
    valid_until: datetime | None = None,
) -> PolicyDocument:
    return PolicyDocument.build(
        limits=limits, allowed_merchants=allowed, blocked_merchants=blocked, valid_until=valid_until
    )


def run(
    merchant: str = "shop-a",
    amount: int = 1,
    ccy: str = "INR",
    *,
    suspended: bool = False,
    policy: PolicyDocument | str | None = "default",
    now: datetime = NOW,
) -> tuple[Decision, tuple[ReasonCode, ...], UUID | None]:
    if policy == "default":
        policy = doc()
    version = None if policy is None else PolicyVersion(VID, policy)  # type: ignore[arg-type]
    result = evaluate_policy(
        proposal=PurchaseProposal(merchant, amount, ccy),
        agent_suspended=suspended,
        policy=version,
        now=now,
    )
    return result.decision, result.reason_codes, result.policy_version_id


# --- decision matrix: one row per §13.3 check, plus §13.4 outcomes -------------------------

EXPIRED = doc(valid_until=NOW)
DENY, APPROVAL, AUTH = Decision.DENY, Decision.REQUIRE_HUMAN_APPROVAL, Decision.AUTHORIZE


@pytest.mark.parametrize(
    ("kwargs", "decision", "codes"),
    [
        ({}, AUTH, (R.WITHIN_POLICY,)),
        ({"suspended": True}, DENY, (R.AGENT_SUSPENDED,)),
        ({"policy": None}, DENY, (R.POLICY_NOT_CONFIGURED,)),
        ({"policy": EXPIRED}, DENY, (R.POLICY_EXPIRED,)),
        ({"ccy": "EUR"}, DENY, (R.CURRENCY_NOT_SUPPORTED,)),
        ({"policy": doc(limits=(INR,)), "ccy": "USD"}, DENY, (R.CURRENCY_NOT_ALLOWED,)),
        ({"merchant": "shop-x"}, DENY, (R.MERCHANT_BLOCKED,)),
        ({"merchant": "shop-z"}, DENY, (R.MERCHANT_NOT_ALLOWED,)),
        ({"amount": 8_000_001}, DENY, (R.AMOUNT_EXCEEDS_TRANSACTION_MAX,)),
        ({"amount": 2_000_001}, APPROVAL, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,)),
        # Skips column.
        (
            {"policy": None, "merchant": "shop-x", "amount": BIGINT_MAX},
            DENY,
            (R.POLICY_NOT_CONFIGURED,),
        ),
        (
            {"policy": EXPIRED, "merchant": "shop-z", "amount": BIGINT_MAX},
            DENY,
            (R.POLICY_EXPIRED,),
        ),
        ({"policy": None, "ccy": "EUR"}, DENY, (R.POLICY_NOT_CONFIGURED, R.CURRENCY_NOT_SUPPORTED)),
        (
            {"policy": EXPIRED, "ccy": "EUR", "suspended": True},
            DENY,
            (R.AGENT_SUSPENDED, R.POLICY_EXPIRED, R.CURRENCY_NOT_SUPPORTED),
        ),
        (
            {"ccy": "EUR", "merchant": "shop-x", "amount": BIGINT_MAX},
            DENY,
            (R.CURRENCY_NOT_SUPPORTED, R.MERCHANT_BLOCKED),
        ),
        (
            {"ccy": "EUR", "merchant": "shop-z"},
            DENY,
            (R.CURRENCY_NOT_SUPPORTED, R.MERCHANT_NOT_ALLOWED),
        ),
        (
            {
                "policy": doc(limits=(INR,)),
                "ccy": "USD",
                "amount": BIGINT_MAX,
                "merchant": "shop-x",
            },
            DENY,
            (R.CURRENCY_NOT_ALLOWED, R.MERCHANT_BLOCKED),
        ),
        # All applicable hard codes, catalogue order (OQ-M2-9); never the approval code.
        (
            {"suspended": True, "merchant": "shop-z", "amount": 8_000_001},
            DENY,
            (R.AGENT_SUSPENDED, R.MERCHANT_NOT_ALLOWED, R.AMOUNT_EXCEEDS_TRANSACTION_MAX),
        ),
        (
            {"merchant": "shop-x", "amount": 8_000_001},
            DENY,
            (R.MERCHANT_BLOCKED, R.AMOUNT_EXCEEDS_TRANSACTION_MAX),
        ),
        ({"suspended": True, "amount": 2_000_001}, DENY, (R.AGENT_SUSPENDED,)),
        ({"merchant": "shop-z", "amount": 2_000_001}, DENY, (R.MERCHANT_NOT_ALLOWED,)),
    ],
)
def test_decision_matrix(
    kwargs: dict[str, Any], decision: Decision, codes: tuple[ReasonCode, ...]
) -> None:
    got_decision, got_codes, version = run(**kwargs)
    assert (got_decision, got_codes) == (decision, codes)
    # policy_version_id is null only with POLICY_NOT_CONFIGURED (OQ-M2-8).
    assert (version is None) == (R.POLICY_NOT_CONFIGURED in got_codes)


# --- boundaries per currency (OQ-M2-2) -----------------------------------------------------


@pytest.mark.parametrize(
    ("ccy", "amount", "decision"),
    [
        ("INR", 1_999_999, AUTH),
        ("INR", 2_000_000, AUTH),
        ("INR", 2_000_001, APPROVAL),
        ("INR", 7_999_999, APPROVAL),
        ("INR", 8_000_000, APPROVAL),
        ("INR", 8_000_001, DENY),
        ("USD", 99, AUTH),
        ("USD", 100, AUTH),
        ("USD", 101, APPROVAL),
        ("USD", 499, APPROVAL),
        ("USD", 500, APPROVAL),
        ("USD", 501, DENY),
    ],
)
def test_boundaries_per_currency(ccy: str, amount: int, decision: Decision) -> None:
    assert run(amount=amount, ccy=ccy)[0] is decision


def test_threshold_zero_and_threshold_equal_to_max() -> None:
    zero = doc(limits=(limit("INR", 10, 0),))
    assert run(amount=1, policy=zero)[0] is APPROVAL
    assert run(amount=10, policy=zero)[0] is APPROVAL
    assert run(amount=11, policy=zero)[1] == (R.AMOUNT_EXCEEDS_TRANSACTION_MAX,)
    equal = doc(limits=(limit("INR", 10, 10),))
    assert run(amount=10, policy=equal)[0] is AUTH
    assert run(amount=11, policy=equal)[0] is DENY


def test_bigint_max_limit_authorizes_bigint_max_amount() -> None:
    top = doc(limits=(limit("INR", BIGINT_MAX, BIGINT_MAX),))
    assert run(amount=BIGINT_MAX, policy=top)[0] is AUTH


# --- cross-currency: an INR limit is never applied to a USD request ------------------------


def test_usd_request_uses_usd_limit_not_inr() -> None:
    # 5_000 cents is under the INR max but over the USD max of 500.
    assert run(amount=5_000, ccy="USD")[1] == (R.AMOUNT_EXCEEDS_TRANSACTION_MAX,)
    assert run(amount=5_000, ccy="INR")[0] is AUTH
    # 300 is over the USD threshold, under the INR one.
    assert run(amount=300, ccy="USD")[0] is APPROVAL
    assert run(amount=300, ccy="INR")[0] is AUTH


def test_allowed_currency_without_limit_is_not_allowed_never_borrows_another_limit() -> None:
    inr_only = doc(limits=(INR,))
    for amount in (1, 8_000_000, BIGINT_MAX):
        assert run(amount=amount, ccy="USD", policy=inr_only)[1] == (R.CURRENCY_NOT_ALLOWED,)


@pytest.mark.parametrize("ccy", ["EUR", "XXX", "XTS", "GBP"])
def test_wellformed_unknown_currency_is_a_deny_not_an_error(ccy: str) -> None:
    assert run(ccy=ccy)[1] == (R.CURRENCY_NOT_SUPPORTED,)


@pytest.mark.parametrize(
    "ccy", ["inr", "Inr", "IN", "INRR", "", "IN1", FULLWIDTH_INR, " INR", None, 356]
)
def test_illformed_currency_is_refused_before_evaluation(ccy: object) -> None:
    with pytest.raises(PolicyError) as err:
        PurchaseProposal("shop-a", 1, ccy)  # type: ignore[arg-type]
    assert err.value.code is PolicyErrorCode.INVALID_PROPOSAL


# --- merchant IDs are exact lower-case slugs (§6.14); no normalisation in the domain -------


@pytest.mark.parametrize(
    "merchant",
    [
        "Shop-a",
        "SHOP-A",
        " shop-a",
        "shop-a ",
        "shop-a\n",
        "-shop",
        "shop-",
        "shop_a",
        "",
        "a" * 65,
        "shöp",
        "shop​a",
        None,
        7,
    ],
)
def test_malformed_merchant_ids_are_refused(merchant: object) -> None:
    with pytest.raises(PolicyError) as err:
        PurchaseProposal(merchant, 1, "INR")  # type: ignore[arg-type]
    assert err.value.code is PolicyErrorCode.INVALID_MERCHANT_ID
    with pytest.raises(PolicyError):
        doc(allowed=(merchant,))  # type: ignore[arg-type]


def test_merchant_match_is_exact() -> None:
    assert run(merchant="shop-ab")[1] == (R.MERCHANT_NOT_ALLOWED,)
    assert run(merchant="shop")[1] == (R.MERCHANT_NOT_ALLOWED,)
    assert run(merchant="a" * 64, policy=doc(allowed=("a" * 64,)))[0] is AUTH


# --- validity window -----------------------------------------------------------------------


def test_valid_until_edges() -> None:
    assert run(policy=doc(valid_until=NOW))[1] == (R.POLICY_EXPIRED,)
    assert run(policy=doc(valid_until=NOW + timedelta(microseconds=1)))[0] is AUTH
    assert run(policy=doc(valid_until=NOW - timedelta(microseconds=1)))[1] == (R.POLICY_EXPIRED,)
    # Same instant in another offset is still expired.
    ist = timezone(timedelta(hours=5, minutes=30))
    assert run(policy=doc(valid_until=NOW.astimezone(ist)))[1] == (R.POLICY_EXPIRED,)
    # Expired keeps the version id: the record says what was applied.
    assert run(policy=doc(valid_until=NOW))[2] == VID


def test_naive_datetimes_are_refused() -> None:
    with pytest.raises(PolicyError) as err:
        doc(valid_until=datetime(2030, 1, 1))
    assert err.value.code is PolicyErrorCode.INVALID_TIMESTAMP
    with pytest.raises(PolicyError):
        run(now=datetime(2026, 12, 18))


# --- document validation -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("build", "code"),
    [
        (lambda: doc(limits=()), PolicyErrorCode.NO_LIMITS),
        (lambda: doc(limits=(INR, limit("INR", 9, 1))), PolicyErrorCode.DUPLICATE_CURRENCY),
        (lambda: doc(allowed=()), PolicyErrorCode.NO_ALLOWED_MERCHANTS),
        (lambda: doc(allowed=("shop-a", "shop-a")), PolicyErrorCode.DUPLICATE_MERCHANT),
        (lambda: doc(blocked=("shop-x", "shop-x")), PolicyErrorCode.DUPLICATE_MERCHANT),
        (lambda: doc(blocked=("shop-a",)), PolicyErrorCode.MERCHANT_BOTH_ALLOWED_AND_BLOCKED),
        (
            lambda: doc(allowed=tuple(f"m{i}" for i in range(101))),
            PolicyErrorCode.TOO_MANY_MERCHANTS,
        ),
        (
            lambda: doc(blocked=tuple(f"x{i}" for i in range(101))),
            PolicyErrorCode.TOO_MANY_MERCHANTS,
        ),
        (lambda: limit("INR", 10, 11), PolicyErrorCode.THRESHOLD_ABOVE_MAXIMUM),
        (lambda: limit("INR", 0, 0), PolicyErrorCode.INVALID_LIMIT),
        (lambda: limit("INR", 10, 0, daily=0), PolicyErrorCode.INVALID_LIMIT),
        (
            lambda: CurrencyLimit(Money(10, "INR"), Money(1, "USD"), Money(10, "INR")),
            PolicyErrorCode.INVALID_LIMIT,
        ),
        (lambda: CurrencyLimit(10, 1, 10), PolicyErrorCode.INVALID_LIMIT),  # type: ignore[arg-type]
        (lambda: doc(limits=("INR",)), PolicyErrorCode.INVALID_LIMIT),  # type: ignore[arg-type]
    ],
)
def test_invalid_documents_are_refused(build: object, code: PolicyErrorCode) -> None:
    with pytest.raises(PolicyError) as err:
        build()  # type: ignore[operator]
    assert err.value.code is code


def test_hundred_merchants_is_accepted() -> None:
    many = tuple(f"m{i}" for i in range(100))
    assert run(merchant="m99", policy=doc(allowed=many, blocked=()))[0] is AUTH


@pytest.mark.parametrize("bad", [-1, 1.0, 2.5, True, "10", 2**63])
def test_limit_amounts_must_be_non_negative_bigint_ints(bad: object) -> None:
    with pytest.raises(MoneyError):
        Money(bad, "INR")  # type: ignore[arg-type]


def test_limit_in_unsupported_currency_is_refused() -> None:
    with pytest.raises(MoneyError) as err:
        limit("EUR", 10, 1)
    assert err.value.code is MoneyErrorCode.UNSUPPORTED_CURRENCY


@pytest.mark.parametrize("bad", [0, -1, 1.0, True, "5", 2**63, None])
def test_proposal_amount_must_be_positive_bigint_int(bad: object) -> None:
    with pytest.raises(PolicyError) as err:
        PurchaseProposal("shop-a", bad, "INR")  # type: ignore[arg-type]
    assert err.value.code is PolicyErrorCode.INVALID_PROPOSAL


@pytest.mark.parametrize("bad", [1, 0, None, "true"])
def test_agent_suspended_must_be_a_real_bool(bad: object) -> None:
    with pytest.raises(PolicyError):
        evaluate_policy(
            proposal=PurchaseProposal("shop-a", 1, "INR"),
            agent_suspended=bad,  # type: ignore[arg-type]
            policy=PolicyVersion(VID, doc()),
            now=NOW,
        )


# --- immutability --------------------------------------------------------------------------


def test_result_is_immutable() -> None:
    result = evaluate_policy(
        proposal=PurchaseProposal("shop-a", 1, "INR"),
        agent_suspended=False,
        policy=PolicyVersion(VID, doc()),
        now=NOW,
    )
    assert type(result.reason_codes) is tuple
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.decision = Decision.DENY  # type: ignore[misc]


def test_build_copies_its_inputs() -> None:
    allowed = ["shop-a"]
    blocked = ["shop-x"]
    limits = [limit("INR", 10, 5)]
    built = PolicyDocument.build(
        limits=limits, allowed_merchants=allowed, blocked_merchants=blocked
    )
    allowed.append("shop-z")
    blocked.remove("shop-x")
    limits.clear()
    version = PolicyVersion(VID, built)
    for merchant, codes in [
        ("shop-z", (R.MERCHANT_NOT_ALLOWED,)),
        ("shop-x", (R.MERCHANT_BLOCKED,)),
    ]:
        assert run(merchant=merchant, amount=1, policy=built)[1] == codes
    assert version.document.limit_for("INR") is not None
    assert isinstance(built.allowed_merchants, frozenset)
    assert isinstance(built.limits, tuple)


@pytest.mark.xfail(
    strict=True,
    reason="M2-05-QA-1: PolicyDocument(...) keeps caller-owned mutable list/set; the evaluated "
    "policy changes after validation and limits diverge from the cached _by_currency",
)
def test_direct_construction_cannot_keep_mutable_collections() -> None:
    allowed = {"shop-a"}
    limits = [limit("INR", 10, 5)]
    try:
        built = PolicyDocument(
            limits=limits,  # type: ignore[arg-type]
            allowed_merchants=allowed,  # type: ignore[arg-type]
            blocked_merchants=frozenset(),
            valid_until=None,
        )
    except (PolicyError, TypeError):
        return  # refusing mutable inputs is an acceptable fix
    allowed.add("shop-evil")  # never validated
    limits.clear()
    assert run(merchant="shop-evil", policy=built)[1] == (R.MERCHANT_NOT_ALLOWED,)
    assert built.limits


@pytest.mark.xfail(
    strict=True,
    reason="M2-05-QA-2: build(allowed_merchants='abc') is split into one-letter merchants "
    "instead of being refused as a non-list",
)
def test_build_refuses_a_bare_string_as_merchant_list() -> None:
    with pytest.raises(PolicyError):
        doc(allowed="abc")  # type: ignore[arg-type]


# --- property: oracle from the §13.3 table, determinism, hard => DENY ----------------------


def oracle(
    suspended: bool, document: PolicyDocument | None, merchant: str, amount: int, ccy: str
) -> tuple[Decision, tuple[ReasonCode, ...]]:
    codes: list[ReasonCode] = []
    if suspended:
        codes.append(R.AGENT_SUSPENDED)
    usable = None
    if document is None:
        codes.append(R.POLICY_NOT_CONFIGURED)
    elif document.valid_until is not None and document.valid_until <= NOW:
        codes.append(R.POLICY_EXPIRED)
    else:
        usable = document
    lim = None
    if ccy not in {"INR", "USD"}:
        codes.append(R.CURRENCY_NOT_SUPPORTED)
    elif usable is not None:
        lim = {x.currency: x for x in usable.limits}.get(ccy)
        if lim is None:
            codes.append(R.CURRENCY_NOT_ALLOWED)
    if usable is not None:
        if merchant in usable.blocked_merchants:
            codes.append(R.MERCHANT_BLOCKED)
        elif merchant not in usable.allowed_merchants:
            codes.append(R.MERCHANT_NOT_ALLOWED)
        if lim is not None and amount > lim.per_transaction_max.amount_minor:
            codes.append(R.AMOUNT_EXCEEDS_TRANSACTION_MAX)
    if codes:
        return DENY, tuple(codes)
    assert lim is not None
    if amount > lim.approval_threshold.amount_minor:
        return APPROVAL, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,)
    return AUTH, (R.WITHIN_POLICY,)


@st.composite
def limits_st(draw: st.DrawFn) -> tuple[CurrencyLimit, ...]:
    currencies = draw(st.sampled_from([("INR",), ("USD",), ("INR", "USD"), ("USD", "INR")]))
    out = []
    for ccy in currencies:
        mx = draw(st.integers(1, 1_000))
        out.append(limit(ccy, mx, draw(st.integers(0, mx)), draw(st.integers(1, 10_000))))
    return tuple(out)


@st.composite
def document_st(draw: st.DrawFn) -> PolicyDocument | None:
    if draw(st.booleans()) and draw(st.booleans()):
        return None
    allowed = draw(st.sets(st.sampled_from(["m-a", "m-b", "m-c"]), min_size=1))
    blocked = draw(st.sets(st.sampled_from(["m-x", "m-y"])))
    until = draw(st.sampled_from([None, NOW, NOW + timedelta(seconds=1), NOW - timedelta(days=1)]))
    return doc(draw(limits_st()), tuple(allowed), tuple(blocked), until)


@settings(max_examples=400, deadline=None)
@given(
    suspended=st.booleans(),
    document=document_st(),
    merchant=st.sampled_from(["m-a", "m-b", "m-c", "m-x", "m-y", "m-z"]),
    amount=st.one_of(st.integers(1, 1_200), st.just(BIGINT_MAX)),
    ccy=st.sampled_from(["INR", "USD", "EUR"]),
)
def test_property_matches_spec_oracle(
    suspended: bool, document: PolicyDocument | None, merchant: str, amount: int, ccy: str
) -> None:
    version = None if document is None else PolicyVersion(VID, document)
    proposal = PurchaseProposal(merchant, amount, ccy)
    first = evaluate_policy(proposal=proposal, agent_suspended=suspended, policy=version, now=NOW)
    second = evaluate_policy(proposal=proposal, agent_suspended=suspended, policy=version, now=NOW)
    assert first == second
    assert (first.decision, first.reason_codes) == oracle(
        suspended, document, merchant, amount, ccy
    )
    hard = [c for c in first.reason_codes if c in HARD_REASON_CODES]
    assert (first.decision is DENY) == bool(hard)
    if hard:
        assert first.reason_codes == tuple(hard)
        assert hard == sorted(hard, key=CATALOGUE_ORDER.index)
        assert len(set(hard)) == len(hard)
    else:
        assert len(first.reason_codes) == 1


def test_hard_reason_set_matches_catalogue() -> None:
    assert frozenset(CATALOGUE_ORDER) == HARD_REASON_CODES
    assert [c for c in ReasonCode if c in HARD_REASON_CODES] == CATALOGUE_ORDER


# --- M2-03-QA-1 fix ------------------------------------------------------------------------


@pytest.mark.parametrize("value", [Money(5, "INR"), PurchaseAmount(5, "USD")])
def test_money_reinit_raises_and_value_survives(value: Money) -> None:
    bucket = {value: "x"}
    with pytest.raises(AttributeError):
        type(value).__init__(value, 9, "INR")
    with pytest.raises(AttributeError):
        Money.__init__(value, 0, "USD")
    assert (value.amount_minor, bucket[value]) == (5, "x")
    for clone in (
        copy.copy(value),
        copy.deepcopy(value),
        pickle.loads(pickle.dumps(value)),  # noqa: S301 - self-produced bytes
    ):
        assert clone == value
        assert type(clone) is type(value)
        assert clone is not value
