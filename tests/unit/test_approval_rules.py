"""Approve/deny decision table A2-A14, deny, and note rules (DATA_MODEL §18.7, API_SPEC §16).

``approve`` below runs the pure part of DATA_MODEL §18.8 step 6 as M4-04b will: evaluate with the
agent's current status and the current version, compute B' only when there is no hard code,
then decide.
"""

from __future__ import annotations

import itertools
import unicodedata
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.approvals import (
    MAX_REVALIDATION_REASON_CODES,
    ApprovalDecision,
    RequestCheck,
    ReservationAction,
    Revalidation,
    check_request,
    decide_approval,
    decide_denial,
)
from agentpay.domain.approval import (
    NOTE_MAX_LENGTH,
    ApprovalAction,
    ApprovalOutcome,
    InvalidNoteError,
    validate_note,
)
from agentpay.domain.money import Money
from agentpay.domain.purchase import HARD_REASON_CODES, Decision, PurchaseStatus, ReasonCode
from agentpay.policy.document import CurrencyLimit, PolicyDocument, PolicyVersion
from agentpay.policy.evaluation import PolicyEvaluation, PurchaseProposal, evaluate_policy
from agentpay.spending import still_fits

R = ReasonCode
S = PurchaseStatus
APPROVED = ApprovalOutcome.APPROVED
DENIED = ApprovalOutcome.DENIED
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
EXPIRES = NOW + timedelta(hours=1)
VERSION_ID = UUID("00000000-0000-4000-8000-0000000000a1")

AMOUNT = 50_000
MAX = 100_000
THRESHOLD = 40_000
DAILY = 500_000
# The bucket of the pending request: its own 50_000 hold plus 100_000 of others, 200_000 spent.
RESERVED = AMOUNT + 100_000
COMMITTED = 200_000
USED = RESERVED + COMMITTED


def limit(
    *, max_minor: int = MAX, threshold: int = THRESHOLD, daily: int = DAILY, ccy: str = "INR"
) -> CurrencyLimit:
    return CurrencyLimit(Money(max_minor, ccy), Money(threshold, ccy), Money(daily, ccy))


def current_version(
    *,
    limits: tuple[CurrencyLimit, ...] | None = None,
    allowed: tuple[str, ...] = ("shop-a",),
    blocked: tuple[str, ...] = ("shop-x",),
    valid_until: datetime | None = None,
) -> PolicyVersion:
    document = PolicyDocument.build(
        limits=limits if limits is not None else (limit(),),
        allowed_merchants=allowed,
        blocked_merchants=blocked,
        valid_until=valid_until,
    )
    return PolicyVersion(version_id=VERSION_ID, document=document)


_UNCHANGED = current_version()


def approve(
    *,
    policy: PolicyVersion | None = _UNCHANGED,
    suspended: bool = False,
    revoked: bool = False,
    merchant: str = "shop-a",
    amount: int = AMOUNT,
    currency: str = "INR",
    reserved: int = RESERVED,
    committed: int = COMMITTED,
    now: datetime = NOW,
) -> ApprovalDecision:
    evaluation = evaluate_policy(
        proposal=PurchaseProposal(merchant_id=merchant, amount_minor=amount, currency=currency),
        agent_suspended=suspended,
        agent_revoked=revoked,
        policy=policy,
        now=now,
    )
    budget_fits: bool | None = None
    if evaluation.decision is not Decision.DENY:
        assert policy is not None
        daily = policy.document.limit_for(currency)
        assert daily is not None
        budget_fits = still_fits(
            reserved=Money(reserved, currency),
            committed=Money(committed, currency),
            limit=daily.daily_limit,
        )
    return decide_approval(evaluation, budget_fits)


def assert_denied(decision: ApprovalDecision, codes: tuple[ReasonCode, ...]) -> None:
    assert decision.action is ApprovalAction.APPROVE
    assert decision.outcome is DENIED
    assert decision.request_status is S.DENIED
    assert decision.reservation_action is ReservationAction.RELEASE
    assert decision.revalidation is not None
    assert decision.revalidation.decision is Decision.DENY
    assert decision.revalidation.reason_codes == codes


# --- A2, A3: the locked request row -----------------------------------------------------------


@pytest.mark.parametrize("status", [s for s in S if s is not S.PENDING_APPROVAL])
@pytest.mark.parametrize("expires_at", [None, NOW - timedelta(days=1), EXPIRES])
def test_a2_any_status_but_pending_is_not_pending(
    status: PurchaseStatus, expires_at: datetime | None
) -> None:
    # Includes requests created AUTHORIZE (APPROVED) or DENY (DENIED, no deadline), and a
    # not-pending row past its deadline: A2 is checked before A3.
    assert check_request(status=status, expires_at=expires_at, now=NOW) is RequestCheck.NOT_PENDING


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        (EXPIRES - timedelta(microseconds=1), RequestCheck.ACTIONABLE),
        (EXPIRES, RequestCheck.PAST_DEADLINE),
        (EXPIRES + timedelta(microseconds=1), RequestCheck.PAST_DEADLINE),
        (EXPIRES + timedelta(days=30), RequestCheck.PAST_DEADLINE),
    ],
)
def test_a3_pending_is_expired_at_its_deadline(now: datetime, expected: RequestCheck) -> None:
    assert check_request(status=S.PENDING_APPROVAL, expires_at=EXPIRES, now=now) is expected


def test_a3_backfilled_pre_m4_row_with_deadline_at_creation_is_past() -> None:
    created = NOW - timedelta(days=3)
    assert (
        check_request(status=S.PENDING_APPROVAL, expires_at=created, now=NOW)
        is RequestCheck.PAST_DEADLINE
    )


def test_pending_without_deadline_fails_closed() -> None:
    with pytest.raises(ValueError):
        check_request(status=S.PENDING_APPROVAL, expires_at=None, now=NOW)


def test_check_request_refuses_naive_now_and_raw_strings() -> None:
    with pytest.raises(ValueError):
        check_request(status=S.PENDING_APPROVAL, expires_at=EXPIRES, now=datetime(2026, 12, 18))
    with pytest.raises(TypeError):
        check_request(
            status="PENDING_APPROVAL",  # type: ignore[arg-type]
            expires_at=EXPIRES,
            now=NOW,
        )


# --- A5-A11: hard codes, never approved -----------------------------------------------------


def test_a5_revoked_agent_denies_and_releases() -> None:
    decision = approve(revoked=True)
    assert_denied(decision, (R.AGENT_REVOKED,))
    assert decision.revalidation is not None
    assert decision.revalidation.policy_version_id == VERSION_ID


def test_a5_revoked_agent_reports_every_other_hard_code() -> None:
    policy = current_version(limits=(limit(max_minor=AMOUNT - 1),))
    assert_denied(
        approve(revoked=True, merchant="shop-x", policy=policy),
        (R.AGENT_REVOKED, R.MERCHANT_BLOCKED, R.AMOUNT_EXCEEDS_TRANSACTION_MAX),
    )


def test_a6_suspended_agent_denies_and_releases() -> None:
    assert_denied(approve(suspended=True), (R.AGENT_SUSPENDED,))
    assert_denied(
        approve(suspended=True, merchant="shop-b"), (R.AGENT_SUSPENDED, R.MERCHANT_NOT_ALLOWED)
    )


def test_a7_no_policy_denies_with_null_version() -> None:
    decision = approve(policy=None)
    assert_denied(decision, (R.POLICY_NOT_CONFIGURED,))
    assert decision.revalidation is not None
    assert decision.revalidation.policy_version_id is None
    assert_denied(approve(policy=None, revoked=True), (R.AGENT_REVOKED, R.POLICY_NOT_CONFIGURED))


@pytest.mark.parametrize(
    ("valid_until", "expired"),
    [(NOW + timedelta(microseconds=1), False), (NOW, True), (NOW - timedelta(days=1), True)],
)
def test_a8_policy_expired_at_valid_until(valid_until: datetime, expired: bool) -> None:
    decision = approve(policy=current_version(valid_until=valid_until))
    if expired:
        assert_denied(decision, (R.POLICY_EXPIRED,))
    else:
        assert decision.outcome is APPROVED


def test_a9_currency_removed_from_limits() -> None:
    usd_only = current_version(limits=(limit(ccy="USD"),))
    assert_denied(approve(policy=usd_only), (R.CURRENCY_NOT_ALLOWED,))
    assert_denied(
        approve(policy=usd_only, merchant="shop-x"), (R.CURRENCY_NOT_ALLOWED, R.MERCHANT_BLOCKED)
    )


def test_a9_currency_no_longer_supported() -> None:
    # A stored request in a currency the platform dropped (a code change): not supported,
    # and the dependent checks (allowed currency, amount) are skipped.
    assert_denied(approve(currency="EUR"), (R.CURRENCY_NOT_SUPPORTED,))


@pytest.mark.parametrize(
    ("allowed", "blocked", "code"),
    [
        (("shop-b",), ("shop-a",), R.MERCHANT_BLOCKED),
        (("shop-b",), (), R.MERCHANT_NOT_ALLOWED),
    ],
)
def test_a10_merchant_blocked_or_removed(
    allowed: tuple[str, ...], blocked: tuple[str, ...], code: ReasonCode
) -> None:
    policy = current_version(allowed=allowed, blocked=blocked)
    assert_denied(approve(policy=policy), (code,))


@pytest.mark.parametrize(
    ("max_minor", "denied"), [(AMOUNT - 1, True), (AMOUNT, False), (AMOUNT + 1, False)]
)
def test_a11_transaction_max_lowered_below_amount(max_minor: int, denied: bool) -> None:
    policy = current_version(limits=(limit(max_minor=max_minor, threshold=0),))
    decision = approve(policy=policy)
    if denied:
        assert_denied(decision, (R.AMOUNT_EXCEEDS_TRANSACTION_MAX,))
    else:
        assert decision.outcome is APPROVED


def test_hard_code_with_exhausted_budget_reports_only_hard_codes() -> None:
    # B' is not consulted when there is a hard code: DAILY_LIMIT_EXCEEDED never joins them.
    tight = current_version(limits=(limit(daily=1),), allowed=("shop-b",), blocked=("shop-a",))
    assert_denied(approve(policy=tight), (R.MERCHANT_BLOCKED,))


# --- A12: B' ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("daily", "outcome"), [(USED - 1, DENIED), (USED, APPROVED), (USED + 1, APPROVED)]
)
def test_a12_budget_recheck_boundary_with_hold_already_counted(
    daily: int, outcome: ApprovalOutcome
) -> None:
    decision = approve(policy=current_version(limits=(limit(daily=daily),)))
    assert decision.outcome is outcome
    if outcome is DENIED:
        assert_denied(decision, (R.DAILY_LIMIT_EXCEEDED,))
        assert decision.revalidation is not None
        assert decision.revalidation.policy_version_id == VERSION_ID


def test_a12_does_not_count_the_pending_amount_twice() -> None:
    # Limit == committed + reserved: adding the amount again would wrongly deny.
    assert USED + AMOUNT > USED
    assert approve(policy=current_version(limits=(limit(daily=USED),))).outcome is APPROVED


def test_a12_applies_to_an_authorize_revalidation_too() -> None:
    policy = current_version(limits=(limit(threshold=MAX, daily=USED - 1),))
    assert_denied(approve(policy=policy), (R.DAILY_LIMIT_EXCEEDED,))


# --- A13, A14: approved ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("threshold", "decision"),
    [
        (AMOUNT - 1, Decision.REQUIRE_HUMAN_APPROVAL),
        (AMOUNT, Decision.AUTHORIZE),
        (AMOUNT + 1, Decision.AUTHORIZE),
    ],
)
def test_a13_a14_threshold_boundary_both_approve(threshold: int, decision: Decision) -> None:
    result = approve(policy=current_version(limits=(limit(threshold=threshold),)))
    assert result.action is ApprovalAction.APPROVE
    assert result.outcome is APPROVED
    assert result.request_status is S.APPROVED
    assert result.reservation_action is ReservationAction.KEEP
    expected_code = (
        R.AMOUNT_ABOVE_APPROVAL_THRESHOLD
        if decision is Decision.REQUIRE_HUMAN_APPROVAL
        else R.WITHIN_POLICY
    )
    assert result.revalidation == Revalidation(decision, (expected_code,), VERSION_ID)


def test_a13_unchanged_policy_approves_with_require_human_approval() -> None:
    result = approve()
    assert result.outcome is APPROVED
    assert result.revalidation == Revalidation(
        Decision.REQUIRE_HUMAN_APPROVAL, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,), VERSION_ID
    )


# --- every hard code, alone and combined -----------------------------------------------------

_HARD_IN_ORDER = [code for code in ReasonCode if code in HARD_REASON_CODES]


def _valid_hard_sets() -> list[tuple[ReasonCode, ...]]:
    """Every non-empty subset in catalogue order with at most one agent code."""
    subsets = []
    for size in range(1, len(_HARD_IN_ORDER) + 1):
        for combo in itertools.combinations(_HARD_IN_ORDER, size):
            if {R.AGENT_SUSPENDED, R.AGENT_REVOKED} <= set(combo):
                continue
            subsets.append(combo)
    return subsets


HARD_SETS = _valid_hard_sets()


def test_hard_set_enumeration_covers_each_code_alone() -> None:
    assert {combo[0] for combo in HARD_SETS if len(combo) == 1} == HARD_REASON_CODES
    assert max(len(combo) for combo in HARD_SETS) <= MAX_REVALIDATION_REASON_CODES


@pytest.mark.parametrize("budget_fits", [True, False, None])
def test_every_hard_code_alone_and_combined_is_denied(budget_fits: bool | None) -> None:
    for codes in HARD_SETS:
        version_id = None if R.POLICY_NOT_CONFIGURED in codes else VERSION_ID
        evaluation = PolicyEvaluation(Decision.DENY, codes, version_id)
        decision = decide_approval(evaluation, budget_fits)
        assert_denied(decision, codes)
        assert decision.revalidation is not None
        assert decision.revalidation.policy_version_id == version_id


# --- properties over the whole pipeline ------------------------------------------------------

_merchants = st.sampled_from(["shop-a", "shop-b", "shop-x"])
_currencies = st.sampled_from(["INR", "USD", "EUR"])
_agent = st.sampled_from([(False, False), (True, False), (False, True)])
_counter = st.integers(min_value=0, max_value=4 * DAILY)


@st.composite
def _policies(draw: st.DrawFn) -> PolicyVersion | None:
    if draw(st.integers(0, 9)) == 0:
        return None
    max_minor = draw(st.integers(1, 2 * MAX))
    threshold = draw(st.integers(0, max_minor))
    daily = draw(st.integers(1, 4 * DAILY))
    currencies = draw(st.sampled_from([("INR",), ("USD",), ("INR", "USD")]))
    limits = tuple(
        limit(max_minor=max_minor, threshold=threshold, daily=daily, ccy=c) for c in currencies
    )
    allowed = draw(st.sampled_from([("shop-a",), ("shop-a", "shop-b"), ("shop-b",)]))
    blocked = draw(st.sampled_from([(), ("shop-x",), ("shop-a",)]))
    return current_version(
        limits=limits,
        allowed=allowed,
        # A document may not both allow and block one merchant.
        blocked=tuple(m for m in blocked if m not in allowed),
        valid_until=draw(st.sampled_from([None, NOW, NOW + timedelta(seconds=1)])),
    )


@given(
    _policies(),
    _agent,
    _merchants,
    st.integers(1, 2 * MAX),
    _currencies,
    _counter,
    _counter,
)
def test_property_outcome_matches_table(
    policy: PolicyVersion | None,
    agent: tuple[bool, bool],
    merchant: str,
    amount: int,
    currency: str,
    reserved: int,
    committed: int,
) -> None:
    suspended, revoked = agent
    decision = approve(
        policy=policy,
        suspended=suspended,
        revoked=revoked,
        merchant=merchant,
        amount=amount,
        currency=currency,
        reserved=reserved,
        committed=committed,
    )
    evaluation = evaluate_policy(
        proposal=PurchaseProposal(merchant, amount, currency),
        agent_suspended=suspended,
        agent_revoked=revoked,
        policy=policy,
        now=NOW,
    )
    revalidation = decision.revalidation
    assert revalidation is not None
    assert decision.action is ApprovalAction.APPROVE
    assert 1 <= len(revalidation.reason_codes) <= MAX_REVALIDATION_REASON_CODES
    hard = [c for c in evaluation.reason_codes if c in HARD_REASON_CODES]
    if hard:
        # A5-A11: never approved, every hard code kept, no budget code.
        assert decision.outcome is DENIED
        assert revalidation.reason_codes == tuple(hard)
        assert R.DAILY_LIMIT_EXCEEDED not in revalidation.reason_codes
    else:
        assert policy is not None
        daily_limit = policy.document.limit_for(currency)
        assert daily_limit is not None
        fits = committed + reserved <= daily_limit.daily_limit.amount_minor
        if fits:
            # A13/A14.
            assert decision.outcome is APPROVED
            assert revalidation == Revalidation.of(evaluation)
        else:
            # A12.
            assert decision.outcome is DENIED
            assert revalidation.reason_codes == (R.DAILY_LIMIT_EXCEEDED,)
    assert (decision.outcome is DENIED) is (revalidation.decision is Decision.DENY)
    assert (decision.reservation_action is ReservationAction.RELEASE) is (
        decision.outcome is DENIED
    )


# --- input contract --------------------------------------------------------------------------

_REQUIRE = PolicyEvaluation(
    Decision.REQUIRE_HUMAN_APPROVAL, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,), VERSION_ID
)


def test_budget_fit_is_required_without_a_hard_code() -> None:
    with pytest.raises(ValueError):
        decide_approval(_REQUIRE, None)


@pytest.mark.parametrize("bad", [1, 0, "yes"])
def test_budget_fit_must_be_bool_or_none(bad: object) -> None:
    with pytest.raises(TypeError):
        decide_approval(_REQUIRE, bad)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "evaluation",
    [
        # The evaluator never yields DAILY_LIMIT_EXCEEDED; B' is its only source.
        PolicyEvaluation(Decision.DENY, (R.DAILY_LIMIT_EXCEEDED,), VERSION_ID),
        PolicyEvaluation(Decision.DENY, (R.MERCHANT_BLOCKED, R.DAILY_LIMIT_EXCEEDED), VERSION_ID),
        # A DENY with a non-hard code, or no code.
        PolicyEvaluation(Decision.DENY, (R.WITHIN_POLICY,), VERSION_ID),
        PolicyEvaluation(Decision.DENY, (), VERSION_ID),
        # Wrong code for a non-DENY decision.
        PolicyEvaluation(Decision.AUTHORIZE, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,), VERSION_ID),
        PolicyEvaluation(Decision.REQUIRE_HUMAN_APPROVAL, (R.WITHIN_POLICY,), VERSION_ID),
        # Version presence must match POLICY_NOT_CONFIGURED.
        PolicyEvaluation(Decision.AUTHORIZE, (R.WITHIN_POLICY,), None),
        PolicyEvaluation(Decision.DENY, (R.POLICY_NOT_CONFIGURED,), VERSION_ID),
        # Duplicates and catalogue order.
        PolicyEvaluation(Decision.DENY, (R.MERCHANT_BLOCKED, R.MERCHANT_BLOCKED), VERSION_ID),
        PolicyEvaluation(Decision.DENY, (R.MERCHANT_BLOCKED, R.AGENT_REVOKED), VERSION_ID),
    ],
)
@pytest.mark.parametrize("budget_fits", [True, False, None])
def test_malformed_evaluation_fails_closed(
    evaluation: PolicyEvaluation, budget_fits: bool | None
) -> None:
    with pytest.raises(ValueError):
        decide_approval(evaluation, budget_fits)


def test_more_than_nine_codes_refused() -> None:
    with pytest.raises(ValueError):
        Revalidation(Decision.DENY, (*_HARD_IN_ORDER, R.DAILY_LIMIT_EXCEEDED), None)


@pytest.mark.parametrize(
    ("action", "outcome", "revalidation"),
    [
        (ApprovalAction.DENY, APPROVED, None),
        (ApprovalAction.DENY, DENIED, Revalidation.of(_REQUIRE)),
        (ApprovalAction.APPROVE, APPROVED, None),
        (ApprovalAction.APPROVE, DENIED, None),
        (ApprovalAction.APPROVE, DENIED, Revalidation.of(_REQUIRE)),
        (
            ApprovalAction.APPROVE,
            APPROVED,
            Revalidation(Decision.DENY, (R.MERCHANT_BLOCKED,), VERSION_ID),
        ),
        (
            ApprovalAction.APPROVE,
            APPROVED,
            Revalidation(Decision.DENY, (R.DAILY_LIMIT_EXCEEDED,), VERSION_ID),
        ),
    ],
)
def test_approval_decision_refuses_what_the_approvals_checks_refuse(
    action: ApprovalAction, outcome: ApprovalOutcome, revalidation: Revalidation | None
) -> None:
    with pytest.raises(ValueError):
        ApprovalDecision(action, outcome, revalidation)


# --- deny ------------------------------------------------------------------------------------


def test_deny_always_denies_releases_and_carries_no_revalidation() -> None:
    decision = decide_denial()
    assert decision == ApprovalDecision(ApprovalAction.DENY, DENIED, None)
    assert decision.request_status is S.DENIED
    assert decision.reservation_action is ReservationAction.RELEASE


def test_outcomes_map_to_request_statuses() -> None:
    assert {o.request_status for o in ApprovalOutcome} == {S.APPROVED, S.DENIED}
    assert {a.value for a in ApprovalAction} == {"APPROVE", "DENY"}
    assert {o.value for o in ApprovalOutcome} == {"APPROVED", "DENIED"}


# --- note (API_SPEC §16.3, ADR-104) ----------------------------------------------------------


@pytest.mark.parametrize(
    ("note", "stored"),
    [
        (None, None),
        ("x", "x"),
        ("Looks fine \u2014 within Q4 budget", "Looks fine \u2014 within Q4 budget"),
        ("cafe\u0301", "caf\u00e9"),
        ("a" * NOTE_MAX_LENGTH, "a" * NOTE_MAX_LENGTH),
        # 500 decomposed characters are 1000 code points before NFC and 500 after.
        ("e\u0301" * NOTE_MAX_LENGTH, "\u00e9" * NOTE_MAX_LENGTH),
        ("inner  spaces are not edges", "inner  spaces are not edges"),
        ("agp without underscore", "agp without underscore"),
        # Neighbours of the refused U+2028-U+2029 and U+FFF9-U+FFFB ranges are not controls.
        ("a\u2027b", "a\u2027b"),
        ("a\u202fb", "a\u202fb"),
        ("a\ufff8b", "a\ufff8b"),
        ("a\ufffcb", "a\ufffcb"),
        ("a\u00a0b", "a\u00a0b"),
    ],
)
def test_valid_notes(note: str | None, stored: str | None) -> None:
    assert validate_note(note) == stored


@pytest.mark.parametrize(
    "note",
    [
        "",
        "a" * (NOTE_MAX_LENGTH + 1),
        "line one\nline two",
        "tab\tinside",
        "nul\x00",
        "del\x7f",
        "c1\x85",
        " leading",
        "trailing ",
        "\u00a0nbsp",
        "zwsp\u200b",
        "\ufeffbom",
        "\u2028",
        # Invisible line/format controls, refused anywhere as a defensive choice (M5-00a).
        "line\u2028separator",
        "paragraph\u2029separator",
        "anchor\ufff9annotation",
        "separator\ufffaannotation",
        "terminator\ufffbannotation",
        "has agp_ inside",
        "AGP_UPPER",
        "ag\u00adp_soft-hyphen",
        "\uff41\uff47\uff50\uff3f full-width",
        "lone \ud800 surrogate",
    ],
)
def test_invalid_notes_refused_without_echo(note: str) -> None:
    with pytest.raises(InvalidNoteError) as exc:
        validate_note(note)
    if len(note) > 3:
        assert note not in str(exc.value)
        assert note not in exc.value.detail


def test_control_rule_refuses_exactly_cc_and_the_invisible_controls() -> None:
    # Every code point, inside a note: refused as a control exactly when it is Unicode Cc or
    # one of the five invisible line/format controls refused defensively (M5-00a).
    extras = {0x2028, 0x2029, 0xFFF9, 0xFFFA, 0xFFFB}
    refused = set()
    for code_point in range(0x110000):
        char = chr(code_point)
        if unicodedata.category(char) == "Cs":
            continue
        try:
            validate_note(f"a{char}b")
        except InvalidNoteError as exc:
            if exc.detail == "Must not contain control characters.":
                refused.add(code_point)
    expected = {cp for cp in range(0x110000) if unicodedata.category(chr(cp)) == "Cc"} | extras
    assert refused == expected


@pytest.mark.parametrize("bad", [1, b"bytes", ["x"]])
def test_note_must_be_a_string(bad: object) -> None:
    with pytest.raises(InvalidNoteError):
        validate_note(bad)  # type: ignore[arg-type]


@given(st.text(st.characters(codec="utf-8"), max_size=600))  # utf-8: no surrogates
def test_validated_note_is_stored_form(note: str) -> None:
    try:
        stored = validate_note(note)
    except InvalidNoteError:
        return
    assert stored is not None
    assert 1 <= len(stored) <= NOTE_MAX_LENGTH
    assert validate_note(stored) == stored
    assert "agp_" not in stored.casefold()
