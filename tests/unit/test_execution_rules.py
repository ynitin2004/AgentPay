"""Execution rules: state machine, sub-states, answer classification, decide_attempt, backoff.

DATA_MODEL §19.3 (``execution_attempts`` CHECKs), §19.4 (execution trigger), §19.8, §19.10.1;
ADR-052, ADR-125, ADR-130, ADR-135.
"""

from __future__ import annotations

import itertools
import json
import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.domain.execution import (
    DEFINITIVE_ERROR_CODES,
    INITIAL_STATUS,
    MAX_ATTEMPT_COUNT,
    TERMINAL_STATUSES,
    AttemptErrorCode,
    ExecutionStatus,
    FailureCode,
    PendingPhase,
    can_transition,
    is_due,
    is_legal_update,
    pending_phase,
)
from agentpay.execution.backoff import RetryPolicy, retry_delay
from agentpay.execution.outcome import (
    Answer,
    AnswerKind,
    Reconcile,
    Retry,
    SentExecution,
    Settle,
    TransportFailure,
    classify_response,
    classify_transport_failure,
    decide_attempt,
)

E = ExecutionStatus
C = AttemptErrorCode
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
US = timedelta(microseconds=1)
POLICY = RetryPolicy(base_seconds=1.0, max_seconds=60.0)


def seeded(seed: int) -> random.Random:
    # Reproducible jitter for tests; the worker passes random.SystemRandom().
    return random.Random(seed)  # noqa: S311  # nosec B311


# --- state machine (trigger forbid_execution_reopen) ----------------------------------------


def test_status_and_code_vocabularies_match_the_checks() -> None:
    assert {s.value for s in E} == {"PENDING", "SUCCEEDED", "FAILED", "RECONCILIATION_REQUIRED"}
    assert {c.value for c in FailureCode} == {"MERCHANT_DECLINED", "MERCHANT_UNAVAILABLE"}
    # execution_attempts_last_error_code_valid (ADR-135 adds CONNECT_FAILED, AUTH_REJECTED).
    assert {c.value for c in C} == {
        "TEMPORARILY_UNAVAILABLE",
        "CONNECT_FAILED",
        "TIMEOUT",
        "CONNECTION_ERROR",
        "UNPARSEABLE_RESPONSE",
        "AUTH_REJECTED",
        "UNEXPECTED_STATUS",
        "LEASE_EXPIRED",
    }
    assert {C.TEMPORARILY_UNAVAILABLE, C.CONNECT_FAILED} == DEFINITIVE_ERROR_CODES
    assert MAX_ATTEMPT_COUNT == 20


def test_born_pending_and_m5_terminal_set_includes_reconciliation() -> None:
    assert INITIAL_STATUS is E.PENDING
    assert {E.SUCCEEDED, E.FAILED, E.RECONCILIATION_REQUIRED} == TERMINAL_STATUSES


@pytest.mark.parametrize(("source", "target"), list(itertools.product(E, E)))
def test_status_moves(source: ExecutionStatus, target: ExecutionStatus) -> None:
    assert can_transition(source, target) is (source is E.PENDING and target is not E.PENDING)


@pytest.mark.parametrize("source", sorted(TERMINAL_STATUSES))
def test_terminal_execution_refuses_every_update(source: ExecutionStatus) -> None:
    for target, (n, m), (u, v) in itertools.product(
        E, [(1, 1), (1, 2)], [(False, False), (True, True)]
    ):
        assert not is_legal_update(
            source,
            target,
            old_attempt_count=n,
            new_attempt_count=m,
            old_uncertain=u,
            new_uncertain=v,
        )


@given(
    target=st.sampled_from(list(E)),
    old=st.integers(0, 20),
    new=st.integers(0, 20),
    old_u=st.booleans(),
    new_u=st.booleans(),
)
def test_pending_update_rule_equals_the_trigger(
    target: ExecutionStatus, old: int, new: int, old_u: bool, new_u: bool
) -> None:
    expected = new in (old, old + 1) and not (old_u and not new_u)
    assert (
        is_legal_update(
            E.PENDING,
            target,
            old_attempt_count=old,
            new_attempt_count=new,
            old_uncertain=old_u,
            new_uncertain=new_u,
        )
        is expected
    )


# --- sub-states (§19.8) ---------------------------------------------------------------------


def test_pending_phases() -> None:
    assert pending_phase(0, None, NOW) is PendingPhase.AWAITING_FIRST_DISPATCH
    assert pending_phase(1, NOW + US, NOW) is PendingPhase.IN_FLIGHT
    assert pending_phase(1, NOW, NOW) is PendingPhase.LEASE_EXPIRED
    assert pending_phase(1, NOW - US, NOW) is PendingPhase.LEASE_EXPIRED
    assert pending_phase(3, None, NOW) is PendingPhase.RETRY_SCHEDULED


def test_pending_phase_refuses_shapes_the_checks_refuse() -> None:
    with pytest.raises(ValueError):
        pending_phase(0, NOW, NOW)  # execution_attempts_lease_shape: lease needs a dispatch
    with pytest.raises(ValueError):
        pending_phase(-1, None, NOW)
    with pytest.raises(ValueError):
        pending_phase(1, datetime(2026, 12, 24), NOW)


@pytest.mark.parametrize(("offset", "due"), [(-US, True), (timedelta(0), True), (US, False)])
def test_due_at_the_instant(offset: timedelta, due: bool) -> None:
    assert is_due(NOW + offset, NOW) is due


# --- classification (§19.10.1) --------------------------------------------------------------

EXECUTION_ID = uuid.UUID("01941330-9e2f-7d4a-b6c1-0a5d3e8f7b62")
SENT = SentExecution(EXECUTION_ID, "merchant-flipkart-demo", 6499900, "INR")
REFERENCE = "sim_01941330-a1b2-7c3d-8e4f-5a6b7c8d9e0f"


def success_body(**changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "execution_id": str(EXECUTION_ID),
        "outcome": "SUCCEEDED",
        "simulator_reference": REFERENCE,
        "decline_code": None,
        "merchant_id": "merchant-flipkart-demo",
        "amount_minor": 6499900,
        "currency": "INR",
        "recorded_at": "2026-12-18T10:21:03.000000Z",
        "replayed": False,
    }
    body.update(changes)
    return body


def decline_body(**changes: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "outcome": "DECLINED",
        "simulator_reference": None,
        "decline_code": "SIMULATED_DECLINE",
        **changes,
    }
    return success_body(**values)


def classify(status: int, body: object, retry_after: str | None = None) -> Answer:
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return classify_response(status, raw, retry_after=retry_after, sent=SENT)


def test_success_is_definitive_with_reference_and_recorded_at() -> None:
    answer = classify(200, success_body())
    assert answer.kind is AnswerKind.SUCCEEDED
    assert answer.simulator_reference == REFERENCE
    assert answer.recorded_at == datetime(2026, 12, 18, 10, 21, 3, tzinfo=UTC)
    assert answer.error_code is None
    assert answer.is_definitive and not answer.is_ambiguous


@pytest.mark.parametrize("replayed", [False, True])
def test_replayed_success_is_still_success(replayed: bool) -> None:
    assert classify(200, success_body(replayed=replayed)).kind is AnswerKind.SUCCEEDED


def test_decline_is_definitive() -> None:
    answer = classify(200, decline_body())
    assert answer.kind is AnswerKind.DECLINED
    assert answer.is_definitive and not answer.is_ambiguous


def test_echoed_uuid_spelling_is_compared_as_a_uuid() -> None:
    body = success_body(execution_id=str(EXECUTION_ID).upper())
    assert classify(200, body).kind is AnswerKind.SUCCEEDED


UNPARSEABLE = [
    success_body(merchant_id="another-merchant"),  # binding differs
    success_body(amount_minor=6499901),
    success_body(currency="USD"),
    success_body(execution_id=str(uuid.uuid4())),
    success_body(amount_minor=6499900.0),  # a float amount
    success_body(amount_minor="6499900"),
    success_body(amount_minor=True),
    success_body(outcome="PENDING"),
    success_body(outcome=None),
    success_body(simulator_reference=None),  # success without a reference
    success_body(simulator_reference="sim_" + str(uuid.uuid4()).upper()),
    success_body(simulator_reference="grt_" + "A" * 43),
    success_body(decline_code="SIMULATED_DECLINE"),  # success with a decline code
    decline_body(simulator_reference=REFERENCE),  # decline with a reference
    decline_body(decline_code=None),
    success_body(recorded_at="2026-12-18T10:21:03"),  # naive timestamp
    success_body(recorded_at="yesterday"),
    success_body(recorded_at=None),
    success_body(replayed="false"),
    success_body(replayed=None),
    {k: v for k, v in success_body().items() if k != "replayed"},  # missing member
    success_body(extra="member"),  # unknown member
    [success_body()],
    "SUCCEEDED",
    b"",
    b"not json",
    b'{"execution_id": NaN}',
    b"\xff\xfe",
    # A duplicate member that would turn a decline into a success if the last one won.
    json.dumps(decline_body())
    .replace('"outcome": "DECLINED"', '"outcome": "DECLINED", "outcome": "SUCCEEDED"')
    .encode(),
    json.dumps(success_body()).encode() + b" " * 70_000,  # over the size bound
]


@pytest.mark.parametrize("body", UNPARSEABLE, ids=range(len(UNPARSEABLE)))
def test_a_200_that_fails_the_schema_or_binding_is_ambiguous(body: object) -> None:
    answer = classify(200, body)
    assert answer.kind is AnswerKind.AMBIGUOUS
    assert answer.error_code is C.UNPARSEABLE_RESPONSE
    assert answer.is_ambiguous


def test_503_temporarily_unavailable_is_definitive_not_executed_now() -> None:
    answer = classify(503, {"code": "temporarily_unavailable", "status": 503}, retry_after="1")
    assert answer.kind is AnswerKind.UNAVAILABLE
    assert answer.error_code is C.TEMPORARILY_UNAVAILABLE
    assert answer.retry_after_seconds == 1
    assert answer.is_definitive is False and answer.is_ambiguous is False


@pytest.mark.parametrize(
    ("header", "seconds"),
    [
        (None, None),
        ("0", 0),
        ("120", 120),
        ("-1", None),
        ("1.5", None),
        ("soon", None),
        ("Wed, 21 Oct 2026 07:28:00 GMT", None),
        (" 2", None),
        ("9" * 30, None),
    ],
)
def test_retry_after_accepts_only_delta_seconds(header: str | None, seconds: int | None) -> None:
    answer = classify(503, {"code": "temporarily_unavailable"}, retry_after=header)
    assert answer.retry_after_seconds == seconds


@pytest.mark.parametrize(
    "body", [{"code": "other"}, {}, b"", b"<html>proxy</html>", ["temporarily_unavailable"]]
)
def test_any_other_503_is_ambiguous(body: object) -> None:
    answer = classify(503, body)
    assert answer.kind is AnswerKind.AMBIGUOUS
    assert answer.error_code is C.UNEXPECTED_STATUS


@pytest.mark.parametrize("status", [401, 403])
def test_401_and_403_are_ambiguous_auth_rejected(status: int) -> None:
    # ADR-135 (1): the worker cannot prove nothing ran, so the hold is kept.
    answer = classify(status, {"code": "invalid_credential"})
    assert answer.kind is AnswerKind.AMBIGUOUS
    assert answer.error_code is C.AUTH_REJECTED


@pytest.mark.parametrize(
    "status", [100, 201, 202, 204, 301, 400, 404, 409, 413, 415, 422, 429, 500, 502, 504]
)
def test_every_other_status_is_ambiguous_unexpected(status: int) -> None:
    answer = classify(status, success_body())
    assert answer.kind is AnswerKind.AMBIGUOUS
    assert answer.error_code is C.UNEXPECTED_STATUS


def test_transport_failures() -> None:
    refused = classify_transport_failure(TransportFailure.NOT_CONNECTED)
    assert refused.kind is AnswerKind.NOT_DELIVERED
    assert refused.error_code is C.CONNECT_FAILED
    assert not refused.is_ambiguous
    timeout = classify_transport_failure(TransportFailure.TIMEOUT)
    assert (timeout.kind, timeout.error_code) == (AnswerKind.AMBIGUOUS, C.TIMEOUT)
    lost = classify_transport_failure(TransportFailure.CONNECTION_LOST)
    assert (lost.kind, lost.error_code) == (AnswerKind.AMBIGUOUS, C.CONNECTION_ERROR)


def test_no_answer_is_ambiguous_only_after_a_lease() -> None:
    leased = Answer.no_answer(was_leased=True)
    assert (leased.kind, leased.error_code, leased.is_ambiguous) == (
        AnswerKind.NO_ANSWER,
        C.LEASE_EXPIRED,
        True,
    )
    scheduled = Answer.no_answer(was_leased=False)
    assert (scheduled.error_code, scheduled.is_ambiguous) == (None, False)


@pytest.mark.parametrize(
    "build",
    [
        lambda: Answer(AnswerKind.SUCCEEDED, None, None, NOW, None),
        lambda: Answer(AnswerKind.SUCCEEDED, None, REFERENCE, None, None),
        lambda: Answer(AnswerKind.SUCCEEDED, None, REFERENCE, datetime(2026, 1, 1), None),
        lambda: Answer(AnswerKind.SUCCEEDED, C.TIMEOUT, REFERENCE, NOW, None),
        lambda: Answer(AnswerKind.DECLINED, None, REFERENCE, None, None),
        lambda: Answer(AnswerKind.UNAVAILABLE, C.TIMEOUT, None, None, None),
        lambda: Answer(AnswerKind.UNAVAILABLE, C.TEMPORARILY_UNAVAILABLE, None, None, -1),
        lambda: Answer(AnswerKind.NOT_DELIVERED, C.CONNECTION_ERROR, None, None, None),
        lambda: Answer(AnswerKind.AMBIGUOUS, C.CONNECT_FAILED, None, None, None),
        lambda: Answer(AnswerKind.AMBIGUOUS, C.TEMPORARILY_UNAVAILABLE, None, None, None),
        lambda: Answer(AnswerKind.AMBIGUOUS, C.LEASE_EXPIRED, None, None, None),
        lambda: Answer(AnswerKind.AMBIGUOUS, None, None, None, None),
        lambda: Answer(AnswerKind.NO_ANSWER, C.TIMEOUT, None, None, None),
        lambda: Answer(AnswerKind.AMBIGUOUS, C.TIMEOUT, None, None, 1),
    ],
)
def test_answer_refuses_inconsistent_shapes(build: Any) -> None:
    with pytest.raises(ValueError):
        build()


# --- decide_attempt (§19.10.1 rules 1-3) ----------------------------------------------------

SUCCESS = Answer.succeeded(REFERENCE, NOW)
DECLINE = Answer.declined()
UNAVAILABLE = Answer.unavailable()
NOT_DELIVERED = Answer.not_delivered()
AMBIGUOUS = [
    Answer.ambiguous(code)
    for code in (
        C.TIMEOUT,
        C.CONNECTION_ERROR,
        C.UNPARSEABLE_RESPONSE,
        C.AUTH_REJECTED,
        C.UNEXPECTED_STATUS,
    )
]


def decide(answer: Answer, n: int, uncertain: bool, max_attempts: int = 5) -> object:
    return decide_attempt(
        answer,
        attempt_count=n,
        max_attempts=max_attempts,
        outcome_uncertain=uncertain,
        policy=POLICY,
        rng=seeded(7),
    )


@pytest.mark.parametrize("n", [1, 4, 5])
@pytest.mark.parametrize("uncertain", [False, True])
def test_success_always_settles_succeeded(n: int, uncertain: bool) -> None:
    result = decide(SUCCESS, n, uncertain)
    assert isinstance(result, Settle)
    assert result.status is E.SUCCEEDED
    assert result.failure_code is None
    assert result.simulator_reference == REFERENCE and result.recorded_at == NOW
    assert result.outcome_uncertain is uncertain


@pytest.mark.parametrize("n", [1, 4, 5])
@pytest.mark.parametrize("uncertain", [False, True])
def test_decline_always_settles_failed_declined(n: int, uncertain: bool) -> None:
    result = decide(DECLINE, n, uncertain)
    assert isinstance(result, Settle)
    assert (result.status, result.failure_code) == (E.FAILED, FailureCode.MERCHANT_DECLINED)
    assert result.outcome_uncertain is uncertain


@pytest.mark.parametrize("answer", [UNAVAILABLE, NOT_DELIVERED, *AMBIGUOUS])
@pytest.mark.parametrize("uncertain", [False, True])
def test_below_the_bound_every_non_definitive_answer_retries(
    answer: Answer, uncertain: bool
) -> None:
    result = decide(answer, 4, uncertain)
    assert isinstance(result, Retry)
    assert result.outcome_uncertain is (uncertain or answer.is_ambiguous)
    assert result.last_error_code is answer.error_code
    assert 0 <= result.delay_seconds <= 8.0  # min(60, 1 * 2**3)


@pytest.mark.parametrize("answer", [UNAVAILABLE, NOT_DELIVERED])
def test_at_the_bound_certain_non_execution_fails_unavailable(answer: Answer) -> None:
    result = decide(answer, 5, False)
    assert isinstance(result, Settle)
    assert (result.status, result.failure_code) == (E.FAILED, FailureCode.MERCHANT_UNAVAILABLE)
    assert result.outcome_uncertain is False
    assert result.last_error_code is answer.error_code


@pytest.mark.parametrize("answer", [UNAVAILABLE, NOT_DELIVERED])
def test_at_the_bound_after_an_earlier_ambiguity_reconciles(answer: Answer) -> None:
    result = decide(answer, 5, True)
    assert isinstance(result, Reconcile)
    assert result.outcome_uncertain is True


@pytest.mark.parametrize("answer", AMBIGUOUS)
@pytest.mark.parametrize("uncertain", [False, True])
def test_ambiguous_at_the_bound_reconciles(answer: Answer, uncertain: bool) -> None:
    result = decide(answer, 5, uncertain)
    assert isinstance(result, Reconcile)
    assert result.last_error_code is answer.error_code


@pytest.mark.parametrize("n", [0, 1, 5, 20])
def test_no_answer_is_always_at_the_bound(n: int) -> None:
    leased = decide(Answer.no_answer(was_leased=True), n, False)
    assert isinstance(leased, Reconcile)
    assert leased.last_error_code is C.LEASE_EXPIRED
    scheduled = decide(Answer.no_answer(was_leased=False), n, False)
    assert isinstance(scheduled, Settle)
    assert scheduled.failure_code is FailureCode.MERCHANT_UNAVAILABLE
    assert scheduled.last_error_code is None
    assert isinstance(decide(Answer.no_answer(was_leased=False), n, True), Reconcile)


def test_a_lowered_bound_counts_as_reached() -> None:
    assert isinstance(decide(UNAVAILABLE, 7, False, max_attempts=5), Settle)


def test_retry_after_raises_the_delay() -> None:
    result = decide(Answer.unavailable(retry_after_seconds=30), 1, False)
    assert isinstance(result, Retry)
    assert result.delay_seconds >= 30


@pytest.mark.parametrize(
    ("n", "max_attempts"), [(0, 5), (21, 20), (1, 0), (1, 21), (True, 5), (1, 5.0)]
)
def test_decide_refuses_out_of_range_counts(n: Any, max_attempts: Any) -> None:
    with pytest.raises((ValueError, TypeError)):
        decide(UNAVAILABLE, n, False, max_attempts=max_attempts)


def test_settlement_shapes_follow_the_checks() -> None:
    with pytest.raises(ValueError):  # execution_attempts_unavailable_is_certain
        Settle(E.FAILED, FailureCode.MERCHANT_UNAVAILABLE, None, None, True, None)
    with pytest.raises(ValueError):  # failure_code_iff
        Settle(E.FAILED, None, None, None, False, None)
    with pytest.raises(ValueError):
        Settle(E.SUCCEEDED, FailureCode.MERCHANT_DECLINED, REFERENCE, NOW, False, None)
    with pytest.raises(ValueError):  # result_iff
        Settle(E.SUCCEEDED, None, None, NOW, False, None)
    with pytest.raises(ValueError):
        Settle(E.FAILED, FailureCode.MERCHANT_DECLINED, REFERENCE, None, False, None)
    with pytest.raises(ValueError):
        Settle(E.RECONCILIATION_REQUIRED, None, None, None, True, None)
    with pytest.raises(ValueError):
        Retry(-0.1, False, None)


# --- answer sequences (Hypothesis) ----------------------------------------------------------

all_answers = st.sampled_from(
    [
        SUCCESS,
        DECLINE,
        UNAVAILABLE,
        Answer.unavailable(retry_after_seconds=1),
        NOT_DELIVERED,
        *AMBIGUOUS,
    ]
)


@given(
    answers=st.lists(all_answers, min_size=1, max_size=25),
    max_attempts=st.integers(1, 20),
    lease_lost_at=st.none() | st.integers(0, 24),
    seed=st.integers(0, 2**32 - 1),
)
def test_answer_sequences_converge_safely(
    answers: list[Answer], max_attempts: int, lease_lost_at: int | None, seed: int
) -> None:
    """Drive one execution through a sequence of answers as the worker would.

    ``lease_lost_at`` injects an expired lease before that dispatch (TX-A then marks the row
    uncertain, ADR-125), the other way outcome_uncertain becomes true.
    """
    rng = seeded(seed)
    uncertain = False
    ever_ambiguous = False
    result: object = None
    for index, answer in enumerate(answers):
        n = index + 1
        if n > max_attempts:
            break
        if lease_lost_at == index:
            uncertain = ever_ambiguous = True
        ever_ambiguous = ever_ambiguous or answer.is_ambiguous
        result = decide_attempt(
            answer,
            attempt_count=n,
            max_attempts=max_attempts,
            outcome_uncertain=uncertain,
            policy=POLICY,
            rng=rng,
        )
        if answer.kind is AnswerKind.SUCCEEDED:
            assert isinstance(result, Settle) and result.status is E.SUCCEEDED
        elif answer.kind is AnswerKind.DECLINED:
            assert isinstance(result, Settle)
            assert result.failure_code is FailureCode.MERCHANT_DECLINED
        if isinstance(result, Settle) and result.failure_code is FailureCode.MERCHANT_UNAVAILABLE:
            # ADR-052, EX-4: never released after any ambiguity, at any attempt.
            assert not ever_ambiguous
            assert n >= max_attempts
        if isinstance(result, Reconcile):
            assert ever_ambiguous
            assert n >= max_attempts
        if isinstance(result, Retry):
            assert n < max_attempts
            assert 0 <= result.delay_seconds <= POLICY.max_seconds
            uncertain = result.outcome_uncertain
            continue
        # Uncertainty is sticky: what the decision carries never drops a true flag.
        assert getattr(result, "outcome_uncertain", True) or not uncertain
        break
    else:
        # The sequence ran out below the bound: the worker would dispatch again.
        assert isinstance(result, Retry)


# --- backoff (ADR-032, ADR-130) -------------------------------------------------------------


@given(
    n=st.integers(1, 20),
    base=st.floats(0.1, 60, allow_nan=False),
    cap_extra=st.floats(0, 3600, allow_nan=False),
    seed=st.integers(0, 2**32 - 1),
)
def test_full_jitter_stays_within_the_ceiling(
    n: int, base: float, cap_extra: float, seed: int
) -> None:
    cap = min(3600.0, max(1.0, base + cap_extra))  # §19.19: max 1-3600 and at least base
    delay = retry_delay(
        n, policy=RetryPolicy(base, cap), retry_after_seconds=None, rng=seeded(seed)
    )
    assert 0 <= delay <= min(cap, base * 2 ** (n - 1))


@given(
    n=st.integers(1, 20),
    retry_after=st.integers(0, 10_000),
    seed=st.integers(0, 2**32 - 1),
)
def test_retry_after_is_a_floor_capped_by_the_maximum(n: int, retry_after: int, seed: int) -> None:
    delay = retry_delay(n, policy=POLICY, retry_after_seconds=retry_after, rng=seeded(seed))
    floor = min(retry_after, POLICY.max_seconds)
    ceiling = min(POLICY.max_seconds, POLICY.base_seconds * 2 ** (n - 1))
    assert floor <= delay <= max(floor, ceiling)


def test_seeded_rng_gives_a_reproducible_schedule() -> None:
    first = [
        retry_delay(n, policy=POLICY, retry_after_seconds=None, rng=seeded(42)) for n in range(1, 8)
    ]
    again = [
        retry_delay(n, policy=POLICY, retry_after_seconds=None, rng=seeded(42)) for n in range(1, 8)
    ]
    assert first == again


class _Extremes:
    def __init__(self, value: float) -> None:
        self.value = value

    def uniform(self, a: float, b: float) -> float:
        return a + (b - a) * self.value


def test_jitter_range_is_zero_to_ceiling_inclusive() -> None:
    assert retry_delay(3, policy=POLICY, retry_after_seconds=None, rng=_Extremes(0.0)) == 0.0
    assert retry_delay(3, policy=POLICY, retry_after_seconds=None, rng=_Extremes(1.0)) == 4.0
    assert retry_delay(20, policy=POLICY, retry_after_seconds=None, rng=_Extremes(1.0)) == 60.0


def test_an_out_of_range_rng_value_is_clamped() -> None:
    assert retry_delay(3, policy=POLICY, retry_after_seconds=None, rng=_Extremes(2.0)) == 4.0
    assert retry_delay(3, policy=POLICY, retry_after_seconds=None, rng=_Extremes(-1.0)) == 0.0


@pytest.mark.parametrize(
    ("base", "cap"),
    [
        (0.0, 60.0),
        (0.05, 60.0),
        (61.0, 3600.0),
        (2.0, 1.0),
        (1.0, 3601.0),
        (float("nan"), 60.0),
        (1.0, float("inf")),
    ],
)
def test_policy_refuses_out_of_range_settings(base: float, cap: float) -> None:
    with pytest.raises(ValueError):
        RetryPolicy(base, cap)


@pytest.mark.parametrize("n", [0, -1, 21])
def test_backoff_refuses_out_of_range_attempts(n: int) -> None:
    with pytest.raises(ValueError):
        retry_delay(n, policy=POLICY, retry_after_seconds=None, rng=seeded(1))
