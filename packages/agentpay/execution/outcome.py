"""Simulator answer classification and the outcome decision (DATA_MODEL §19.10.1; ADR-052,
ADR-130, ADR-135).

Pure: standard library and ``agentpay.domain`` only. ``infrastructure.simulator_client`` makes the
HTTP call and hands this module either the response (``classify_response``) or the kind of
transport failure (``classify_transport_failure``); it maps exceptions to ``TransportFailure``
and nothing else. Every decision here leans one way: an answer that does not prove what happened
is ``AMBIGUOUS``, and an ambiguous answer never lets budget be released (EX-4).

Answer kinds:

- ``SUCCEEDED`` / ``DECLINED``: a schema-valid ``200`` echoing our binding. Definitive.
- ``UNAVAILABLE``: ``503`` with problem code ``temporarily_unavailable``. Proves "not executed
  now"; retried.
- ``NOT_DELIVERED``: no connection was established, so no request byte was sent (ADR-135 (2)).
  Proves "not executed by this call"; retried like ``UNAVAILABLE``.
- ``AMBIGUOUS``: everything else, including ``401``/``403`` (ADR-135 (1)).
- ``NO_ANSWER``: the finalize scan made no call; ambiguous exactly when the row was leased (the
  dead worker may have sent the request).

``decide_attempt`` (rules 1-3 of §19.10.1) returns ``Settle``, ``Reconcile`` or ``Retry``.
``outcome_uncertain`` is sticky: the value a decision carries is the stored flag OR'd with this
answer's ambiguity, and a single ambiguous answer at any attempt ends in ``Reconcile`` at the
bound even if every later call is refused.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final, NoReturn

from agentpay.domain.execution import (
    DEFINITIVE_ERROR_CODES,
    MAX_ATTEMPT_COUNT,
    AttemptErrorCode,
    ExecutionStatus,
    FailureCode,
)
from agentpay.execution.backoff import RandomSource, RetryPolicy, retry_delay

MAX_RESPONSE_BYTES: Final = 64 * 1024
"""A larger body is not parsed (the simulator's own request limit, API_SPEC §17.12.5)."""

_RETRY_AFTER_MAX_DIGITS: Final = 9

# execution_attempts_simulator_reference_format: lower-case hex only.
_REFERENCE_PATTERN: Final = re.compile(
    r"sim_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII
)
_SUCCESS_KEYS: Final = frozenset(
    {
        "execution_id",
        "outcome",
        "simulator_reference",
        "decline_code",
        "merchant_id",
        "amount_minor",
        "currency",
        "recorded_at",
        "replayed",
    }
)
_AMBIGUOUS_CODES: Final = frozenset(
    {
        AttemptErrorCode.TIMEOUT,
        AttemptErrorCode.CONNECTION_ERROR,
        AttemptErrorCode.UNPARSEABLE_RESPONSE,
        AttemptErrorCode.AUTH_REJECTED,
        AttemptErrorCode.UNEXPECTED_STATUS,
    }
)


class AnswerKind(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    DECLINED = "DECLINED"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_DELIVERED = "NOT_DELIVERED"
    AMBIGUOUS = "AMBIGUOUS"
    NO_ANSWER = "NO_ANSWER"


_FIXED_CODE: Final[Mapping[AnswerKind, AttemptErrorCode | None]] = {
    AnswerKind.SUCCEEDED: None,
    AnswerKind.DECLINED: None,
    AnswerKind.UNAVAILABLE: AttemptErrorCode.TEMPORARILY_UNAVAILABLE,
    AnswerKind.NOT_DELIVERED: AttemptErrorCode.CONNECT_FAILED,
}


def _require_aware(value: object, name: str) -> None:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")


@dataclass(frozen=True, slots=True)
class Answer:
    """One classified simulator answer. Construct through the class methods."""

    kind: AnswerKind
    error_code: AttemptErrorCode | None
    simulator_reference: str | None
    recorded_at: datetime | None
    retry_after_seconds: int | None

    def __post_init__(self) -> None:
        kind, code = self.kind, self.error_code
        if not isinstance(kind, AnswerKind):
            raise ValueError("kind must be an AnswerKind")
        if code is not None and not isinstance(code, AttemptErrorCode):
            raise ValueError("error_code must be an AttemptErrorCode or None")
        if kind is AnswerKind.SUCCEEDED:
            if not isinstance(self.simulator_reference, str) or (
                _REFERENCE_PATTERN.fullmatch(self.simulator_reference) is None
            ):
                raise ValueError("a success carries a sim_<uuid> reference")
            _require_aware(self.recorded_at, "recorded_at")
        elif self.simulator_reference is not None or self.recorded_at is not None:
            raise ValueError("only a success carries a reference and recorded_at")
        if kind in _FIXED_CODE:
            if code is not _FIXED_CODE[kind]:
                raise ValueError(f"a {kind} answer has error code {_FIXED_CODE[kind]}")
        elif kind is AnswerKind.AMBIGUOUS:
            if code not in _AMBIGUOUS_CODES:
                raise ValueError("an ambiguous answer has an ambiguous error code")
        elif code not in (None, AttemptErrorCode.LEASE_EXPIRED):
            raise ValueError("no answer is LEASE_EXPIRED or carries no code")
        retry_after = self.retry_after_seconds
        if retry_after is not None:
            if kind is not AnswerKind.UNAVAILABLE:
                raise ValueError("only an unavailable answer carries Retry-After")
            if type(retry_after) is not int or retry_after < 0:
                raise ValueError("retry_after_seconds must be a non-negative integer")

    @classmethod
    def succeeded(cls, simulator_reference: str, recorded_at: datetime) -> Answer:
        return cls(AnswerKind.SUCCEEDED, None, simulator_reference, recorded_at, None)

    @classmethod
    def declined(cls) -> Answer:
        return cls(AnswerKind.DECLINED, None, None, None, None)

    @classmethod
    def unavailable(cls, retry_after_seconds: int | None = None) -> Answer:
        return cls(
            AnswerKind.UNAVAILABLE,
            AttemptErrorCode.TEMPORARILY_UNAVAILABLE,
            None,
            None,
            retry_after_seconds,
        )

    @classmethod
    def not_delivered(cls) -> Answer:
        return cls(AnswerKind.NOT_DELIVERED, AttemptErrorCode.CONNECT_FAILED, None, None, None)

    @classmethod
    def ambiguous(cls, error_code: AttemptErrorCode) -> Answer:
        return cls(AnswerKind.AMBIGUOUS, error_code, None, None, None)

    @classmethod
    def no_answer(cls, *, was_leased: bool) -> Answer:
        code = AttemptErrorCode.LEASE_EXPIRED if was_leased else None
        return cls(AnswerKind.NO_ANSWER, code, None, None, None)

    @property
    def is_definitive(self) -> bool:
        """The simulator's recorded outcome for this ``execution_id``: settle on it."""
        return self.kind in (AnswerKind.SUCCEEDED, AnswerKind.DECLINED)

    @property
    def is_ambiguous(self) -> bool:
        """The call may have executed: sets ``outcome_uncertain`` for good."""
        if self.kind is AnswerKind.AMBIGUOUS:
            return True
        return self.kind is AnswerKind.NO_ANSWER and self.error_code is not None


@dataclass(frozen=True, slots=True)
class SentExecution:
    """What the worker sent: the binding a ``200`` must echo."""

    execution_id: uuid.UUID
    merchant_id: str
    amount_minor: int
    currency: str


class TransportFailure(StrEnum):
    """What the client saw instead of a response (DATA_MODEL §19.10.1, ADR-135)."""

    NOT_CONNECTED = "NOT_CONNECTED"
    """No connection was established (refused, DNS failure, connect or pool timeout)."""
    TIMEOUT = "TIMEOUT"
    """Read, write or other timeout after the connection existed."""
    CONNECTION_LOST = "CONNECTION_LOST"
    """Reset, broken pipe, disconnect after the connection existed, or any other transport error."""


def classify_transport_failure(failure: TransportFailure) -> Answer:
    if failure is TransportFailure.NOT_CONNECTED:
        return Answer.not_delivered()
    if failure is TransportFailure.TIMEOUT:
        return Answer.ambiguous(AttemptErrorCode.TIMEOUT)
    if failure is TransportFailure.CONNECTION_LOST:
        return Answer.ambiguous(AttemptErrorCode.CONNECTION_ERROR)
    raise ValueError("failure must be a TransportFailure")


class _Unparseable(Exception):
    pass


def _fail() -> NoReturn:
    raise _Unparseable


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail()
        result[key] = value
    return result


def _refuse_number(_text: str) -> NoReturn:
    _fail()


def _parse_object(body: bytes) -> dict[str, object]:
    """Strict JSON object: no duplicate keys, no floats, no NaN/Infinity, bounded size."""
    if not isinstance(body, bytes) or len(body) > MAX_RESPONSE_BYTES:
        _fail()
    try:
        value = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_float=_refuse_number,
            parse_constant=_refuse_number,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        _fail()
    if not isinstance(value, dict):
        _fail()
    return value


def _same_uuid(value: object, expected: uuid.UUID) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return uuid.UUID(value) == expected
    except ValueError:
        return False


def _parse_result(body: bytes, sent: SentExecution) -> Answer:
    obj = _parse_object(body)
    if set(obj) != _SUCCESS_KEYS:
        _fail()
    amount = obj["amount_minor"]
    if (
        not _same_uuid(obj["execution_id"], sent.execution_id)
        or obj["merchant_id"] != sent.merchant_id
        or type(amount) is not int
        or amount != sent.amount_minor
        or obj["currency"] != sent.currency
        or type(obj["replayed"]) is not bool
    ):
        _fail()
    recorded = obj["recorded_at"]
    if not isinstance(recorded, str):
        _fail()
    try:
        recorded_at = datetime.fromisoformat(recorded)
    except ValueError:
        _fail()
    if recorded_at.utcoffset() is None:
        _fail()
    reference, decline_code = obj["simulator_reference"], obj["decline_code"]
    if obj["outcome"] == "SUCCEEDED":
        if (
            decline_code is not None
            or not isinstance(reference, str)
            or _REFERENCE_PATTERN.fullmatch(reference) is None
        ):
            _fail()
        return Answer.succeeded(reference, recorded_at)
    if obj["outcome"] == "DECLINED":
        if reference is not None or not isinstance(decline_code, str) or not decline_code:
            _fail()
        return Answer.declined()
    _fail()


def _retry_after(header: str | None) -> int | None:
    """Delta-seconds only; an HTTP-date or anything else is ignored (the backoff still applies)."""
    if (
        header is None
        or not header.isascii()
        or not header.isdigit()
        or len(header) > _RETRY_AFTER_MAX_DIGITS
    ):
        return None
    return int(header)


def classify_response(
    status_code: int, body: bytes, *, retry_after: str | None, sent: SentExecution
) -> Answer:
    """Classify an HTTP response from ``POST /v1/executions`` (DATA_MODEL §19.10.1)."""
    if status_code == 200:
        try:
            return _parse_result(body, sent)
        except _Unparseable:
            return Answer.ambiguous(AttemptErrorCode.UNPARSEABLE_RESPONSE)
    if status_code == 503:
        try:
            problem = _parse_object(body)
        except _Unparseable:
            problem = {}
        if problem.get("code") == "temporarily_unavailable":
            return Answer.unavailable(_retry_after(retry_after))
        return Answer.ambiguous(AttemptErrorCode.UNEXPECTED_STATUS)
    if status_code in (401, 403):
        return Answer.ambiguous(AttemptErrorCode.AUTH_REJECTED)
    return Answer.ambiguous(AttemptErrorCode.UNEXPECTED_STATUS)


# --- the simulator's record (operator resolution; DATA_MODEL §20.9, ADR-144) ------------------

_RECORD_KEYS: Final = frozenset(
    {
        "execution_id",
        "merchant_id",
        "amount_minor",
        "currency",
        "outcome",
        "simulator_reference",
        "decline_code",
        "effect_count",
        "request_count",
        "first_seen_at",
        "recorded_at",
    }
)


class RecordKind(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    DECLINED = "DECLINED"
    NO_OUTCOME = "NO_OUTCOME"
    """``404``, or a record that holds only transient answers (``outcome: null``)."""
    REFUSED = "REFUSED"
    """Anything that is not evidence: nothing may be settled on it."""


class RecordRefusal(StrEnum):
    BINDING_MISMATCH = "binding_mismatch"
    AUTH_REJECTED = "auth_rejected"
    UNREACHABLE = "unreachable"
    UNPARSEABLE = "unparseable"
    UNEXPECTED_STATUS = "unexpected_status"


@dataclass(frozen=True, slots=True)
class RecordReading:
    """What ``GET /v1/executions/{id}`` proved. Construct through the class methods."""

    kind: RecordKind
    simulator_reference: str | None
    recorded_at: datetime | None
    refusal: RecordRefusal | None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, RecordKind):
            raise ValueError("kind must be a RecordKind")
        if self.kind is RecordKind.SUCCEEDED:
            if not isinstance(self.simulator_reference, str) or (
                _REFERENCE_PATTERN.fullmatch(self.simulator_reference) is None
            ):
                raise ValueError("a success carries a sim_<uuid> reference")
            _require_aware(self.recorded_at, "recorded_at")
        elif self.simulator_reference is not None or self.recorded_at is not None:
            raise ValueError("only a success carries a reference and recorded_at")
        if (self.kind is RecordKind.REFUSED) != isinstance(self.refusal, RecordRefusal):
            raise ValueError("a refusal, and only a refusal, carries its reason")

    @classmethod
    def succeeded(cls, simulator_reference: str, recorded_at: datetime) -> RecordReading:
        return cls(RecordKind.SUCCEEDED, simulator_reference, recorded_at, None)

    @classmethod
    def declined(cls) -> RecordReading:
        return cls(RecordKind.DECLINED, None, None, None)

    @classmethod
    def no_outcome(cls) -> RecordReading:
        return cls(RecordKind.NO_OUTCOME, None, None, None)

    @classmethod
    def refused(cls, refusal: RecordRefusal) -> RecordReading:
        return cls(RecordKind.REFUSED, None, None, refusal)


def _aware_timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        _fail()
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        _fail()
    if parsed.utcoffset() is None:
        _fail()
    return parsed


def _parse_record(body: bytes, sent: SentExecution) -> RecordReading:
    obj = _parse_object(body)
    if set(obj) != _RECORD_KEYS:
        _fail()
    amount, effects, requests = obj["amount_minor"], obj["effect_count"], obj["request_count"]
    if (
        not isinstance(obj["merchant_id"], str)
        or type(amount) is not int
        or not isinstance(obj["currency"], str)
        or type(effects) is not int
        or type(requests) is not int
        or requests < 0
    ):
        _fail()
    _aware_timestamp(obj["first_seen_at"])
    if (
        not _same_uuid(obj["execution_id"], sent.execution_id)
        or obj["merchant_id"] != sent.merchant_id
        or amount != sent.amount_minor
        or obj["currency"] != sent.currency
    ):
        return RecordReading.refused(RecordRefusal.BINDING_MISMATCH)
    outcome, reference = obj["outcome"], obj["simulator_reference"]
    decline_code = obj["decline_code"]
    if outcome == "SUCCEEDED":
        if (
            effects != 1
            or decline_code is not None
            or not isinstance(reference, str)
            or _REFERENCE_PATTERN.fullmatch(reference) is None
        ):
            _fail()
        return RecordReading.succeeded(reference, _aware_timestamp(obj["recorded_at"]))
    if outcome == "DECLINED":
        if effects != 0 or reference is not None or not isinstance(decline_code, str):
            _fail()
        if not decline_code:
            _fail()
        return RecordReading.declined()
    if outcome is None:
        if effects != 0 or reference is not None or decline_code is not None:
            _fail()
        return RecordReading.no_outcome()
    _fail()


def classify_record(status_code: int, body: bytes, *, sent: SentExecution) -> RecordReading:
    """Classify an HTTP response from ``GET /v1/executions/{id}`` (API_SPEC §17.12.3) against
    the binding the core holds. Only a schema-valid ``200`` with our binding and a definitive
    outcome is evidence; a binding that differs is refused, never trusted (ADR-144 (2))."""
    if status_code == 200:
        try:
            return _parse_record(body, sent)
        except _Unparseable:
            return RecordReading.refused(RecordRefusal.UNPARSEABLE)
    if status_code == 404:
        return RecordReading.no_outcome()
    if status_code in (401, 403):
        return RecordReading.refused(RecordRefusal.AUTH_REJECTED)
    return RecordReading.refused(RecordRefusal.UNEXPECTED_STATUS)


# --- the outcome decision --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Settle:
    """TX-B to ``SUCCEEDED`` or ``FAILED``; values as written to ``execution_attempts``."""

    status: ExecutionStatus
    failure_code: FailureCode | None
    simulator_reference: str | None
    recorded_at: datetime | None
    outcome_uncertain: bool
    last_error_code: AttemptErrorCode | None
    """Written when not ``None``; ``None`` leaves the stored value."""

    def __post_init__(self) -> None:
        if self.status is ExecutionStatus.SUCCEEDED:
            if self.failure_code is not None:
                raise ValueError("a success has no failure code")
            if self.simulator_reference is None or self.recorded_at is None:
                raise ValueError("a success has a reference and recorded_at")
        elif self.status is ExecutionStatus.FAILED:
            if not isinstance(self.failure_code, FailureCode):
                raise ValueError("a failure has a failure code")
            if self.simulator_reference is not None or self.recorded_at is not None:
                raise ValueError("a failure has no reference or recorded_at")
            if self.failure_code is FailureCode.MERCHANT_UNAVAILABLE and self.outcome_uncertain:
                raise ValueError("MERCHANT_UNAVAILABLE never follows an uncertain outcome")
        else:
            raise ValueError("a settlement is SUCCEEDED or FAILED")


@dataclass(frozen=True, slots=True)
class Reconcile:
    """TX-B to ``RECONCILIATION_REQUIRED``; the hold stays ``HELD`` (ADR-052, ADR-119)."""

    last_error_code: AttemptErrorCode | None

    @property
    def outcome_uncertain(self) -> bool:
        return True


@dataclass(frozen=True, slots=True)
class Retry:
    """TX-R: release the lease, due again after ``delay_seconds``."""

    delay_seconds: float
    outcome_uncertain: bool
    last_error_code: AttemptErrorCode | None

    def __post_init__(self) -> None:
        if not self.delay_seconds >= 0:  # written so that NaN is refused too
            raise ValueError("delay_seconds must be non-negative")


def decide_attempt(
    answer: Answer,
    *,
    attempt_count: int,
    max_attempts: int,
    outcome_uncertain: bool,
    policy: RetryPolicy,
    rng: RandomSource,
) -> Settle | Reconcile | Retry:
    """Rules 1-3 of §19.10.1 for the ``attempt_count``-th dispatch (``NO_ANSWER``: no call).

    ``outcome_uncertain`` is the stored flag, which TX-A already set if the previous lease
    expired. ``max_attempts`` is ``EXECUTION_MAX_ATTEMPTS``; a count at or above it (the setting
    may have been lowered) is the bound.
    """
    if not isinstance(answer, Answer):
        raise TypeError("answer must be an Answer")
    if type(max_attempts) is not int or not 1 <= max_attempts <= MAX_ATTEMPT_COUNT:
        raise ValueError(f"max_attempts must be an integer from 1 to {MAX_ATTEMPT_COUNT}")
    lowest = 0 if answer.kind is AnswerKind.NO_ANSWER else 1
    if type(attempt_count) is not int or not lowest <= attempt_count <= MAX_ATTEMPT_COUNT:
        raise ValueError(f"attempt_count must be an integer from {lowest} to {MAX_ATTEMPT_COUNT}")
    if type(outcome_uncertain) is not bool:
        raise TypeError("outcome_uncertain must be a bool")
    uncertain = outcome_uncertain or answer.is_ambiguous
    code = answer.error_code

    if answer.kind is AnswerKind.SUCCEEDED:
        return Settle(
            ExecutionStatus.SUCCEEDED,
            None,
            answer.simulator_reference,
            answer.recorded_at,
            uncertain,
            None,
        )
    if answer.kind is AnswerKind.DECLINED:
        # Definitive for this execution_id even after an ambiguity: the simulator answers from
        # its record, so an earlier lost call cannot have succeeded.
        return Settle(
            ExecutionStatus.FAILED, FailureCode.MERCHANT_DECLINED, None, None, uncertain, None
        )
    at_bound = answer.kind is AnswerKind.NO_ANSWER or attempt_count >= max_attempts
    if not at_bound:
        delay = retry_delay(
            attempt_count, policy=policy, retry_after_seconds=answer.retry_after_seconds, rng=rng
        )
        return Retry(delay, uncertain, code)
    if uncertain:
        return Reconcile(code)
    # Every answer so far proved non-execution (UNAVAILABLE / NOT_DELIVERED in any mix).
    if code is not None and code not in DEFINITIVE_ERROR_CODES:
        raise ValueError("an unavailable settlement follows only definitive answers")
    return Settle(ExecutionStatus.FAILED, FailureCode.MERCHANT_UNAVAILABLE, None, None, False, code)
