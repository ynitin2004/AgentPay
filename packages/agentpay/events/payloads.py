"""Event payloads, version 1: one builder per event type, and the member rules every payload is
checked against when it is built and when it is decoded (ADR-138; DATA_MODEL §20.4).

Each type has an allow-list of members and a rule per member. A payload must hold exactly its
type's members; a ``float`` (or ``NaN``) anywhere, a ``bool`` where an integer belongs, or a
string holding ``agp_``/``grt_`` (judged with the ADR-090 folding) is refused with
``InvalidPayload`` before anything is written. Nothing an agent, approver or model wrote
(``purpose``, ``description``, notes), no token, hash or key, and no human identity has a member
here, so no builder can carry one (ADR-138 (3)). The database ``CHECK``s on ``outbox_events``
are the backstop.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from types import MappingProxyType
from typing import Final, Literal
from uuid import UUID

from agentpay.domain.credential_marker import contains_secret_prefix
from agentpay.domain.execution import AttemptErrorCode, FailureCode
from agentpay.domain.grant import GrantStatus
from agentpay.domain.money import BIGINT_MAX, PurchaseAmount
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus
from agentpay.events.catalogue import (
    AGGREGATE_FOR,
    CURRENT_VERSION,
    TOPIC_FOR,
    AggregateType,
    EventType,
    Topic,
)

type JsonValue = str | int | bool | list[JsonValue] | dict[str, JsonValue] | None

MAX_PAYLOAD_BYTES: Final = 16_384
"""``outbox_events_payload_valid``: the canonical payload text is at most 16 KiB."""

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII)
_INSTANT = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{6})Z", re.ASCII)
_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})", re.ASCII)
_CURRENCY = re.compile(r"[A-Z]{3}", re.ASCII)
# The policy document's merchant slug (agentpay.policy.document, a sibling module this
# package may not import); purchase rows only ever hold such a slug.
_MERCHANT_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?", re.ASCII)
_SIMULATOR_REFERENCE = re.compile(
    r"sim_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII
)


class InvalidPayload(ValueError):
    """A payload member is missing, extra, of the wrong type or value, or secret-shaped."""


def format_instant(value: datetime) -> str:
    """``YYYY-MM-DDTHH:MM:SS.ffffffZ`` in UTC, the one instant format of an event (ADR-138)."""
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise InvalidPayload("an instant must be a timezone-aware datetime")
    u = value.astimezone(UTC)
    return (
        f"{u.year:04d}-{u.month:02d}-{u.day:02d}T"
        f"{u.hour:02d}:{u.minute:02d}:{u.second:02d}.{u.microsecond:06d}Z"
    )


def parse_instant(text: str) -> datetime:
    """The inverse of ``format_instant``; anything else raises ``InvalidPayload``."""
    match = _INSTANT.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise InvalidPayload("an instant must be written YYYY-MM-DDTHH:MM:SS.ffffffZ")
    year, month, day, hour, minute, second, micro = (int(part) for part in match.groups())
    try:
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=UTC)
    except ValueError:
        raise InvalidPayload("an instant must be a real UTC date and time") from None


def _format_date(value: date) -> str:
    if not isinstance(value, date) or isinstance(value, datetime):
        raise InvalidPayload("a budget period must be a date")
    return f"{value.year:04d}-{value.month:02d}-{value.day:02d}"


def _uuid_text(value: UUID) -> str:
    if not isinstance(value, UUID):
        raise InvalidPayload("an identifier must be a UUID")
    return str(value)


def _optional_uuid_text(value: UUID | None) -> str | None:
    return None if value is None else _uuid_text(value)


# ---- member rules (applied to the JSON-ready value, so build and decode share them) ----

type Rule = Callable[[object], None]


def _uuid(value: object) -> None:
    if not isinstance(value, str) or _UUID.fullmatch(value) is None:
        raise InvalidPayload("must be a lower-case hyphenated UUID string")


def _instant(value: object) -> None:
    if not isinstance(value, str):
        raise InvalidPayload("must be an instant string")
    parse_instant(value)


def _budget_period(value: object) -> None:
    match = _DATE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise InvalidPayload("must be a YYYY-MM-DD date")
    year, month, day = (int(part) for part in match.groups())
    try:
        date(year, month, day)
    except ValueError:
        raise InvalidPayload("must be a real date") from None


def _integer(minimum: int, maximum: int) -> Rule:
    def rule(value: object) -> None:
        # bool is an int subclass; True is not a count or an amount.
        if type(value) is not int or not minimum <= value <= maximum:
            raise InvalidPayload(f"must be an integer from {minimum} to {maximum}")

    return rule


def _pattern(pattern: re.Pattern[str], what: str) -> Rule:
    def rule(value: object) -> None:
        if not isinstance(value, str) or pattern.fullmatch(value) is None:
            raise InvalidPayload(f"must be {what}")

    return rule


def _one_of(*values: str) -> Rule:
    allowed = frozenset(values)

    def rule(value: object) -> None:
        if not isinstance(value, str) or value not in allowed:
            raise InvalidPayload("is not one of the allowed values")

    return rule


def _nullable(inner: Rule) -> Rule:
    def rule(value: object) -> None:
        if value is not None:
            inner(value)

    return rule


def _reason_codes(value: object) -> None:
    if not isinstance(value, list):
        raise InvalidPayload("must be a list of reason codes")
    allowed = frozenset(ReasonCode)
    for code in value:
        if not isinstance(code, str) or code not in allowed:
            raise InvalidPayload("holds an unknown reason code")


_RESERVATION_MEMBERS: Final = frozenset({"reservation_id", "status", "budget_period"})


def _reservation(value: object) -> None:
    if value is None:
        return
    if not isinstance(value, dict) or frozenset(value) != _RESERVATION_MEMBERS:
        raise InvalidPayload("must be {reservation_id, status, budget_period} or null")
    _uuid(value["reservation_id"])
    if value["status"] != ReservationStatus.HELD.value:
        raise InvalidPayload("a created reservation is HELD")
    _budget_period(value["budget_period"])


_ID = _uuid
_OPTIONAL_ID = _nullable(_uuid)
_AMOUNT = _integer(1, BIGINT_MAX)
_COUNT = _integer(1, BIGINT_MAX)
_CURRENCY_RULE = _pattern(_CURRENCY, "a three-letter upper-case currency code")
_MERCHANT = _pattern(_MERCHANT_ID, "a merchant slug")
_SETTLED_BY = _one_of("worker", "operator")

MEMBER_RULES: Final[Mapping[EventType, Mapping[str, Rule]]] = MappingProxyType(
    {
        EventType.POLICY_VERSION_CREATED: {
            "agent_id": _ID,
            "policy_id": _ID,
            "policy_version_id": _ID,
            "version": _COUNT,
            "effective_at": _instant,
        },
        EventType.PURCHASE_REQUEST_CREATED: {
            "agent_id": _ID,
            "merchant_id": _MERCHANT,
            "amount_minor": _AMOUNT,
            "currency": _CURRENCY_RULE,
            "decision": _one_of(*Decision),
            "reason_codes": _reason_codes,
            "policy_version_id": _OPTIONAL_ID,
            "status": _one_of(
                PurchaseStatus.DENIED, PurchaseStatus.PENDING_APPROVAL, PurchaseStatus.APPROVED
            ),
            "expires_at": _nullable(_instant),
            "reservation": _reservation,
        },
        EventType.PURCHASE_REQUEST_APPROVED: {
            "agent_id": _ID,
            "approval_id": _ID,
            "from_status": _one_of(PurchaseStatus.PENDING_APPROVAL),
            "status": _one_of(PurchaseStatus.APPROVED),
            "revalidation_decision": _one_of(*Decision),
            "revalidation_policy_version_id": _ID,
        },
        EventType.PURCHASE_REQUEST_DENIED: {
            "agent_id": _ID,
            "from_status": _one_of(*PurchaseStatus),
            "status": _one_of(PurchaseStatus.DENIED),
            "source": _one_of(
                "approval_deny",
                "approval_revalidation",
                "issue_revalidation",
                "execute_revalidation",
            ),
            "approval_id": _OPTIONAL_ID,
            "reason_codes": _reason_codes,
            "policy_version_id": _OPTIONAL_ID,
            "reservation_id": _ID,
            "reservation_status": _one_of(ReservationStatus.RELEASED),
            "grant_id": _OPTIONAL_ID,
            "grant_status": _nullable(_one_of(GrantStatus.REVOKED)),
        },
        EventType.PURCHASE_REQUEST_CANCELLED: {
            "agent_id": _ID,
            "from_status": _one_of(*PurchaseStatus),
            "status": _one_of(PurchaseStatus.CANCELLED),
            "source": _one_of(
                "grant_revoke", "issue_approval_required", "execute_approval_required"
            ),
            "revoked_by": _nullable(_one_of("agent", "human")),
            "grant_id": _OPTIONAL_ID,
            "grant_status": _nullable(_one_of(GrantStatus.REVOKED)),
            "reservation_id": _ID,
            "reservation_status": _one_of(ReservationStatus.RELEASED),
        },
        EventType.PURCHASE_REQUEST_EXPIRED: {
            "agent_id": _ID,
            "from_status": _one_of(*PurchaseStatus),
            "status": _one_of(PurchaseStatus.EXPIRED),
            "source": _one_of("janitor", "approval_call", "issue_call", "revoke_call"),
            "reservation_id": _OPTIONAL_ID,
            "reservation_status": _nullable(_one_of(*ReservationStatus)),
            "grant_id": _OPTIONAL_ID,
            "grant_status": _nullable(_one_of(GrantStatus.EXPIRED)),
        },
        EventType.GRANT_ISSUED: {
            "agent_id": _ID,
            "grant_id": _ID,
            "from_status": _one_of(PurchaseStatus.APPROVED),
            "status": _one_of(PurchaseStatus.AUTHORIZED),
            "expires_at": _instant,
            "merchant_id": _MERCHANT,
            "amount_minor": _AMOUNT,
            "currency": _CURRENCY_RULE,
        },
        EventType.EXECUTION_REQUESTED: {
            "agent_id": _ID,
            "execution_id": _ID,
            "grant_id": _ID,
            "merchant_id": _MERCHANT,
            "amount_minor": _AMOUNT,
            "currency": _CURRENCY_RULE,
        },
        EventType.EXECUTION_SUCCEEDED: {
            "agent_id": _ID,
            "execution_id": _ID,
            "grant_id": _ID,
            "attempt_count": _COUNT,
            "simulator_reference": _pattern(_SIMULATOR_REFERENCE, "a simulator reference"),
            "reservation_id": _ID,
            "reservation_status": _one_of(ReservationStatus.COMMITTED),
            "settled_by": _SETTLED_BY,
        },
        EventType.EXECUTION_FAILED: {
            "agent_id": _ID,
            "execution_id": _ID,
            "grant_id": _ID,
            "attempt_count": _COUNT,
            "failure_code": _one_of(*FailureCode),
            "reservation_id": _ID,
            "reservation_status": _one_of(ReservationStatus.RELEASED),
            "settled_by": _SETTLED_BY,
        },
        EventType.EXECUTION_RECONCILIATION_REQUIRED: {
            "agent_id": _ID,
            "execution_id": _ID,
            "grant_id": _ID,
            "attempt_count": _COUNT,
            # Nullable (ADR-157): the event's shape never blocks TX-B from recording an
            # uncertain outcome whose stored code is null.
            "last_error_code": _nullable(_one_of(*AttemptErrorCode)),
        },
    }
)

PAYLOAD_MEMBERS: Final[Mapping[EventType, frozenset[str]]] = MappingProxyType(
    {event_type: frozenset(rules) for event_type, rules in MEMBER_RULES.items()}
)
"""The §20.4 allow-list per type, version 1."""

# Pairs that are null together: a missing grant has no grant status, and so on (§20.4).
_NULL_TOGETHER: Final[Mapping[EventType, tuple[tuple[str, str], ...]]] = MappingProxyType(
    {
        EventType.PURCHASE_REQUEST_DENIED: (("grant_id", "grant_status"),),
        EventType.PURCHASE_REQUEST_CANCELLED: (("grant_id", "grant_status"),),
        EventType.PURCHASE_REQUEST_EXPIRED: (
            ("grant_id", "grant_status"),
            ("reservation_id", "reservation_status"),
        ),
    }
)


def _check_json_safe(value: object) -> None:
    """No float or NaN anywhere, only JSON types, and no secret-shaped string or key."""
    if value is None or isinstance(value, bool) or type(value) is int:
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise InvalidPayload("a string is not valid UTF-8 text") from None
        if contains_secret_prefix(value):
            raise InvalidPayload("a string holds a secret prefix")
        return
    if isinstance(value, list):
        for item in value:
            _check_json_safe(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise InvalidPayload("an object key must be a string")
            _check_json_safe(key)
            _check_json_safe(item)
        return
    raise InvalidPayload(f"a payload value may not be a {type(value).__name__}")


def validate_payload(event_type: EventType, payload: Mapping[str, object]) -> None:
    """Raise ``InvalidPayload`` unless ``payload`` is exactly a version-1 payload of
    ``event_type``. Used by every builder and by ``envelope.decode``."""
    if not isinstance(payload, Mapping):
        raise InvalidPayload("a payload must be a JSON object")
    payload = dict(payload)
    _check_json_safe(payload)
    rules = MEMBER_RULES[event_type]
    members = frozenset(payload)
    if members != PAYLOAD_MEMBERS[event_type]:
        raise InvalidPayload(
            f"{event_type.value} members differ from the catalogue: "
            f"missing {sorted(PAYLOAD_MEMBERS[event_type] - members)}, "
            f"extra {len(members - PAYLOAD_MEMBERS[event_type])}"
        )
    for name, rule in rules.items():
        try:
            rule(payload[name])
        except InvalidPayload as error:
            raise InvalidPayload(f"{event_type.value}.{name} {error}") from None
    for first, second in _NULL_TOGETHER.get(event_type, ()):
        if (payload[first] is None) != (payload[second] is None):
            raise InvalidPayload(f"{event_type.value}: {first} and {second} are null together")
    if event_type is EventType.PURCHASE_REQUEST_CANCELLED and (
        (payload["source"] == "grant_revoke") != (payload["revoked_by"] is not None)
    ):
        raise InvalidPayload("purchase_request.cancelled: revoked_by is set for grant_revoke only")
    # Compact JSON is never longer than PostgreSQL's jsonb text (which adds ", " and ": "), so
    # this is a lower estimate of what the database measures; its CHECK is the exact backstop.
    compact = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if len(compact.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise InvalidPayload("a payload is larger than 16 KiB")


@dataclass(frozen=True, slots=True)
class EventDraft:
    """A builder's output: everything of an outbox row but the identifiers and instant the
    unit of work adds (``event_id``, ``correlation_id``, ``trace_context``, ``created_at``;
    DATA_MODEL §20.5)."""

    event_type: EventType
    schema_version: int
    tenant_id: UUID
    aggregate_type: AggregateType
    aggregate_id: UUID
    topic: Topic
    payload: Mapping[str, JsonValue]


def draft_event(
    event_type: EventType,
    *,
    tenant_id: UUID,
    aggregate_id: UUID,
    payload: Mapping[str, JsonValue],
) -> EventDraft:
    """The one place a draft is made: topic, aggregate and version from the catalogue, payload
    checked against the allow-list. Every typed builder below ends here."""
    if not isinstance(event_type, EventType):
        raise InvalidPayload("unknown event type")
    if not isinstance(tenant_id, UUID) or not isinstance(aggregate_id, UUID):
        raise InvalidPayload("tenant_id and aggregate_id must be UUIDs")
    copied = dict(payload)
    validate_payload(event_type, copied)
    return EventDraft(
        event_type=event_type,
        schema_version=CURRENT_VERSION[event_type],
        tenant_id=tenant_id,
        aggregate_type=AGGREGATE_FOR[event_type],
        aggregate_id=aggregate_id,
        topic=TOPIC_FOR[event_type],
        payload=MappingProxyType(copied),
    )


def _status(value: object) -> str:
    """A ``StrEnum`` member as its value; any other text goes on to the member's rule."""
    if not isinstance(value, str):
        raise InvalidPayload(f"a status or code must be text, not {type(value).__name__}")
    return str(value)


@dataclass(frozen=True, slots=True)
class RequestedAmount:
    """A purchase request's amount as stored. A ``DENY`` may carry a currency no budget
    supports (``CURRENCY_NOT_ALLOWED``), which ``PurchaseAmount`` refuses, so
    ``purchase_request.created`` also takes this; the member rules still check both values."""

    amount_minor: int
    currency: str


def _amount_members(amount: PurchaseAmount | RequestedAmount) -> dict[str, JsonValue]:
    if not isinstance(amount, PurchaseAmount | RequestedAmount):
        raise InvalidPayload("an amount must be a PurchaseAmount or a RequestedAmount")
    return {"amount_minor": amount.amount_minor, "currency": amount.currency}


# ---- builders, one per type (§20.4) ----


def policy_version_created(
    *,
    tenant_id: UUID,
    agent_id: UUID,
    policy_id: UUID,
    policy_version_id: UUID,
    version: int,
    effective_at: datetime,
) -> EventDraft:
    return draft_event(
        EventType.POLICY_VERSION_CREATED,
        tenant_id=tenant_id,
        aggregate_id=policy_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "policy_id": _uuid_text(policy_id),
            "policy_version_id": _uuid_text(policy_version_id),
            "version": version,
            "effective_at": format_instant(effective_at),
        },
    )


@dataclass(frozen=True, slots=True)
class CreatedReservation:
    """The ``reservation`` member of ``purchase_request.created`` (status is always ``HELD``)."""

    reservation_id: UUID
    budget_period: date


def purchase_request_created(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    merchant_id: str,
    amount: PurchaseAmount | RequestedAmount,
    decision: Decision,
    reason_codes: Sequence[ReasonCode],
    policy_version_id: UUID | None,
    status: PurchaseStatus,
    expires_at: datetime | None,
    reservation: CreatedReservation | None,
) -> EventDraft:
    reservation_member: JsonValue = None
    if reservation is not None:
        if not isinstance(reservation, CreatedReservation):
            raise InvalidPayload("reservation must be a CreatedReservation")
        reservation_member = {
            "reservation_id": _uuid_text(reservation.reservation_id),
            "status": ReservationStatus.HELD.value,
            "budget_period": _format_date(reservation.budget_period),
        }
    return draft_event(
        EventType.PURCHASE_REQUEST_CREATED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "merchant_id": merchant_id,
            **_amount_members(amount),
            "decision": _status(decision),
            "reason_codes": [_status(code) for code in reason_codes],
            "policy_version_id": _optional_uuid_text(policy_version_id),
            "status": _status(status),
            "expires_at": None if expires_at is None else format_instant(expires_at),
            "reservation": reservation_member,
        },
    )


def purchase_request_approved(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    approval_id: UUID,
    revalidation_decision: Decision,
    revalidation_policy_version_id: UUID,
) -> EventDraft:
    return draft_event(
        EventType.PURCHASE_REQUEST_APPROVED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "approval_id": _uuid_text(approval_id),
            "from_status": PurchaseStatus.PENDING_APPROVAL.value,
            "status": PurchaseStatus.APPROVED.value,
            "revalidation_decision": _status(revalidation_decision),
            "revalidation_policy_version_id": _uuid_text(revalidation_policy_version_id),
        },
    )


DenialSource = Literal[
    "approval_deny", "approval_revalidation", "issue_revalidation", "execute_revalidation"
]


def purchase_request_denied(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    from_status: PurchaseStatus,
    source: DenialSource,
    approval_id: UUID | None,
    reason_codes: Sequence[ReasonCode],
    policy_version_id: UUID | None,
    reservation_id: UUID,
    grant_id: UUID | None,
) -> EventDraft:
    """The hold is ``RELEASED``; a grant, when one existed, is ``REVOKED``."""
    return draft_event(
        EventType.PURCHASE_REQUEST_DENIED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "from_status": _status(from_status),
            "status": PurchaseStatus.DENIED.value,
            "source": _status(source),
            "approval_id": _optional_uuid_text(approval_id),
            "reason_codes": [_status(code) for code in reason_codes],
            "policy_version_id": _optional_uuid_text(policy_version_id),
            "reservation_id": _uuid_text(reservation_id),
            "reservation_status": ReservationStatus.RELEASED.value,
            "grant_id": _optional_uuid_text(grant_id),
            "grant_status": None if grant_id is None else GrantStatus.REVOKED.value,
        },
    )


CancellationSource = Literal["grant_revoke", "issue_approval_required", "execute_approval_required"]


def purchase_request_cancelled(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    from_status: PurchaseStatus,
    source: CancellationSource,
    revoked_by: Literal["agent", "human"] | None,
    grant_id: UUID | None,
    reservation_id: UUID,
) -> EventDraft:
    """The hold is ``RELEASED``; a grant, when one existed, is ``REVOKED``. ``revoked_by`` is
    the principal kind for ``grant_revoke`` only, never its identity."""
    return draft_event(
        EventType.PURCHASE_REQUEST_CANCELLED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "from_status": _status(from_status),
            "status": PurchaseStatus.CANCELLED.value,
            "source": _status(source),
            "revoked_by": None if revoked_by is None else _status(revoked_by),
            "grant_id": _optional_uuid_text(grant_id),
            "grant_status": None if grant_id is None else GrantStatus.REVOKED.value,
            "reservation_id": _uuid_text(reservation_id),
            "reservation_status": ReservationStatus.RELEASED.value,
        },
    )


ExpirySourceName = Literal["janitor", "approval_call", "issue_call", "revoke_call"]


def purchase_request_expired(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    from_status: PurchaseStatus,
    source: ExpirySourceName,
    reservation_id: UUID | None,
    reservation_status: ReservationStatus | None,
    grant_id: UUID | None,
) -> EventDraft:
    """``reservation_status`` is ``EXPIRED``, or the found status for a pre-M4 row; both
    reservation members are null for an M2-era request. A grant, when one existed, is
    ``EXPIRED``."""
    return draft_event(
        EventType.PURCHASE_REQUEST_EXPIRED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "from_status": _status(from_status),
            "status": PurchaseStatus.EXPIRED.value,
            "source": _status(source),
            "reservation_id": _optional_uuid_text(reservation_id),
            "reservation_status": None
            if reservation_status is None
            else _status(reservation_status),
            "grant_id": _optional_uuid_text(grant_id),
            "grant_status": None if grant_id is None else GrantStatus.EXPIRED.value,
        },
    )


def grant_issued(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    grant_id: UUID,
    expires_at: datetime,
    merchant_id: str,
    amount: PurchaseAmount,
) -> EventDraft:
    return draft_event(
        EventType.GRANT_ISSUED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "grant_id": _uuid_text(grant_id),
            "from_status": PurchaseStatus.APPROVED.value,
            "status": PurchaseStatus.AUTHORIZED.value,
            "expires_at": format_instant(expires_at),
            "merchant_id": merchant_id,
            **_amount_members(amount),
        },
    )


def execution_requested(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    execution_id: UUID,
    grant_id: UUID,
    merchant_id: str,
    amount: PurchaseAmount,
) -> EventDraft:
    return draft_event(
        EventType.EXECUTION_REQUESTED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "execution_id": _uuid_text(execution_id),
            "grant_id": _uuid_text(grant_id),
            "merchant_id": merchant_id,
            **_amount_members(amount),
        },
    )


SettledBy = Literal["worker", "operator"]


def execution_succeeded(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    execution_id: UUID,
    grant_id: UUID,
    attempt_count: int,
    simulator_reference: str,
    reservation_id: UUID,
    settled_by: SettledBy,
) -> EventDraft:
    """The hold is ``COMMITTED``."""
    return draft_event(
        EventType.EXECUTION_SUCCEEDED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "execution_id": _uuid_text(execution_id),
            "grant_id": _uuid_text(grant_id),
            "attempt_count": attempt_count,
            "simulator_reference": simulator_reference,
            "reservation_id": _uuid_text(reservation_id),
            "reservation_status": ReservationStatus.COMMITTED.value,
            "settled_by": _status(settled_by),
        },
    )


def execution_failed(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    execution_id: UUID,
    grant_id: UUID,
    attempt_count: int,
    failure_code: FailureCode,
    reservation_id: UUID,
    settled_by: SettledBy,
) -> EventDraft:
    """The hold is ``RELEASED``."""
    return draft_event(
        EventType.EXECUTION_FAILED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "execution_id": _uuid_text(execution_id),
            "grant_id": _uuid_text(grant_id),
            "attempt_count": attempt_count,
            "failure_code": _status(failure_code),
            "reservation_id": _uuid_text(reservation_id),
            "reservation_status": ReservationStatus.RELEASED.value,
            "settled_by": _status(settled_by),
        },
    )


def execution_reconciliation_required(
    *,
    tenant_id: UUID,
    purchase_request_id: UUID,
    agent_id: UUID,
    execution_id: UUID,
    grant_id: UUID,
    attempt_count: int,
    last_error_code: AttemptErrorCode | None,
) -> EventDraft:
    """``last_error_code`` is the stored code, ``None`` when the row has none (ADR-157)."""
    return draft_event(
        EventType.EXECUTION_RECONCILIATION_REQUIRED,
        tenant_id=tenant_id,
        aggregate_id=purchase_request_id,
        payload={
            "agent_id": _uuid_text(agent_id),
            "execution_id": _uuid_text(execution_id),
            "grant_id": _uuid_text(grant_id),
            "attempt_count": attempt_count,
            "last_error_code": None if last_error_code is None else _status(last_error_code),
        },
    )
