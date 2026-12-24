"""The pure events package (M6-02b; ADR-138, ADR-139, ADR-141, ADR-142; DATA_MODEL §20.4).

Builders emit exactly their §20.4 members and refuse extras, floats and secret-shaped text;
``decode(encode(e)) == e`` for every type; ``decode`` refuses every malformed envelope; topic and
aggregate per type equal the database's ``outbox_events_topic_matches_type`` table.
"""

from __future__ import annotations

import inspect
import json
import random
import re
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import pytest
from hypothesis import given
from hypothesis import settings as hypothesis_settings
from hypothesis import strategies as st

from agentpay.domain.execution import AttemptErrorCode, FailureCode
from agentpay.domain.money import BIGINT_MAX, PurchaseAmount
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus
from agentpay.events import payloads
from agentpay.events.backoff import CONSUMER_BACKOFF, PUBLISHER_BACKOFF, Backoff
from agentpay.events.catalogue import (
    AGGREGATE_FOR,
    TOPIC_FOR,
    TOPIC_PARTITIONS,
    EventType,
    Topic,
    partition_key,
)
from agentpay.events.envelope import (
    ENVELOPE_MEMBERS,
    Envelope,
    InvalidEnvelope,
    UnsupportedSchemaVersion,
    decode,
    encode,
    kafka_headers,
)
from agentpay.events.payloads import (
    PAYLOAD_MEMBERS,
    CreatedReservation,
    EventDraft,
    InvalidPayload,
    draft_event,
    validate_payload,
)

TENANT = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a10")
REQUEST = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a11")
AGENT = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a12")
OTHER = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a13")
GRANT = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a14")
EVENT_ID = UUID("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a15")
NOW = datetime(2026, 12, 24, 10, 21, 3, 123456, tzinfo=UTC)
AMOUNT = PurchaseAmount(6_499_900, "INR")
SIM_REF = "sim_01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a16"

# The database's outbox_events_topic_matches_type CHECK, written out (DATA_MODEL §20.3).
EXPECTED_ROUTING = {
    "policy.version_created": ("agentpay.policies.v1", "spending_policy"),
    "purchase_request.created": ("agentpay.purchase-requests.v1", "purchase_request"),
    "purchase_request.approved": ("agentpay.purchase-requests.v1", "purchase_request"),
    "purchase_request.denied": ("agentpay.purchase-requests.v1", "purchase_request"),
    "purchase_request.cancelled": ("agentpay.purchase-requests.v1", "purchase_request"),
    "purchase_request.expired": ("agentpay.purchase-requests.v1", "purchase_request"),
    "grant.issued": ("agentpay.purchase-requests.v1", "purchase_request"),
    "execution.requested": ("agentpay.executions.v1", "purchase_request"),
    "execution.succeeded": ("agentpay.executions.v1", "purchase_request"),
    "execution.failed": ("agentpay.executions.v1", "purchase_request"),
    "execution.reconciliation_required": ("agentpay.executions.v1", "purchase_request"),
}

# DATA_MODEL §20.4, written out so a change to the catalogue has to change this table too.
EXPECTED_MEMBERS = {
    "policy.version_created": {"policy_id", "policy_version_id", "version", "effective_at"},
    "purchase_request.created": {
        "merchant_id", "amount_minor", "currency", "decision", "reason_codes",
        "policy_version_id", "status", "expires_at", "reservation",
    },
    "purchase_request.approved": {
        "approval_id", "from_status", "status", "revalidation_decision",
        "revalidation_policy_version_id",
    },
    "purchase_request.denied": {
        "from_status", "status", "source", "approval_id", "reason_codes", "policy_version_id",
        "reservation_id", "reservation_status", "grant_id", "grant_status",
    },
    "purchase_request.cancelled": {
        "from_status", "status", "source", "revoked_by", "grant_id", "grant_status",
        "reservation_id", "reservation_status",
    },
    "purchase_request.expired": {
        "from_status", "status", "source", "reservation_id", "reservation_status", "grant_id",
        "grant_status",
    },
    "grant.issued": {
        "grant_id", "from_status", "status", "expires_at", "merchant_id", "amount_minor",
        "currency",
    },
    "execution.requested": {"execution_id", "grant_id", "merchant_id", "amount_minor", "currency"},
    "execution.succeeded": {
        "execution_id", "grant_id", "attempt_count", "simulator_reference", "reservation_id",
        "reservation_status", "settled_by",
    },
    "execution.failed": {
        "execution_id", "grant_id", "attempt_count", "failure_code", "reservation_id",
        "reservation_status", "settled_by",
    },
    "execution.reconciliation_required": {
        "execution_id", "grant_id", "attempt_count", "last_error_code",
    },
}  # fmt: skip

# ADR-138 (3): never in a payload. Matched as substrings of every member and parameter name.
FORBIDDEN_NAME_PARTS = (
    "token", "hash", "key", "purpose", "description", "note", "issuer", "subject", "approver",
    "human_id", "principal", "secret", "password", "pepper", "credential", "idempotency",
)  # fmt: skip

BUILDERS: dict[EventType, Callable[..., EventDraft]] = {
    EventType.POLICY_VERSION_CREATED: payloads.policy_version_created,
    EventType.PURCHASE_REQUEST_CREATED: payloads.purchase_request_created,
    EventType.PURCHASE_REQUEST_APPROVED: payloads.purchase_request_approved,
    EventType.PURCHASE_REQUEST_DENIED: payloads.purchase_request_denied,
    EventType.PURCHASE_REQUEST_CANCELLED: payloads.purchase_request_cancelled,
    EventType.PURCHASE_REQUEST_EXPIRED: payloads.purchase_request_expired,
    EventType.GRANT_ISSUED: payloads.grant_issued,
    EventType.EXECUTION_REQUESTED: payloads.execution_requested,
    EventType.EXECUTION_SUCCEEDED: payloads.execution_succeeded,
    EventType.EXECUTION_FAILED: payloads.execution_failed,
    EventType.EXECUTION_RECONCILIATION_REQUIRED: payloads.execution_reconciliation_required,
}

# One valid call per type (fixed values); the Hypothesis strategies below vary them.
EXAMPLE_ARGUMENTS: dict[EventType, dict[str, Any]] = {
    EventType.POLICY_VERSION_CREATED: {
        "tenant_id": TENANT, "agent_id": AGENT, "policy_id": OTHER, "policy_version_id": GRANT,
        "version": 3, "effective_at": NOW,
    },
    EventType.PURCHASE_REQUEST_CREATED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "merchant_id": "merchant-flipkart-demo", "amount": AMOUNT,
        "decision": Decision.AUTHORIZE, "reason_codes": [], "policy_version_id": OTHER,
        "status": PurchaseStatus.APPROVED, "expires_at": NOW + timedelta(hours=1),
        "reservation": CreatedReservation(GRANT, date(2026, 12, 24)),
    },
    EventType.PURCHASE_REQUEST_APPROVED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "approval_id": OTHER, "revalidation_decision": Decision.REQUIRE_HUMAN_APPROVAL,
        "revalidation_policy_version_id": GRANT,
    },
    EventType.PURCHASE_REQUEST_DENIED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "from_status": PurchaseStatus.PENDING_APPROVAL, "source": "approval_deny",
        "approval_id": OTHER, "reason_codes": [], "policy_version_id": None,
        "reservation_id": GRANT, "grant_id": None,
    },
    EventType.PURCHASE_REQUEST_CANCELLED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "from_status": PurchaseStatus.AUTHORIZED, "source": "grant_revoke", "revoked_by": "human",
        "grant_id": GRANT, "reservation_id": OTHER,
    },
    EventType.PURCHASE_REQUEST_EXPIRED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "from_status": PurchaseStatus.AUTHORIZED, "source": "janitor", "reservation_id": OTHER,
        "reservation_status": ReservationStatus.EXPIRED, "grant_id": GRANT,
    },
    EventType.GRANT_ISSUED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "grant_id": GRANT, "expires_at": NOW + timedelta(minutes=5),
        "merchant_id": "merchant-flipkart-demo", "amount": AMOUNT,
    },
    EventType.EXECUTION_REQUESTED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "execution_id": OTHER, "grant_id": GRANT, "merchant_id": "merchant-flipkart-demo",
        "amount": AMOUNT,
    },
    EventType.EXECUTION_SUCCEEDED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "execution_id": OTHER, "grant_id": GRANT, "attempt_count": 1,
        "simulator_reference": SIM_REF, "reservation_id": EVENT_ID, "settled_by": "worker",
    },
    EventType.EXECUTION_FAILED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "execution_id": OTHER, "grant_id": GRANT, "attempt_count": 2,
        "failure_code": FailureCode.MERCHANT_DECLINED, "reservation_id": EVENT_ID,
        "settled_by": "operator",
    },
    EventType.EXECUTION_RECONCILIATION_REQUIRED: {
        "tenant_id": TENANT, "purchase_request_id": REQUEST, "agent_id": AGENT,
        "execution_id": OTHER, "grant_id": GRANT, "attempt_count": 5,
        "last_error_code": AttemptErrorCode.TIMEOUT,
    },
}  # fmt: skip


def example(event_type: EventType) -> EventDraft:
    return BUILDERS[event_type](**EXAMPLE_ARGUMENTS[event_type])


def envelope_of(draft: EventDraft, correlation_id: str = "c0ffee-42") -> Envelope:
    return Envelope.from_draft(
        draft, event_id=EVENT_ID, occurred_at=NOW, correlation_id=correlation_id
    )


def example_document(event_type: EventType = EventType.EXECUTION_REQUESTED) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(encode(envelope_of(example(event_type))))
    return document


def as_bytes(document: object) -> bytes:
    return json.dumps(document).encode("utf-8")


ALL_TYPES = list(EventType)


# ---- catalogue ----


def test_the_catalogue_has_exactly_the_eleven_adr_138_types() -> None:
    assert {event_type.value for event_type in EventType} == set(EXPECTED_ROUTING)


@pytest.mark.parametrize("event_type", ALL_TYPES)
def test_topic_and_aggregate_per_type_match_the_database_check(event_type: EventType) -> None:
    topic, aggregate = EXPECTED_ROUTING[event_type.value]
    assert TOPIC_FOR[event_type].value == topic
    assert AGGREGATE_FOR[event_type].value == aggregate
    draft = example(event_type)
    assert (draft.topic.value, draft.aggregate_type.value) == (topic, aggregate)


def test_topic_partitions_are_the_adr_139_counts() -> None:
    assert {topic.value: count for topic, count in TOPIC_PARTITIONS.items()} == {
        "agentpay.purchase-requests.v1": 3,
        "agentpay.executions.v1": 3,
        "agentpay.policies.v1": 1,
        "agentpay.dlq.v1": 1,
    }


def test_the_key_is_the_lower_case_hyphenated_aggregate_id() -> None:
    upper = UUID("01941A2B-7C3D-7E4F-8A5B-6C7D8E9F0A11")
    assert partition_key(upper) == "01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a11"
    with pytest.raises(TypeError):
        partition_key("01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a11")  # type: ignore[arg-type]


def test_policy_events_are_keyed_by_policy_and_others_by_purchase_request() -> None:
    policy = envelope_of(example(EventType.POLICY_VERSION_CREATED))
    assert policy.key == str(OTHER) and policy.topic is Topic.POLICIES
    for event_type in ALL_TYPES:
        if event_type is not EventType.POLICY_VERSION_CREATED:
            assert envelope_of(example(event_type)).key == str(REQUEST)


# ---- builders: members ----


@pytest.mark.parametrize("event_type", ALL_TYPES)
def test_every_builder_emits_exactly_its_members(event_type: EventType) -> None:
    expected = EXPECTED_MEMBERS[event_type.value] | {"agent_id"}
    assert PAYLOAD_MEMBERS[event_type] == expected
    draft = example(event_type)
    assert set(draft.payload) == expected
    assert draft.schema_version == 1
    assert draft.tenant_id == TENANT


@pytest.mark.parametrize("event_type", ALL_TYPES)
def test_no_member_or_builder_parameter_names_a_forbidden_field(event_type: EventType) -> None:
    names = set(PAYLOAD_MEMBERS[event_type]) | set(
        inspect.signature(BUILDERS[event_type]).parameters
    )
    names |= {"reservation_id", "status", "budget_period"}  # the nested reservation object
    offending = {name for name in names for part in FORBIDDEN_NAME_PARTS if part in name}
    assert offending == set()


@pytest.mark.parametrize("event_type", ALL_TYPES)
@pytest.mark.parametrize(
    "extra", ["purpose", "description", "note", "grant_token", "token_hash", "issuer", "x"]
)
def test_draft_event_refuses_an_extra_member(event_type: EventType, extra: str) -> None:
    payload = dict(example(event_type).payload)
    payload[extra] = "value"
    with pytest.raises(InvalidPayload, match="members differ"):
        draft_event(event_type, tenant_id=TENANT, aggregate_id=REQUEST, payload=payload)


@pytest.mark.parametrize("event_type", ALL_TYPES)
def test_a_typed_builder_has_no_parameter_for_an_extra_member(event_type: EventType) -> None:
    with pytest.raises(TypeError):
        BUILDERS[event_type](**EXAMPLE_ARGUMENTS[event_type], purpose="buy a laptop")


@pytest.mark.parametrize("event_type", ALL_TYPES)
def test_draft_event_refuses_a_missing_member(event_type: EventType) -> None:
    payload = dict(example(event_type).payload)
    del payload["agent_id"]
    with pytest.raises(InvalidPayload, match="members differ"):
        draft_event(event_type, tenant_id=TENANT, aggregate_id=REQUEST, payload=payload)


@pytest.mark.parametrize("event_type", ALL_TYPES)
def test_draft_event_refuses_a_float_in_any_member(event_type: EventType) -> None:
    for name in PAYLOAD_MEMBERS[event_type]:
        payload = dict(example(event_type).payload)
        payload[name] = 1.0
        with pytest.raises(InvalidPayload, match="float"):
            draft_event(event_type, tenant_id=TENANT, aggregate_id=REQUEST, payload=payload)


def test_a_float_nested_in_the_reservation_is_refused() -> None:
    payload = dict(example(EventType.PURCHASE_REQUEST_CREATED).payload)
    payload["reservation"] = {**payload["reservation"], "budget_period": float("nan")}  # type: ignore[dict-item]
    with pytest.raises(InvalidPayload, match="float"):
        draft_event(
            EventType.PURCHASE_REQUEST_CREATED,
            tenant_id=TENANT,
            aggregate_id=REQUEST,
            payload=payload,
        )


@pytest.mark.parametrize("event_type", ALL_TYPES)
@pytest.mark.parametrize(
    "secret",
    [
        "agp_live_abc",
        "grt_abc",
        "xxAGP_yy",
        "GrT_1",
        "ag\u00adp_hidden",  # soft hyphen (ADR-090 folding)
        "gr\u200dt_hidden",  # zero-width joiner
        "\uff47\uff52\uff54\uff3fwide",  # full-width letters and low line (NFKC)
    ],
)
def test_draft_event_refuses_a_secret_shaped_string_in_any_member(
    event_type: EventType, secret: str
) -> None:
    for name in PAYLOAD_MEMBERS[event_type]:
        payload = dict(example(event_type).payload)
        payload[name] = secret
        with pytest.raises(InvalidPayload, match="secret prefix"):
            draft_event(event_type, tenant_id=TENANT, aggregate_id=REQUEST, payload=payload)


def test_a_secret_shaped_object_key_is_refused() -> None:
    payload = dict(example(EventType.PURCHASE_REQUEST_CREATED).payload)
    payload["reservation"] = {"agp_x": 1}
    with pytest.raises(InvalidPayload, match="secret prefix"):
        draft_event(
            EventType.PURCHASE_REQUEST_CREATED,
            tenant_id=TENANT,
            aggregate_id=REQUEST,
            payload=payload,
        )


def test_a_builder_refuses_a_secret_shaped_merchant_id() -> None:
    arguments = {**EXAMPLE_ARGUMENTS[EventType.EXECUTION_REQUESTED], "merchant_id": "grt_abc"}
    with pytest.raises(InvalidPayload, match="secret prefix"):
        payloads.execution_requested(**arguments)


@pytest.mark.parametrize(
    ("event_type", "member", "value"),
    [
        (EventType.EXECUTION_REQUESTED, "amount_minor", True),
        (EventType.EXECUTION_REQUESTED, "amount_minor", 0),
        (EventType.EXECUTION_REQUESTED, "amount_minor", BIGINT_MAX + 1),
        (EventType.EXECUTION_REQUESTED, "amount_minor", "6499900"),
        (EventType.EXECUTION_REQUESTED, "currency", "inr"),
        (EventType.EXECUTION_REQUESTED, "merchant_id", "Merchant"),
        (EventType.EXECUTION_REQUESTED, "grant_id", str(GRANT).upper()),
        (EventType.EXECUTION_REQUESTED, "grant_id", None),
        (EventType.EXECUTION_SUCCEEDED, "attempt_count", 0),
        (EventType.EXECUTION_SUCCEEDED, "settled_by", "api"),
        (EventType.EXECUTION_SUCCEEDED, "simulator_reference", "free text from the simulator"),
        (EventType.EXECUTION_FAILED, "failure_code", "SOMETHING_ELSE"),
        (EventType.EXECUTION_FAILED, "reservation_status", "COMMITTED"),
        (EventType.PURCHASE_REQUEST_CREATED, "reason_codes", ["NOT_A_REASON"]),
        (EventType.PURCHASE_REQUEST_CREATED, "reason_codes", "AGENT_SUSPENDED"),
        (EventType.PURCHASE_REQUEST_CREATED, "status", "EXECUTING"),
        (EventType.PURCHASE_REQUEST_CREATED, "expires_at", "2026-12-24T10:21:03Z"),
        (EventType.PURCHASE_REQUEST_CREATED, "expires_at", "2026-12-24T10:21:03.123456+00:00"),
        (EventType.PURCHASE_REQUEST_CREATED, "expires_at", "2026-02-30T10:21:03.123456Z"),
        (EventType.PURCHASE_REQUEST_CREATED, "reservation", {"reservation_id": str(GRANT)}),
        (
            EventType.PURCHASE_REQUEST_CREATED,
            "reservation",
            {"reservation_id": str(GRANT), "status": "COMMITTED", "budget_period": "2026-12-24"},
        ),
        (
            EventType.PURCHASE_REQUEST_CREATED,
            "reservation",
            {"reservation_id": str(GRANT), "status": "HELD", "budget_period": "2026-13-01"},
        ),
        (EventType.PURCHASE_REQUEST_DENIED, "source", "janitor"),
        (EventType.PURCHASE_REQUEST_DENIED, "grant_status", "REVOKED"),  # grant_id is null
        (EventType.PURCHASE_REQUEST_CANCELLED, "revoked_by", None),  # source is grant_revoke
        (EventType.PURCHASE_REQUEST_CANCELLED, "revoked_by", "operator"),
        (EventType.PURCHASE_REQUEST_EXPIRED, "reservation_id", None),  # status still set
        (EventType.POLICY_VERSION_CREATED, "version", 0),
        # Null is allowed (ADR-157); a string outside AttemptErrorCode is not.
        (EventType.EXECUTION_RECONCILIATION_REQUIRED, "last_error_code", "NOT_A_CODE"),
    ],
)
def test_a_member_of_the_wrong_type_or_value_is_refused(
    event_type: EventType, member: str, value: object
) -> None:
    payload = dict(example(event_type).payload)
    payload[member] = value  # type: ignore[assignment]
    with pytest.raises(InvalidPayload):
        draft_event(event_type, tenant_id=TENANT, aggregate_id=REQUEST, payload=payload)


def test_reconciliation_required_accepts_a_null_code_and_refuses_an_unknown_one() -> None:
    """ADR-157: ``last_error_code`` is nullable, at build and at decode; still enum-only."""
    draft = payloads.execution_reconciliation_required(
        **{
            **EXAMPLE_ARGUMENTS[EventType.EXECUTION_RECONCILIATION_REQUIRED],
            "last_error_code": None,
        }
    )
    assert draft.payload["last_error_code"] is None
    validate_payload(EventType.EXECUTION_RECONCILIATION_REQUIRED, draft.payload)
    payload = dict(draft.payload)
    payload["last_error_code"] = "timeout"  # not an AttemptErrorCode value
    with pytest.raises(InvalidPayload):
        validate_payload(EventType.EXECUTION_RECONCILIATION_REQUIRED, payload)


def test_null_members_where_stated_are_accepted() -> None:
    created = payloads.purchase_request_created(
        **{
            **EXAMPLE_ARGUMENTS[EventType.PURCHASE_REQUEST_CREATED],
            "decision": Decision.DENY,
            "reason_codes": [ReasonCode.POLICY_NOT_CONFIGURED],
            "policy_version_id": None,
            "status": PurchaseStatus.DENIED,
            "expires_at": None,
            "reservation": None,
        }
    )
    assert created.payload["reservation"] is None
    expired = payloads.purchase_request_expired(
        **{
            **EXAMPLE_ARGUMENTS[EventType.PURCHASE_REQUEST_EXPIRED],
            "reservation_id": None,
            "reservation_status": None,
            "grant_id": None,
        }
    )
    assert (expired.payload["reservation_id"], expired.payload["grant_status"]) == (None, None)
    cancelled = payloads.purchase_request_cancelled(
        **{
            **EXAMPLE_ARGUMENTS[EventType.PURCHASE_REQUEST_CANCELLED],
            "source": "issue_approval_required",
            "revoked_by": None,
            "grant_id": None,
        }
    )
    assert cancelled.payload["grant_status"] is None


def test_builders_write_resulting_statuses() -> None:
    denied = payloads.purchase_request_denied(
        **{**EXAMPLE_ARGUMENTS[EventType.PURCHASE_REQUEST_DENIED], "grant_id": GRANT}
    )
    assert denied.payload["status"] == "DENIED"
    assert denied.payload["reservation_status"] == "RELEASED"
    assert denied.payload["grant_status"] == "REVOKED"
    succeeded = example(EventType.EXECUTION_SUCCEEDED)
    assert succeeded.payload["reservation_status"] == "COMMITTED"
    created = example(EventType.PURCHASE_REQUEST_CREATED)
    assert created.payload["reservation"] == {
        "reservation_id": str(GRANT),
        "status": "HELD",
        "budget_period": "2026-12-24",
    }
    assert created.payload["amount_minor"] == 6_499_900
    assert type(created.payload["amount_minor"]) is int


def test_a_naive_instant_is_refused() -> None:
    arguments = {
        **EXAMPLE_ARGUMENTS[EventType.GRANT_ISSUED],
        "expires_at": datetime(2026, 12, 24, 10, 0),
    }
    with pytest.raises(InvalidPayload, match="timezone-aware"):
        payloads.grant_issued(**arguments)


def test_an_instant_in_another_zone_is_written_in_utc() -> None:
    plus_five_thirty = timezone(timedelta(hours=5, minutes=30))
    arguments = {
        **EXAMPLE_ARGUMENTS[EventType.GRANT_ISSUED],
        "expires_at": datetime(2026, 12, 24, 15, 51, 3, 7, tzinfo=plus_five_thirty),
    }
    assert payloads.grant_issued(**arguments).payload["expires_at"] == "2026-12-24T10:21:03.000007Z"


def test_the_draft_payload_cannot_be_changed_after_building() -> None:
    draft = example(EventType.EXECUTION_REQUESTED)
    with pytest.raises(TypeError):
        draft.payload["amount_minor"] = 1  # type: ignore[index]


# ---- envelope round trip ----

uuids = st.uuids()
instants = st.datetimes(
    min_value=datetime(2000, 1, 1),
    max_value=datetime(2200, 1, 1),
    timezones=st.just(UTC),
)
amounts = st.builds(
    PurchaseAmount, st.integers(min_value=1, max_value=BIGINT_MAX), st.sampled_from(["INR", "USD"])
)
merchants = st.from_regex(r"\A[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z")
reason_lists = st.lists(st.sampled_from(list(ReasonCode)), max_size=4)
counts = st.integers(min_value=1, max_value=20)
correlation_ids = st.from_regex(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,60}\Z").filter(
    lambda text: "agp_" not in text.lower() and "grt_" not in text.lower()
)
optional_uuids = st.none() | uuids
common = {"tenant_id": uuids, "purchase_request_id": uuids, "agent_id": uuids}

DRAFTS: dict[EventType, st.SearchStrategy[EventDraft]] = {
    EventType.POLICY_VERSION_CREATED: st.builds(
        payloads.policy_version_created,
        tenant_id=uuids, agent_id=uuids, policy_id=uuids, policy_version_id=uuids,
        version=st.integers(min_value=1, max_value=10_000), effective_at=instants,
    ),
    EventType.PURCHASE_REQUEST_CREATED: st.builds(
        payloads.purchase_request_created,
        **common, merchant_id=merchants, amount=amounts, decision=st.sampled_from(list(Decision)),
        reason_codes=reason_lists, policy_version_id=optional_uuids,
        status=st.sampled_from(
            [PurchaseStatus.DENIED, PurchaseStatus.PENDING_APPROVAL, PurchaseStatus.APPROVED]
        ),
        expires_at=st.none() | instants,
        reservation=st.none() | st.builds(CreatedReservation, uuids, st.dates()),
    ),
    EventType.PURCHASE_REQUEST_APPROVED: st.builds(
        payloads.purchase_request_approved,
        **common, approval_id=uuids, revalidation_decision=st.sampled_from(list(Decision)),
        revalidation_policy_version_id=uuids,
    ),
    EventType.PURCHASE_REQUEST_DENIED: st.builds(
        payloads.purchase_request_denied,
        **common, from_status=st.sampled_from(list(PurchaseStatus)),
        source=st.sampled_from(
            ["approval_deny", "approval_revalidation", "issue_revalidation", "execute_revalidation"]
        ),
        approval_id=optional_uuids, reason_codes=reason_lists, policy_version_id=optional_uuids,
        reservation_id=uuids, grant_id=optional_uuids,
    ),
    EventType.PURCHASE_REQUEST_CANCELLED: st.one_of(
        st.builds(
            payloads.purchase_request_cancelled,
            **common, from_status=st.sampled_from(list(PurchaseStatus)),
            source=st.just("grant_revoke"), revoked_by=st.sampled_from(["agent", "human"]),
            grant_id=optional_uuids, reservation_id=uuids,
        ),
        st.builds(
            payloads.purchase_request_cancelled,
            **common, from_status=st.sampled_from(list(PurchaseStatus)),
            source=st.sampled_from(["issue_approval_required", "execute_approval_required"]),
            revoked_by=st.none(), grant_id=optional_uuids, reservation_id=uuids,
        ),
    ),
    EventType.PURCHASE_REQUEST_EXPIRED: st.one_of(
        st.builds(
            payloads.purchase_request_expired,
            **common, from_status=st.sampled_from(list(PurchaseStatus)),
            source=st.sampled_from(["janitor", "approval_call", "issue_call", "revoke_call"]),
            reservation_id=uuids, reservation_status=st.sampled_from(list(ReservationStatus)),
            grant_id=optional_uuids,
        ),
        st.builds(
            payloads.purchase_request_expired,
            **common, from_status=st.sampled_from(list(PurchaseStatus)),
            source=st.sampled_from(["janitor", "approval_call", "issue_call", "revoke_call"]),
            reservation_id=st.none(), reservation_status=st.none(), grant_id=optional_uuids,
        ),
    ),
    EventType.GRANT_ISSUED: st.builds(
        payloads.grant_issued,
        **common, grant_id=uuids, expires_at=instants, merchant_id=merchants, amount=amounts,
    ),
    EventType.EXECUTION_REQUESTED: st.builds(
        payloads.execution_requested,
        **common, execution_id=uuids, grant_id=uuids, merchant_id=merchants, amount=amounts,
    ),
    EventType.EXECUTION_SUCCEEDED: st.builds(
        payloads.execution_succeeded,
        **common, execution_id=uuids, grant_id=uuids, attempt_count=counts,
        simulator_reference=uuids.map(lambda value: f"sim_{value}"), reservation_id=uuids,
        settled_by=st.sampled_from(["worker", "operator"]),
    ),
    EventType.EXECUTION_FAILED: st.builds(
        payloads.execution_failed,
        **common, execution_id=uuids, grant_id=uuids, attempt_count=counts,
        failure_code=st.sampled_from(list(FailureCode)), reservation_id=uuids,
        settled_by=st.sampled_from(["worker", "operator"]),
    ),
    EventType.EXECUTION_RECONCILIATION_REQUIRED: st.builds(
        payloads.execution_reconciliation_required,
        **common, execution_id=uuids, grant_id=uuids, attempt_count=counts,
        last_error_code=st.one_of(st.none(), st.sampled_from(list(AttemptErrorCode))),
    ),
}  # fmt: skip


def test_every_event_type_has_a_round_trip_strategy() -> None:
    assert set(DRAFTS) == set(EventType)


@pytest.mark.parametrize("event_type", ALL_TYPES)
def test_decode_of_encode_is_the_same_envelope_for_the_example(event_type: EventType) -> None:
    envelope = envelope_of(example(event_type))
    assert decode(encode(envelope)) == envelope


@hypothesis_settings(max_examples=60, deadline=None)
@given(
    draft=st.one_of(*DRAFTS.values()),
    event_id=uuids,
    occurred_at=instants,
    correlation_id=correlation_ids,
)
def test_decode_of_encode_is_the_same_envelope(
    draft: EventDraft, event_id: UUID, occurred_at: datetime, correlation_id: str
) -> None:
    envelope = Envelope.from_draft(
        draft, event_id=event_id, occurred_at=occurred_at, correlation_id=correlation_id
    )
    data = encode(envelope)
    decoded = decode(data)
    assert decoded == envelope
    assert encode(decoded) == data
    document = json.loads(data)
    assert set(document) == ENVELOPE_MEMBERS
    assert set(document["payload"]) == PAYLOAD_MEMBERS[draft.event_type]


def test_encode_is_sorted_compact_utf8_json() -> None:
    data = encode(envelope_of(example(EventType.EXECUTION_REQUESTED)))
    text = data.decode("utf-8")
    document = json.loads(text)
    assert text == json.dumps(document, sort_keys=True, separators=(",", ":"))
    assert document["occurred_at"] == "2026-12-24T10:21:03.123456Z"
    assert document["schema_version"] == 1
    assert document["payload"]["amount_minor"] == 6_499_900


def test_the_envelope_is_in_utc_whatever_zone_it_was_given() -> None:
    plus_one = timezone(timedelta(hours=1))
    envelope = Envelope.from_draft(
        example(EventType.EXECUTION_REQUESTED),
        event_id=EVENT_ID,
        occurred_at=NOW.astimezone(plus_one),
        correlation_id="c-1",
    )
    assert envelope.occurred_at.tzinfo is UTC
    assert decode(encode(envelope)) == envelope


@pytest.mark.parametrize(
    "correlation_id", ["", "-starts-with-dash", "has space", "a" * 129, "x-agp_1", "x-GRT_1"]
)
def test_an_envelope_refuses_a_bad_correlation_id(correlation_id: str) -> None:
    with pytest.raises(InvalidEnvelope, match="correlation"):
        envelope_of(example(EventType.EXECUTION_REQUESTED), correlation_id)


# ---- strict decode ----


def test_decode_accepts_the_example_document() -> None:
    assert decode(as_bytes(example_document())).event_type is EventType.EXECUTION_REQUESTED


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\xff\xfe{}",
        b"not json",
        b"[]",
        b'"a string"',
        b"1",
        b"null",
        "\ufeff{}".encode(),
    ],
)
def test_decode_refuses_what_is_not_a_utf8_json_object(data: bytes) -> None:
    with pytest.raises(InvalidEnvelope):
        decode(data)


def test_decode_refuses_a_non_bytes_value() -> None:
    with pytest.raises(InvalidEnvelope):
        decode(json.dumps(example_document()))  # type: ignore[arg-type]


def test_decode_refuses_a_float_amount() -> None:
    text = as_bytes(example_document()).decode().replace("6499900", "6499900.0")
    with pytest.raises(InvalidEnvelope):
        decode(text.encode())


def test_decode_refuses_an_exponent_amount() -> None:
    text = as_bytes(example_document()).decode().replace("6499900", "6.4999e6")
    with pytest.raises(InvalidEnvelope):
        decode(text.encode())


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_decode_refuses_nan_and_infinity(constant: str) -> None:
    text = as_bytes(example_document()).decode().replace("6499900", constant)
    with pytest.raises(InvalidEnvelope):
        decode(text.encode())


def test_decode_refuses_a_duplicate_envelope_key() -> None:
    text = as_bytes(example_document()).decode()
    duplicated = text[:-1] + ', "schema_version": 1}'
    with pytest.raises(InvalidEnvelope):
        decode(duplicated.encode())


def test_decode_refuses_a_duplicate_payload_key() -> None:
    text = as_bytes(example_document()).decode()
    duplicated = text.replace('"currency": "INR"', '"currency": "INR", "currency": "USD"')
    assert duplicated != text
    with pytest.raises(InvalidEnvelope):
        decode(duplicated.encode())


@pytest.mark.parametrize("member", sorted(ENVELOPE_MEMBERS))
def test_decode_refuses_a_missing_envelope_member(member: str) -> None:
    document = example_document()
    del document[member]
    with pytest.raises(InvalidEnvelope, match="members differ"):
        decode(as_bytes(document))


@pytest.mark.parametrize("extra", ["topic", "trace_context", "grant_token", "x"])
def test_decode_refuses_an_extra_envelope_member(extra: str) -> None:
    document = {**example_document(), extra: "value"}
    with pytest.raises(InvalidEnvelope, match="members differ"):
        decode(as_bytes(document))


@pytest.mark.parametrize("event_type", ["grant.revoked", "EXECUTION.REQUESTED", "", 1, None])
def test_decode_refuses_an_unknown_event_type(event_type: object) -> None:
    document = {**example_document(), "event_type": event_type}
    with pytest.raises(InvalidEnvelope, match="catalogue"):
        decode(as_bytes(document))


@pytest.mark.parametrize("version", [2, 99])
def test_decode_reports_an_unsupported_version_separately(version: int) -> None:
    document = {**example_document(), "schema_version": version}
    with pytest.raises(UnsupportedSchemaVersion) as raised:
        decode(as_bytes(document))
    assert not isinstance(raised.value, InvalidEnvelope)
    assert raised.value.event_type is EventType.EXECUTION_REQUESTED
    assert raised.value.schema_version == version


@pytest.mark.parametrize("version", [0, -1, True, "1", 1.0, None])
def test_decode_refuses_a_malformed_version(version: object) -> None:
    document = {**example_document(), "schema_version": version}
    with pytest.raises(InvalidEnvelope):
        decode(as_bytes(document))


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("event_id", str(EVENT_ID).upper()),
        ("event_id", "not-a-uuid"),
        ("event_id", EVENT_ID.hex),
        ("tenant_id", 7),
        ("aggregate_id", None),
        ("aggregate_type", "spending_policy"),
        ("aggregate_type", "grant"),
        ("occurred_at", "2026-12-24T10:21:03Z"),
        ("occurred_at", "2026-12-24T10:21:03.123456+00:00"),
        ("occurred_at", "2026-12-24 10:21:03.123456Z"),
        ("occurred_at", 1766571663),
        ("correlation_id", "agp_abc"),
        ("correlation_id", "has space"),
        ("correlation_id", 42),
        ("payload", []),
        ("payload", "{}"),
        ("payload", None),
    ],
)
def test_decode_refuses_a_malformed_envelope_member(member: str, value: object) -> None:
    document = {**example_document(), member: value}
    with pytest.raises(InvalidEnvelope):
        decode(as_bytes(document))


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("purpose", "buy a laptop"),
        ("amount_minor", "6499900"),
        ("amount_minor", True),
        ("merchant_id", "grt_abc"),
        ("grant_id", None),
    ],
)
def test_decode_refuses_an_invalid_payload(member: str, value: object) -> None:
    document = example_document()
    document["payload"][member] = value
    with pytest.raises(InvalidEnvelope, match="payload"):
        decode(as_bytes(document))


def test_decode_refuses_a_payload_missing_a_member() -> None:
    document = example_document()
    del document["payload"]["agent_id"]
    with pytest.raises(InvalidEnvelope, match="payload"):
        decode(as_bytes(document))


def test_decode_refuses_deep_nesting_without_crashing() -> None:
    with pytest.raises(InvalidEnvelope):
        decode(b"[" * 100_000 + b"]" * 100_000)


def test_decode_errors_never_quote_the_input() -> None:
    marker = "secret-looking-input-text"
    for data in (marker.encode(), b'{"' + marker.encode() + b'": 1}'):
        with pytest.raises(InvalidEnvelope) as raised:
            decode(data)
        assert marker not in str(raised.value)


# ---- headers ----


def test_kafka_headers_repeat_the_adr_138_members() -> None:
    envelope = envelope_of(example(EventType.EXECUTION_REQUESTED))
    assert kafka_headers(envelope, traceparent=None) == [
        ("event_id", str(EVENT_ID).encode()),
        ("event_type", b"execution.requested"),
        ("schema_version", b"1"),
        ("correlation_id", b"c0ffee-42"),
    ]
    traceparent = "00-" + "a" * 32 + "-" + "b" * 16 + "-01"
    assert kafka_headers(envelope, traceparent=traceparent)[-1] == (
        "traceparent",
        traceparent.encode(),
    )


@pytest.mark.parametrize("traceparent", ["", "01-" + "a" * 32 + "-" + "b" * 16 + "-01", "x"])
def test_kafka_headers_refuse_a_malformed_traceparent(traceparent: str) -> None:
    envelope = envelope_of(example(EventType.EXECUTION_REQUESTED))
    with pytest.raises(ValueError, match="traceparent"):
        kafka_headers(envelope, traceparent=traceparent)


# ---- backoff ----


def test_publisher_and_consumer_backoff_are_the_adr_141_and_142_constants() -> None:
    assert (PUBLISHER_BACKOFF.base_seconds, PUBLISHER_BACKOFF.cap_seconds) == (1.0, 60.0)
    assert (CONSUMER_BACKOFF.base_seconds, CONSUMER_BACKOFF.cap_seconds) == (0.5, 30.0)


@pytest.mark.parametrize(
    ("failures", "publisher", "consumer"),
    [(1, 1.0, 0.5), (2, 2.0, 1.0), (3, 4.0, 2.0), (6, 32.0, 16.0), (7, 60.0, 30.0)],
)
def test_backoff_ceiling_doubles_up_to_the_cap(
    failures: int, publisher: float, consumer: float
) -> None:
    assert PUBLISHER_BACKOFF.ceiling(failures) == publisher
    assert CONSUMER_BACKOFF.ceiling(failures) == consumer


@pytest.mark.parametrize("failures", [50, 1_100, 10**9])
def test_backoff_ceiling_stays_at_the_cap_for_any_count(failures: int) -> None:
    assert PUBLISHER_BACKOFF.ceiling(failures) == 60.0


@hypothesis_settings(max_examples=200)
@given(failures=st.integers(min_value=1, max_value=10_000), seed=st.integers())
def test_backoff_delay_is_full_jitter_within_the_ceiling(failures: int, seed: int) -> None:
    rng = random.Random(seed)  # noqa: S311  # nosec B311 - seeded jitter source, protects nothing
    for backoff in (PUBLISHER_BACKOFF, CONSUMER_BACKOFF):
        delay = backoff.delay(failures, rng)
        assert 0.0 <= delay <= backoff.ceiling(failures)


class _AtBound:
    def uniform(self, a: float, b: float) -> float:
        return b * 1.0000001


def test_backoff_delay_is_clamped_to_the_ceiling() -> None:
    assert PUBLISHER_BACKOFF.delay(1, _AtBound()) == 1.0


@pytest.mark.parametrize("failures", [0, -1, True, 1.0, "1"])
def test_backoff_refuses_a_bad_failure_count(failures: object) -> None:
    with pytest.raises(ValueError, match="failures"):
        PUBLISHER_BACKOFF.ceiling(failures)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("base", "cap"),
    [(0, 1), (-1, 1), (2, 1), (float("nan"), 1), (1, float("inf")), (True, 1), ("1", 2)],
)
def test_backoff_refuses_bad_parameters(base: object, cap: object) -> None:
    with pytest.raises(ValueError, match=re.compile("seconds")):
        Backoff(base_seconds=base, cap_seconds=cap)  # type: ignore[arg-type]
