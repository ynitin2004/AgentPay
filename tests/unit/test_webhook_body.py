"""Webhook bodies are the API_SPEC §21.6.2 whitelist projection, per type (M8-06d; W10).

Each expected ``data`` is written out here member by member from the §21.6.2 table, so a change
to ``build_body`` that adds, drops or renames a member fails. The body is compact ASCII JSON, at
most 8 KiB, and carries none of the never-sent members.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import pytest

from agentpay.domain.execution import AttemptErrorCode, FailureCode
from agentpay.domain.money import PurchaseAmount
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus
from agentpay.events import payloads, webhooks
from agentpay.events.catalogue import EventType
from agentpay.events.envelope import Envelope
from agentpay.events.payloads import CreatedReservation, EventDraft

TENANT = UUID("0194f2a0-0000-7000-8000-000000000001")
REQUEST = UUID("0194f2a0-0000-7000-8000-000000000002")
AGENT = UUID("0194f2a0-0000-7000-8000-000000000003")
GRANT = UUID("0194f2a0-0000-7000-8000-000000000004")
EXECUTION = UUID("0194f2a0-0000-7000-8000-000000000005")
RESERVATION = UUID("0194f2a0-0000-7000-8000-000000000006")
OTHER = UUID("0194f2a0-0000-7000-8000-000000000007")
EVENT_ID = UUID("0194f2a0-0000-7000-8000-0000000000e1")
NOW = datetime(2026, 12, 28, 10, 21, 3, 123456, tzinfo=UTC)
AMOUNT = PurchaseAmount(150_000, "INR")
SIM_REF = "sim_0194f2a0-0000-7000-8000-0000000000aa"

COMMON = {"purchase_request_id": str(REQUEST), "agent_id": str(AGENT)}

DRAFTS: dict[EventType, EventDraft] = {
    EventType.PURCHASE_REQUEST_CREATED: payloads.purchase_request_created(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT,
        merchant_id="cloudco", amount=AMOUNT, decision=Decision.REQUIRE_HUMAN_APPROVAL,
        reason_codes=[ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD], policy_version_id=OTHER,
        status=PurchaseStatus.PENDING_APPROVAL, expires_at=NOW + timedelta(hours=1),
        reservation=CreatedReservation(RESERVATION, date(2026, 12, 28)),
    ),
    EventType.PURCHASE_REQUEST_APPROVED: payloads.purchase_request_approved(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT, approval_id=OTHER,
        revalidation_decision=Decision.REQUIRE_HUMAN_APPROVAL,
        revalidation_policy_version_id=OTHER,
    ),
    EventType.PURCHASE_REQUEST_DENIED: payloads.purchase_request_denied(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT,
        from_status=PurchaseStatus.PENDING_APPROVAL, source="approval_deny", approval_id=OTHER,
        reason_codes=[], policy_version_id=OTHER, reservation_id=RESERVATION, grant_id=None,
    ),
    EventType.PURCHASE_REQUEST_CANCELLED: payloads.purchase_request_cancelled(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT,
        from_status=PurchaseStatus.AUTHORIZED, source="grant_revoke", revoked_by="human",
        grant_id=GRANT, reservation_id=RESERVATION,
    ),
    EventType.PURCHASE_REQUEST_EXPIRED: payloads.purchase_request_expired(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT,
        from_status=PurchaseStatus.AUTHORIZED, source="janitor", reservation_id=RESERVATION,
        reservation_status=ReservationStatus.EXPIRED, grant_id=GRANT,
    ),
    EventType.GRANT_ISSUED: payloads.grant_issued(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT, grant_id=GRANT,
        expires_at=NOW + timedelta(minutes=5), merchant_id="cloudco", amount=AMOUNT,
    ),
    EventType.EXECUTION_REQUESTED: payloads.execution_requested(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT, execution_id=EXECUTION,
        grant_id=GRANT, merchant_id="cloudco", amount=AMOUNT,
    ),
    EventType.EXECUTION_SUCCEEDED: payloads.execution_succeeded(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT, execution_id=EXECUTION,
        grant_id=GRANT, attempt_count=1, simulator_reference=SIM_REF,
        reservation_id=RESERVATION, settled_by="worker",
    ),
    EventType.EXECUTION_FAILED: payloads.execution_failed(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT, execution_id=EXECUTION,
        grant_id=GRANT, attempt_count=2, failure_code=FailureCode.MERCHANT_DECLINED,
        reservation_id=RESERVATION, settled_by="operator",
    ),
    EventType.EXECUTION_RECONCILIATION_REQUIRED: payloads.execution_reconciliation_required(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT, execution_id=EXECUTION,
        grant_id=GRANT, attempt_count=5, last_error_code=AttemptErrorCode.TIMEOUT,
    ),
}  # fmt: skip

EXPECTED_DATA: dict[EventType, dict[str, Any]] = {
    EventType.PURCHASE_REQUEST_CREATED: {
        **COMMON, "merchant_id": "cloudco", "amount_minor": 150_000, "currency": "INR",
        "decision": "REQUIRE_HUMAN_APPROVAL",
        "reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        "expires_at": "2026-12-28T11:21:03.123456Z", "status": "PENDING_APPROVAL",
    },
    EventType.PURCHASE_REQUEST_APPROVED: {
        **COMMON, "from_status": "PENDING_APPROVAL", "status": "APPROVED",
    },
    EventType.PURCHASE_REQUEST_DENIED: {
        **COMMON, "from_status": "PENDING_APPROVAL", "source": "approval_deny",
        "reason_codes": [], "grant_id": None, "status": "DENIED",
    },
    EventType.PURCHASE_REQUEST_CANCELLED: {
        **COMMON, "from_status": "AUTHORIZED", "source": "grant_revoke",
        "grant_id": str(GRANT), "status": "CANCELLED",
    },
    EventType.PURCHASE_REQUEST_EXPIRED: {
        **COMMON, "from_status": "AUTHORIZED", "source": "janitor", "grant_id": str(GRANT),
        "status": "EXPIRED",
    },
    EventType.GRANT_ISSUED: {
        **COMMON, "from_status": "APPROVED", "grant_id": str(GRANT),
        "grant_expires_at": "2026-12-28T10:26:03.123456Z", "merchant_id": "cloudco",
        "amount_minor": 150_000, "currency": "INR", "status": "AUTHORIZED",
    },
    EventType.EXECUTION_REQUESTED: {
        **COMMON, "execution_id": str(EXECUTION), "execution_status": "PENDING",
        "grant_id": str(GRANT), "merchant_id": "cloudco", "amount_minor": 150_000,
        "currency": "INR", "status": "EXECUTING",
    },
    EventType.EXECUTION_SUCCEEDED: {
        **COMMON, "execution_id": str(EXECUTION), "execution_status": "SUCCEEDED",
        "attempt_count": 1, "settled_by": "worker", "status": "SUCCEEDED",
    },
    EventType.EXECUTION_FAILED: {
        **COMMON, "execution_id": str(EXECUTION), "execution_status": "FAILED",
        "attempt_count": 2, "failure_code": "MERCHANT_DECLINED", "settled_by": "operator",
        "status": "FAILED",
    },
    EventType.EXECUTION_RECONCILIATION_REQUIRED: {
        **COMMON, "execution_id": str(EXECUTION), "execution_status": "RECONCILIATION_REQUIRED",
        "attempt_count": 5, "status": "EXECUTING",
    },
}  # fmt: skip

# §21.6.2 "never in a webhook body or header", as member names.
NEVER_SENT = {
    "tenant_id", "purpose", "description", "note", "approval_id", "approver",
    "revalidation_decision", "revalidation_policy_version_id", "policy_id",
    "policy_version_id", "version", "reservation", "reservation_id", "reservation_status",
    "budget_period", "simulator_reference", "last_error_code", "correlation_id",
    "traceparent", "idempotency_key", "grant_status", "revoked_by", "token", "hash", "secret",
}  # fmt: skip


def envelope(event_type: EventType) -> Envelope:
    return Envelope.from_draft(
        DRAFTS[event_type], event_id=EVENT_ID, occurred_at=NOW, correlation_id="corr-1"
    )


def test_the_deliverable_set_is_exactly_the_published_ten() -> None:
    assert [t.value for t in webhooks.WEBHOOK_EVENT_TYPES] == [
        "purchase_request.created", "purchase_request.approved", "purchase_request.denied",
        "purchase_request.cancelled", "purchase_request.expired", "grant.issued",
        "execution.requested", "execution.succeeded", "execution.failed",
        "execution.reconciliation_required",
    ]  # fmt: skip
    assert set(DRAFTS) == set(webhooks.WEBHOOK_EVENT_TYPES)
    assert not webhooks.is_webhook_event_type("policy.version_created")
    assert not webhooks.is_webhook_event_type("grant.revoked")


@pytest.mark.parametrize("event_type", list(DRAFTS), ids=lambda t: t.value)
def test_body_is_the_whitelist_projection(event_type: EventType) -> None:
    body = webhooks.build_body(envelope(event_type))
    document = json.loads(body)
    assert document == {
        "webhook_schema_version": 1,
        "event_id": str(EVENT_ID),
        "event_type": event_type.value,
        "occurred_at": "2026-12-28T10:21:03.123456Z",
        "data": EXPECTED_DATA[event_type],
    }
    assert NEVER_SENT.isdisjoint(document["data"])
    assert NEVER_SENT.isdisjoint(document)


@pytest.mark.parametrize("event_type", list(DRAFTS), ids=lambda t: t.value)
def test_body_is_compact_ascii_and_stable(event_type: EventType) -> None:
    body = webhooks.build_body(envelope(event_type))
    assert body == webhooks.build_body(envelope(event_type))
    # webhook_deliveries_body_valid: '^\{[ -~]*\}$', at most 8 KiB.
    assert re.fullmatch(r"\{[ -~]*\}", body)
    assert len(body.encode("ascii")) <= webhooks.MAX_BODY_BYTES
    assert ", " not in body and '": ' not in body
    assert body == json.dumps(json.loads(body), separators=(",", ":"), ensure_ascii=True)


def test_the_example_body_has_the_published_member_order() -> None:
    body = webhooks.build_body(envelope(EventType.PURCHASE_REQUEST_APPROVED))
    assert body == (
        '{"webhook_schema_version":1,"event_id":"' + str(EVENT_ID) + '",'
        '"event_type":"purchase_request.approved","occurred_at":"2026-12-28T10:21:03.123456Z",'
        '"data":{"purchase_request_id":"' + str(REQUEST) + '","agent_id":"' + str(AGENT) + '",'
        '"from_status":"PENDING_APPROVAL","status":"APPROVED"}}'
    )


def test_a_created_deny_has_null_expires_at() -> None:
    draft = payloads.purchase_request_created(
        tenant_id=TENANT, purchase_request_id=REQUEST, agent_id=AGENT, merchant_id="cloudco",
        amount=AMOUNT, decision=Decision.DENY, reason_codes=[ReasonCode.MERCHANT_NOT_ALLOWED],
        policy_version_id=OTHER, status=PurchaseStatus.DENIED, expires_at=None, reservation=None,
    )  # fmt: skip
    env = Envelope.from_draft(draft, event_id=EVENT_ID, occurred_at=NOW, correlation_id="c-1")
    data = json.loads(webhooks.build_body(env))["data"]
    assert data["expires_at"] is None
    assert data["decision"] == "DENY"
    assert data["status"] == "DENIED"


def test_policy_version_created_is_not_deliverable() -> None:
    draft = payloads.policy_version_created(
        tenant_id=TENANT,
        agent_id=AGENT,
        policy_id=OTHER,
        policy_version_id=GRANT,
        version=2,
        effective_at=NOW,
    )
    env = Envelope.from_draft(draft, event_id=EVENT_ID, occurred_at=NOW, correlation_id="c-1")
    with pytest.raises(webhooks.WebhookBodyError, match="not a webhook event type"):
        webhooks.build_body(env)


def test_build_body_takes_an_envelope_only() -> None:
    with pytest.raises(webhooks.WebhookBodyError):
        webhooks.build_body({"event_type": "grant.issued"})  # type: ignore[arg-type]


def test_occurred_at_is_written_in_utc() -> None:
    local = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
    env = Envelope.from_draft(
        DRAFTS[EventType.GRANT_ISSUED], event_id=EVENT_ID, occurred_at=local, correlation_id="c"
    )
    assert json.loads(webhooks.build_body(env))["occurred_at"] == "2026-12-28T10:21:03.123456Z"


def test_the_body_never_holds_a_signing_secret_prefix() -> None:
    # The payload rules refuse agp_/grt_ before an envelope exists; this forces whsec_ text
    # past them to show build_body's own check refuses it.
    env = envelope(EventType.PURCHASE_REQUEST_APPROVED)
    tampered = dict(env.payload)
    tampered["from_status"] = "whsec_x"
    object.__setattr__(env, "payload", tampered)
    with pytest.raises(webhooks.WebhookBodyError, match="secret prefix"):
        webhooks.build_body(env)


def test_an_oversized_body_is_refused() -> None:
    env = envelope(EventType.PURCHASE_REQUEST_CREATED)
    tampered = dict(env.payload)
    tampered["reason_codes"] = ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"] * 400
    object.__setattr__(env, "payload", tampered)
    with pytest.raises(webhooks.WebhookBodyError, match="larger than 8192"):
        webhooks.build_body(env)
