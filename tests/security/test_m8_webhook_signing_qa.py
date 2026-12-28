"""Production signer and body builder against the contract (task M8-06e; API_SPEC §21.6;
W1, W3, W10, W13). Activates when M8-06d merges ``agentpay.events.webhooks``.

Signatures from the production code must verify with the verbatim §21.7 reference function
and equal an HMAC computed from §21.6.3 alone. Bodies must be exactly the §21.6.2 whitelist
projection for every type, compact ASCII JSON, with nothing from the forbidden list at any depth.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

pytest.importorskip("agentpay.events.webhooks")

from agentpay.events.catalogue import EventType
from tests.integration.m8_webhook_qa_support import (
    BODY_TOP_LEVEL,
    DATA_MEMBERS,
    EVENT_TYPES,
    FORBIDDEN_BODY_NAMES,
    MemoryDedupe,
    new_secret,
    production_body,
    production_signature,
    production_signature_header,
    reference_signature,
    verify_delivery,
)
from tests.unit.test_events import EVENT_ID, NOW, envelope_of, example

STAMP = 1_798_450_000


def _keys(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [k for k in value] + [k2 for v in value.values() for k2 in _keys(v)]
    if isinstance(value, list):
        return [k for item in value for k in _keys(item)]
    return []


# ---- signature (W1, W3, W13) -------------------------------------------------------------------


@pytest.mark.parametrize("body", [b"{}", b'{"a":1}', b'{"x":"\\u00e9"}', b"x" * 8192])
def test_production_signature_equals_the_spec_hmac(body: bytes) -> None:
    secret = new_secret()
    assert production_signature(secret, STAMP, body) == reference_signature(
        secret, str(STAMP), body
    )


def test_production_signature_is_lower_case_hex_of_64() -> None:
    signature = production_signature(new_secret(), STAMP, b"{}")
    assert len(signature) == 64
    assert signature == signature.lower()
    int(signature, 16)


def test_production_signature_changes_with_timestamp_body_and_secret() -> None:
    secret = new_secret()
    base = production_signature(secret, STAMP, b"{}")
    assert production_signature(secret, STAMP + 1, b"{}") != base
    assert production_signature(secret, STAMP, b"{ }") != base
    assert production_signature(new_secret(), STAMP, b"{}") != base


def test_w1_production_header_verifies_and_a_flipped_byte_does_not() -> None:
    secret = new_secret()
    body = b'{"event_id":"e"}'
    header = production_signature_header(secret, None, STAMP, body)
    headers = {
        "AgentPay-Webhook-Id": "e",
        "AgentPay-Webhook-Timestamp": str(STAMP),
        "AgentPay-Signature": header,
    }
    assert header.startswith("v1=") and header.count("v1=") == 1
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=STAMP) == "accept"
    assert verify_delivery([secret], headers, body[:-1] + b"]", MemoryDedupe(), now=STAMP) == (
        "reject"
    )
    headers["AgentPay-Webhook-Timestamp"] = str(STAMP + 1)  # W3
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=STAMP) == "reject"


def test_w13_production_header_carries_current_then_previous() -> None:
    current, previous = new_secret(), new_secret()
    body = json.dumps({"event_id": "e"}, separators=(",", ":")).encode()
    header = production_signature_header(current, previous, STAMP, body)
    parts = [p.strip() for p in header.split(",")]
    assert parts == [
        f"v1={reference_signature(current, str(STAMP), body)}",
        f"v1={reference_signature(previous, str(STAMP), body)}",
    ]
    for only in (current, previous):
        headers = {
            "AgentPay-Webhook-Id": "e",
            "AgentPay-Webhook-Timestamp": str(STAMP),
            "AgentPay-Signature": header,
        }
        assert verify_delivery([only], headers, body, MemoryDedupe(), now=STAMP) == "accept"


# ---- body (W10) ------------------------------------------------------------------------------


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_w10_body_is_exactly_the_whitelist_projection(event_type: str) -> None:
    envelope = envelope_of(example(EventType(event_type)))
    raw = production_body(envelope)
    assert raw is not None
    document = json.loads(raw)
    assert set(document) == BODY_TOP_LEVEL
    assert document["webhook_schema_version"] == 1
    assert document["event_id"] == str(EVENT_ID)
    assert document["event_type"] == event_type
    assert document["occurred_at"] == NOW.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    assert set(document["data"]) == DATA_MEMBERS[event_type], event_type


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_w10_no_forbidden_name_and_no_tenant_anywhere(event_type: str) -> None:
    envelope = envelope_of(example(EventType(event_type)), correlation_id="qa-corr-zz9")
    raw = production_body(envelope)
    assert raw is not None
    for key in _keys(json.loads(raw)):
        lowered = key.lower()
        assert not any(part in lowered for part in FORBIDDEN_BODY_NAMES), (event_type, key)
    text = raw.decode()
    assert str(envelope.tenant_id) not in text
    assert "qa-corr-zz9" not in text
    for secret_prefix in ("agp_", "grt_", "whsec_"):
        assert secret_prefix not in text.lower()


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_w10_body_is_compact_ascii_json_with_integer_money_under_8_kib(event_type: str) -> None:
    raw = production_body(envelope_of(example(EventType(event_type))))
    assert raw is not None
    assert raw.isascii()
    assert len(raw) <= 8192
    assert raw.startswith(b"{") and raw.endswith(b"}")
    document = json.loads(raw, parse_float=lambda _: pytest.fail("a JSON fraction"))
    compact = json.dumps(document, separators=(",", ":"), ensure_ascii=True).encode()
    assert len(raw) == len(compact), "not compact"
    amount = document["data"].get("amount_minor")
    assert amount is None or type(amount) is int


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_w10_same_event_gives_identical_bytes(event_type: str) -> None:
    envelope = envelope_of(example(EventType(event_type)))
    assert production_body(envelope) == production_body(envelope)


def test_w10_statuses_are_the_purchase_request_status_after_the_event() -> None:
    expected = {
        "execution.requested": ("EXECUTING", "PENDING"),
        "execution.succeeded": ("SUCCEEDED", "SUCCEEDED"),
        "execution.failed": ("FAILED", "FAILED"),
        "execution.reconciliation_required": ("EXECUTING", "RECONCILIATION_REQUIRED"),
    }
    for event_type, (status, execution_status) in expected.items():
        raw = production_body(envelope_of(example(EventType(event_type))))
        assert raw is not None
        data = json.loads(raw)["data"]
        assert data["status"] == status, event_type
        assert data["execution_status"] == execution_status, event_type


def test_w10_a_type_outside_the_webhook_catalogue_gives_no_body() -> None:
    """``policy.version_created`` is not offered (OQ-M8-20). The spec says fan-out ignores
    such a type; whether ``build_body`` raises or returns ``None`` is not pinned, so either is
    accepted here, and a body is a failure."""
    envelope = envelope_of(example(EventType.POLICY_VERSION_CREATED))
    try:
        raw = production_body(envelope)
    except Exception:  # refusing is one of the two accepted answers
        return
    assert raw is None


def test_w10_grant_issued_renames_expires_at() -> None:
    raw = production_body(envelope_of(example(EventType.GRANT_ISSUED)))
    assert raw is not None
    data = json.loads(raw)["data"]
    assert "expires_at" not in data
    assert data["grant_expires_at"].endswith("Z")


def test_event_id_is_not_invented() -> None:
    other = uuid.uuid4()
    draft = example(EventType.PURCHASE_REQUEST_APPROVED)
    from agentpay.events.envelope import Envelope

    envelope = Envelope.from_draft(draft, event_id=other, occurred_at=NOW, correlation_id="c-1")
    raw = production_body(envelope)
    assert raw is not None
    assert json.loads(raw)["event_id"] == str(other)
