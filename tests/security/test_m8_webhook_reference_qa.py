"""W1, W2, W3, W13 at the wire level, on the API_SPEC §21.7 reference receiver (task M8-06e).

These need no production module: they pin the contract the signer and the receiver must meet,
using the verbatim §21.7 function and a signature computed from §21.6.3 alone. The production
signer and receiver are held to the same vectors in ``test_m8_webhook_signing_qa.py`` and
``test_m8_webhook_receiver_qa.py``. Also pinned here: the secret format (§21.9.1) and the
AES-256-GCM layout and AAD (DATA_MODEL §22.5) that the production box is compared against.
"""

from __future__ import annotations

import json
import time
import uuid

import pytest
from cryptography.exceptions import InvalidTag

from tests.integration.m8_webhook_qa_support import (
    QA_KEY_BYTES,
    SECRET_PATTERN,
    MemoryDedupe,
    delivery_headers,
    new_secret,
    reference_aad,
    reference_open,
    reference_seal,
    reference_signature,
    reference_signature_header,
    sample_body,
    verify_delivery,
)

NOW = 1_798_450_000


def _signed(secret: str, timestamp: int = NOW) -> tuple[dict[str, str], bytes]:
    event_id = str(uuid.uuid4())
    body = sample_body(uuid.UUID(event_id)).encode()
    return delivery_headers(event_id, body, [secret], timestamp), body


# ---- W1 forged delivery ----------------------------------------------------------------------


def test_w1_a_correctly_signed_delivery_is_accepted() -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "accept"


def test_w1_wrong_secret_is_rejected() -> None:
    headers, body = _signed(new_secret())
    assert verify_delivery([new_secret()], headers, body, MemoryDedupe(), now=NOW) == "reject"


@pytest.mark.parametrize("position", [0, 1, 40, -2, -1])
def test_w1_one_changed_body_byte_is_rejected(position: int) -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    changed = bytearray(body)
    changed[position] ^= 0x01
    assert verify_delivery([secret], headers, bytes(changed), MemoryDedupe(), now=NOW) == "reject"


def test_w1_a_reserialised_body_is_rejected() -> None:
    """Verify over raw bytes: pretty-printing the same JSON is a different message."""
    secret = new_secret()
    headers, body = _signed(secret)
    pretty = json.dumps(json.loads(body), indent=2).encode()
    assert verify_delivery([secret], headers, pretty, MemoryDedupe(), now=NOW) == "reject"


@pytest.mark.parametrize(
    "signature",
    [
        "",
        "v1=",
        "v1",
        "sha256=deadbeef",
        "v1=" + "0" * 64,
        "v1=" + "g" * 64,
        "garbage,,,",
    ],
)
def test_w1_missing_or_malformed_signature_header_is_rejected(signature: str) -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    headers["AgentPay-Signature"] = signature
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w1_absent_signature_header_is_rejected() -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    del headers["AgentPay-Signature"]
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


@pytest.mark.parametrize("scheme", ["v0=", "v2=", "V1=", "sha256="])
def test_w1_only_an_unknown_scheme_is_rejected_even_with_the_right_mac(scheme: str) -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    mac = reference_signature(secret, headers["AgentPay-Webhook-Timestamp"], body)
    headers["AgentPay-Signature"] = scheme + mac
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w1_unknown_schemes_beside_a_valid_v1_are_ignored() -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    headers["AgentPay-Signature"] = "v0=abc, " + headers["AgentPay-Signature"] + ",v9=zz"
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "accept"


def test_w1_upper_case_hex_is_not_the_contract() -> None:
    """§21.6.3 says lower-case hex; a receiver comparing bytes rejects upper case."""
    secret = new_secret()
    headers, body = _signed(secret)
    headers["AgentPay-Signature"] = headers["AgentPay-Signature"].upper().replace("V1=", "v1=")
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w1_key_is_the_whole_secret_including_prefix() -> None:
    secret = new_secret()
    stamp = str(NOW)
    headers, body = _signed(secret)
    assert verify_delivery([secret], dict(headers), body, MemoryDedupe(), now=NOW) == "accept"
    without_prefix = reference_signature(secret[len("whsec_") :], stamp, body)
    assert reference_signature(secret, stamp, body) != without_prefix
    headers["AgentPay-Signature"] = f"v1={without_prefix}"
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w1_a_forged_request_never_reaches_the_dedupe_store() -> None:
    """Signature before ID: forgeries cannot fill or poison the store (§21.7)."""
    secret, store = new_secret(), MemoryDedupe()
    headers, body = _signed(secret)
    forged = dict(headers, **{"AgentPay-Signature": "v1=" + "a" * 64})
    assert verify_delivery([secret], forged, body, store, now=NOW) == "reject"
    assert store.calls == 0
    assert verify_delivery([secret], headers, body, store, now=NOW) == "accept"


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("AgentPay-Webhook-Id", ""),
        ("AgentPay-Webhook-Timestamp", ""),
        ("AgentPay-Webhook-Timestamp", "-1"),
        ("AgentPay-Webhook-Timestamp", "1e9"),
        ("AgentPay-Webhook-Timestamp", "\u0661\u0667\u0669\u0668\u0664\u0665\u0660\u0660"),
        ("AgentPay-Webhook-Timestamp", "0001798450000"),  # 13 characters
    ],
)
def test_w1_malformed_id_or_timestamp_is_rejected(name: str, value: str) -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    headers[name] = value
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


# ---- W2 replay -------------------------------------------------------------------------------


def test_w2_replay_within_the_window_is_a_duplicate_processed_once() -> None:
    secret, store = new_secret(), MemoryDedupe()
    headers, body = _signed(secret)
    verdicts = [
        verify_delivery([secret], headers, body, store, now=NOW + offset) for offset in (0, 1, 300)
    ]
    assert verdicts == ["accept", "duplicate", "duplicate"]
    assert len(store.seen) == 1


def test_w2_replay_with_only_the_id_header_changed_is_rejected() -> None:
    """ADR-190: the ID header is unsigned, so a fresh ID must not buy a second acceptance."""
    secret, store = new_secret(), MemoryDedupe()
    headers, body = _signed(secret)
    assert verify_delivery([secret], dict(headers), body, store, now=NOW) == "accept"
    headers["AgentPay-Webhook-Id"] = str(uuid.uuid4())
    assert verify_delivery([secret], headers, body, store, now=NOW + 1) == "reject"
    assert len(store.seen) == 1


def test_w2_a_first_delivery_whose_id_differs_from_the_body_is_rejected_and_not_recorded() -> None:
    secret, store = new_secret(), MemoryDedupe()
    headers, body = _signed(secret)
    headers["AgentPay-Webhook-Id"] = str(uuid.uuid4())
    assert verify_delivery([secret], headers, body, store, now=NOW) == "reject"
    assert store.calls == 0


@pytest.mark.parametrize("raw", [b"[]", b'"x"', b"not json", b"{", b'{"event_id":1}'])
def test_w2_a_signed_body_without_a_matching_event_id_is_rejected(raw: bytes) -> None:
    secret, store = new_secret(), MemoryDedupe()
    headers = delivery_headers("1", raw, [secret], NOW)
    assert verify_delivery([secret], headers, raw, store, now=NOW) == "reject"
    assert store.calls == 0


@pytest.mark.parametrize("count", [1, 2, 4])
def test_w2_up_to_four_v1_candidates_are_accepted(count: int) -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    padding = ["v1=" + "0" * 64] * (count - 1)
    headers["AgentPay-Signature"] = ", ".join([headers["AgentPay-Signature"], *padding])
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "accept"


@pytest.mark.parametrize("position", [0, 4])
def test_w2_more_than_four_v1_candidates_are_rejected_even_with_a_valid_one(position: int) -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    candidates = ["v1=" + "0" * 64] * 4
    candidates.insert(position, headers["AgentPay-Signature"])
    headers["AgentPay-Signature"] = ", ".join(candidates)
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w2_a_non_ascii_candidate_rejects_without_raising() -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    headers["AgentPay-Signature"] = "v1=" + "é" * 64
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w2_replay_after_301_seconds_is_rejected() -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW + 301) == "reject"


def test_w2_a_future_dated_delivery_beyond_tolerance_is_rejected() -> None:
    secret = new_secret()
    headers, body = _signed(secret, timestamp=NOW + 301)
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w2_boundary_exactly_300_seconds_is_inside() -> None:
    secret = new_secret()
    headers, body = _signed(secret)
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW - 300) == "accept"


# ---- W3 timestamp tampering ------------------------------------------------------------------


def test_w3_fresh_timestamp_with_the_old_signature_is_rejected() -> None:
    secret = new_secret()
    headers, body = _signed(secret, timestamp=NOW - 1000)
    headers["AgentPay-Webhook-Timestamp"] = str(NOW)
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w3_same_instant_in_another_spelling_is_rejected() -> None:
    """The signed message is the timestamp *exactly as sent*: a leading zero names the same
    second but is a different message."""
    secret = new_secret()
    headers, body = _signed(secret)
    headers["AgentPay-Webhook-Timestamp"] = "0" + headers["AgentPay-Webhook-Timestamp"]
    assert int(headers["AgentPay-Webhook-Timestamp"]) == NOW
    assert verify_delivery([secret], headers, body, MemoryDedupe(), now=NOW) == "reject"


# ---- W13 rotation overlap (wire half; the time half is in the sender suite) --------------------


def test_w13_dual_signature_verifies_with_either_secret_alone() -> None:
    current, previous = new_secret(), new_secret()
    event_id = str(uuid.uuid4())
    body = sample_body(uuid.UUID(event_id)).encode()
    headers = delivery_headers(event_id, body, [current, previous], NOW)
    assert headers["AgentPay-Signature"].count("v1=") == 2
    assert verify_delivery([previous], headers, body, MemoryDedupe(), now=NOW) == "accept"
    assert verify_delivery([current], headers, body, MemoryDedupe(), now=NOW) == "accept"
    assert verify_delivery([new_secret()], headers, body, MemoryDedupe(), now=NOW) == "reject"


def test_w13_spaces_after_commas_are_optional() -> None:
    current, previous = new_secret(), new_secret()
    event_id = uuid.uuid4()
    body, stamp = sample_body(event_id).encode(), str(NOW)
    compact = reference_signature_header([current, previous], stamp, body).replace(", ", ",")
    headers = {
        "AgentPay-Webhook-Id": str(event_id),
        "AgentPay-Webhook-Timestamp": stamp,
        "AgentPay-Signature": compact,
    }
    assert verify_delivery([previous], headers, body, MemoryDedupe(), now=NOW) == "accept"


# ---- formats the production code is compared with ----------------------------------------------


def test_secret_format_is_49_characters_of_whsec_and_base64url() -> None:
    values = {new_secret() for _ in range(200)}
    assert len(values) == 200
    assert all(len(v) == 49 and SECRET_PATTERN.fullmatch(v) for v in values)


def test_reference_box_layout_and_aad_binding() -> None:
    tenant, endpoint, secret_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    secret = new_secret()
    sealed = reference_seal(secret, tenant, endpoint, secret_id)
    assert len(sealed) == 12 + 49 + 16
    assert secret.encode() not in sealed
    assert reference_open(sealed, tenant, endpoint, secret_id) == secret
    assert reference_aad(tenant, endpoint, secret_id).startswith(b"agentpay/webhook-secret/v1|")
    for other in (
        (uuid.uuid4(), endpoint, secret_id),
        (tenant, uuid.uuid4(), secret_id),
        (tenant, endpoint, uuid.uuid4()),
    ):
        with pytest.raises(InvalidTag):
            reference_open(sealed, *other)
    with pytest.raises(InvalidTag):
        reference_open(sealed, tenant, endpoint, secret_id, key=bytes(32))
    assert bytes(32) != QA_KEY_BYTES


def test_now_default_uses_wall_clock() -> None:
    secret = new_secret()
    headers, body = _signed(secret, timestamp=int(time.time()))
    assert verify_delivery([secret], headers, body, MemoryDedupe()) == "accept"
