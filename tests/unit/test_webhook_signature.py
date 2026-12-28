"""Webhook signatures (API_SPEC §21.6.3, §21.7; M8-06d; W1, W2, W3, W13).

The signer in ``agentpay.events.webhooks`` is checked three ways: against fixed vectors, against
an inline HMAC written from the spec text, and against the reference receiver's
``verify_delivery`` (an independent implementation that imports nothing from ``agentpay``).
"""

from __future__ import annotations

import hashlib
import hmac
from uuid import UUID

import pytest

from agentpay.domain.secret import Secret
from agentpay.events import webhooks
from apps.webhook_receiver.app import MemoryDedupeStore, verify_delivery

CURRENT = "whsec_" + "A" * 43
PREVIOUS = "whsec_" + "B" * 42 + "Q"
OTHER = "whsec_" + "C" * 43
# The receiver requires the ID header to equal the signed body's event_id (M1), so the body
# carries EVENT_ID.
BODY = b'{"webhook_schema_version":1,"event_id":"0194f2a0-0000-7000-8000-0000000000e1"}'
TS = 1_767_000_000
EVENT_ID = UUID("0194f2a0-0000-7000-8000-0000000000e1")

# Fixed vectors: HMAC-SHA256(key = whole whsec_ string, "1767000000." + BODY), lower-case hex.
VECTOR_CURRENT = "f239cecda379d4ba9c22a0887382bd3a29dcac12ed9da8cdc9837ade21202e30"
VECTOR_PREVIOUS = "cdaa94b0ac7c30ef42fdc21955b7f8186a42779df7a03282d9229aab25331b05"


def spec_hmac(secret: str, timestamp: str, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), timestamp.encode() + b"." + body, "sha256").hexdigest()


def headers_for(secrets: list[str], timestamp: int = TS, body: bytes = BODY) -> dict[str, str]:
    signature = webhooks.signature_header([Secret(s) for s in secrets], timestamp, body)
    return webhooks.delivery_headers(event_id=EVENT_ID, timestamp=timestamp, signature=signature)


def receiver(secrets: list[str], headers: dict[str, str], body: bytes = BODY, now: int = TS) -> str:
    return verify_delivery(secrets, headers, body, MemoryDedupeStore(), now=now)


# ---- signing ----


def test_fixed_vectors() -> None:
    assert webhooks.sign(Secret(CURRENT), TS, BODY) == VECTOR_CURRENT
    assert webhooks.sign(Secret(PREVIOUS), TS, BODY) == VECTOR_PREVIOUS
    assert spec_hmac(CURRENT, str(TS), BODY) == VECTOR_CURRENT
    assert hashlib.sha256(b"").hexdigest() != VECTOR_CURRENT  # the vector is not a plain hash


@pytest.mark.parametrize("timestamp", [0, 1, TS, 999_999_999_999])
@pytest.mark.parametrize("body", [b"{}", BODY, b'{"a":"\\u00e9"}', b"x" * 8192])
def test_sign_matches_the_spec_formula(timestamp: int, body: bytes) -> None:
    assert webhooks.sign(Secret(CURRENT), timestamp, body) == spec_hmac(
        CURRENT, str(timestamp), body
    )


def test_one_secret_gives_one_v1_entry() -> None:
    assert webhooks.signature_header([Secret(CURRENT)], TS, BODY) == "v1=" + VECTOR_CURRENT


def test_rotation_overlap_gives_current_then_previous() -> None:
    header = webhooks.signature_header([Secret(CURRENT), Secret(PREVIOUS)], TS, BODY)
    assert header == f"v1={VECTOR_CURRENT}, v1={VECTOR_PREVIOUS}"


@pytest.mark.parametrize("count", [0, 3])
def test_signature_header_takes_one_or_two_secrets(count: int) -> None:
    with pytest.raises(webhooks.WebhookSigningError):
        webhooks.signature_header([Secret(CURRENT)] * count, TS, BODY)


@pytest.mark.parametrize(
    "secret",
    [
        Secret("whsec_short"),
        Secret("whsec_" + "A" * 44),
        Secret("wh_" + "A" * 46),
        Secret(("whsec_" + "A" * 43).encode()),
        Secret("whsec_" + "A" * 42 + "+"),
    ],
)
def test_malformed_secrets_are_refused_without_echo(secret: Secret) -> None:
    with pytest.raises(webhooks.WebhookSigningError) as caught:
        webhooks.sign(secret, TS, BODY)
    assert "AAAA" not in str(caught.value)


def test_a_plain_string_is_not_accepted_as_a_secret() -> None:
    with pytest.raises(webhooks.WebhookSigningError):
        webhooks.sign(CURRENT, TS, BODY)  # type: ignore[arg-type]


@pytest.mark.parametrize("timestamp", [-1, 10**12, True, 1.5])
def test_timestamps_are_whole_non_negative_seconds_of_at_most_12_digits(timestamp: object) -> None:
    with pytest.raises(webhooks.WebhookSigningError):
        webhooks.sign(Secret(CURRENT), timestamp, BODY)  # type: ignore[arg-type]


def test_the_body_is_signed_as_bytes() -> None:
    with pytest.raises(webhooks.WebhookSigningError):
        webhooks.sign(Secret(CURRENT), TS, BODY.decode())  # type: ignore[arg-type]


def test_delivery_headers() -> None:
    headers = headers_for([CURRENT])
    assert headers == {
        "Content-Type": "application/json",
        "User-Agent": "AgentPay-Webhooks/1",
        "AgentPay-Webhook-Id": str(EVENT_ID),
        "AgentPay-Webhook-Timestamp": str(TS),
        "AgentPay-Signature": "v1=" + VECTOR_CURRENT,
    }
    assert all(CURRENT not in value for value in headers.values())


# ---- the signer agrees with the independent reference receiver ----


def test_reference_receiver_accepts_what_the_signer_sends() -> None:
    assert receiver([CURRENT], headers_for([CURRENT])) == "accept"


def test_rotation_both_secrets_verify_at_the_receiver() -> None:
    headers = headers_for([CURRENT, PREVIOUS])
    assert receiver([CURRENT], headers) == "accept"
    assert receiver([PREVIOUS], headers) == "accept"
    assert receiver([OTHER, PREVIOUS], headers) == "accept"
    assert receiver([OTHER], headers) == "reject"


def test_after_the_overlap_only_the_new_secret_verifies() -> None:
    headers = headers_for([CURRENT])  # previous no longer signs
    assert receiver([CURRENT], headers) == "accept"
    assert receiver([PREVIOUS], headers) == "reject"


# ---- W1 forged ----


def test_w1_wrong_secret_is_rejected() -> None:
    assert receiver([OTHER], headers_for([CURRENT])) == "reject"


@pytest.mark.parametrize("position", [0, 5, len(BODY) - 1])
def test_w1_one_changed_body_byte_is_rejected(position: int) -> None:
    tampered = bytearray(BODY)
    tampered[position] ^= 0x01
    headers = headers_for([CURRENT])
    assert receiver([CURRENT], headers, bytes(tampered)) == "reject"
    assert not webhooks.verify_signature(
        [Secret(CURRENT)],
        timestamp=headers["AgentPay-Webhook-Timestamp"],
        signature=headers["AgentPay-Signature"],
        raw_body=bytes(tampered),
        now=TS,
    )


@pytest.mark.parametrize(
    "signature",
    [
        "",
        "v1=",
        "v1=" + VECTOR_CURRENT[:-1],
        "v1=" + VECTOR_CURRENT.upper(),
        "v0=" + VECTOR_CURRENT,
        "sha256=" + VECTOR_CURRENT,
        VECTOR_CURRENT,
        "v1 =" + VECTOR_CURRENT,
        "v1=" + VECTOR_CURRENT[:-1] + "\u00e9",
        "v1=" + "0" * 64,
    ],
)
def test_w1_missing_or_malformed_signature_is_rejected(signature: str) -> None:
    headers = headers_for([CURRENT])
    headers["AgentPay-Signature"] = signature
    assert receiver([CURRENT], headers) == "reject"
    assert not webhooks.verify_signature(
        [Secret(CURRENT)], timestamp=str(TS), signature=signature, raw_body=BODY, now=TS
    )


def test_w1_unknown_schemes_are_ignored_beside_a_valid_v1() -> None:
    headers = headers_for([CURRENT])
    headers["AgentPay-Signature"] = "v2=abc, v1=" + VECTOR_CURRENT
    assert receiver([CURRENT], headers) == "accept"
    assert webhooks.verify_signature(
        [Secret(CURRENT)],
        timestamp=str(TS),
        signature="v2=abc,v1=" + VECTOR_CURRENT,
        raw_body=BODY,
        now=TS,
    )


@pytest.mark.parametrize("missing", ["AgentPay-Webhook-Id", "AgentPay-Webhook-Timestamp"])
def test_w1_missing_id_or_timestamp_is_rejected(missing: str) -> None:
    headers = headers_for([CURRENT])
    del headers[missing]
    assert receiver([CURRENT], headers) == "reject"


def test_no_installed_secret_rejects_everything() -> None:
    assert receiver([], headers_for([CURRENT])) == "reject"
    assert not webhooks.verify_signature(
        [], timestamp=str(TS), signature="v1=" + VECTOR_CURRENT, raw_body=BODY, now=TS
    )


# ---- W2 replay, skew boundaries ----


@pytest.mark.parametrize(
    ("delta", "accepted"), [(0, True), (300, True), (-300, True), (301, False), (-301, False)]
)
def test_w2_skew_boundaries(delta: int, accepted: bool) -> None:
    headers = headers_for([CURRENT])
    assert (receiver([CURRENT], headers, now=TS + delta) == "accept") is accepted
    assert (
        webhooks.verify_signature(
            [Secret(CURRENT)],
            timestamp=str(TS),
            signature=headers["AgentPay-Signature"],
            raw_body=BODY,
            now=TS + delta,
        )
        is accepted
    )


def test_w2_replay_within_the_window_is_a_duplicate_and_after_it_rejected() -> None:
    store = MemoryDedupeStore()
    headers = headers_for([CURRENT])
    assert verify_delivery([CURRENT], headers, BODY, store, now=TS) == "accept"
    assert verify_delivery([CURRENT], headers, BODY, store, now=TS + 299) == "duplicate"
    assert verify_delivery([CURRENT], headers, BODY, store, now=TS + 301) == "reject"


@pytest.mark.parametrize("timestamp", ["", "abc", "-1", "1.5", " 1767000000", "1" * 13, "١٢٣"])
def test_w2_malformed_timestamps_are_rejected(timestamp: str) -> None:
    headers = headers_for([CURRENT])
    headers["AgentPay-Webhook-Timestamp"] = timestamp
    assert receiver([CURRENT], headers) == "reject"
    assert not webhooks.verify_signature(
        [Secret(CURRENT)],
        timestamp=timestamp,
        signature=headers["AgentPay-Signature"],
        raw_body=BODY,
        now=TS,
    )


# ---- W3 timestamp tampering ----


def test_w3_fresh_timestamp_with_the_old_signature_is_rejected() -> None:
    old = headers_for([CURRENT], timestamp=TS)
    fresh = dict(old)
    fresh["AgentPay-Webhook-Timestamp"] = str(TS + 600)
    assert receiver([CURRENT], fresh, now=TS + 600) == "reject"
    assert not webhooks.verify_signature(
        [Secret(CURRENT)],
        timestamp=str(TS + 600),
        signature=old["AgentPay-Signature"],
        raw_body=BODY,
        now=TS + 600,
    )


def test_a_retry_signs_with_its_own_timestamp() -> None:
    first = headers_for([CURRENT], timestamp=TS)
    retry = headers_for([CURRENT], timestamp=TS + 30)
    assert first["AgentPay-Signature"] != retry["AgentPay-Signature"]
    assert first["AgentPay-Webhook-Id"] == retry["AgentPay-Webhook-Id"]
    assert receiver([CURRENT], retry, now=TS + 30) == "accept"


def test_verify_signature_needs_an_integer_now() -> None:
    with pytest.raises(webhooks.WebhookSigningError):
        webhooks.verify_signature(
            [Secret(CURRENT)],
            timestamp=str(TS),
            signature="",
            raw_body=BODY,
            now=1.0,  # type: ignore[arg-type]
        )


def test_is_signing_secret() -> None:
    assert webhooks.is_signing_secret(CURRENT)
    assert len(CURRENT) == 49
    assert not webhooks.is_signing_secret(CURRENT + "A")
    assert not webhooks.is_signing_secret(CURRENT.upper())
    assert not webhooks.is_signing_secret(None)
