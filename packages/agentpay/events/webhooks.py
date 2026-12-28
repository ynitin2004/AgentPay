"""Webhook body, headers and signatures (API_SPEC §21.6, §21.7, §21.9.1; DATA_MODEL §22.14).

``build_body`` is the whitelist projection of a source event (§21.6.2): each deliverable type
names the ``data`` members it carries, so a member the source payload gains later is never sent
until this module lists it. The body is compact ASCII JSON (``ensure_ascii``), at most 8 KiB.

``sign`` computes ``HMAC-SHA256(secret, "{timestamp}.{raw_body}")`` with the whole ``whsec_``
string as the key; ``signature_header`` writes one ``v1=`` entry per valid secret (current first,
then the previous one during a rotation overlap). ``verify_signature`` is the same check the
receiver runs (§21.7): constant-time comparison and a 300 s window either side of ``now``. It
does not dedupe; that is the receiver's store.

Pure: standard library and ``agentpay.domain`` only. Secrets arrive as ``Secret`` and are
revealed only inside ``sign``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import Final
from uuid import UUID

from agentpay.domain.credential_marker import contains_plain_secret_prefix
from agentpay.domain.purchase import PurchaseStatus
from agentpay.domain.secret import Secret
from agentpay.events.catalogue import EventType
from agentpay.events.envelope import Envelope
from agentpay.events.payloads import JsonValue, format_instant

WEBHOOK_SCHEMA_VERSION: Final = 1
MAX_BODY_BYTES: Final = 8_192
MAX_ACTIVE_ENDPOINTS: Final = 10
SIGNING_OVERLAP_SECONDS: Final = 3_600
"""How long the previous secret keeps signing after a rotation (§21.5.2; a code constant)."""
TOLERANCE_SECONDS: Final = 300
MAX_TIMESTAMP_DIGITS: Final = 12

SIGNING_SECRET_PREFIX: Final = "whsec_"  # noqa: S105 - the public prefix, not a secret
_SIGNING_SECRET = re.compile(r"whsec_[A-Za-z0-9_-]{43}", re.ASCII)

HEADER_WEBHOOK_ID: Final = "AgentPay-Webhook-Id"
HEADER_TIMESTAMP: Final = "AgentPay-Webhook-Timestamp"
HEADER_SIGNATURE: Final = "AgentPay-Signature"
USER_AGENT: Final = "AgentPay-Webhooks/1"
SIGNATURE_SCHEME: Final = "v1="

WEBHOOK_EVENT_TYPES: Final = (
    EventType.PURCHASE_REQUEST_CREATED,
    EventType.PURCHASE_REQUEST_APPROVED,
    EventType.PURCHASE_REQUEST_DENIED,
    EventType.PURCHASE_REQUEST_CANCELLED,
    EventType.PURCHASE_REQUEST_EXPIRED,
    EventType.GRANT_ISSUED,
    EventType.EXECUTION_REQUESTED,
    EventType.EXECUTION_SUCCEEDED,
    EventType.EXECUTION_FAILED,
    EventType.EXECUTION_RECONCILIATION_REQUIRED,
)
"""The closed set of §21.6.1, in its published order. ``policy.version_created`` is absent."""
WEBHOOK_EVENT_TYPE_VALUES: Final = frozenset(event_type.value for event_type in WEBHOOK_EVENT_TYPES)


class WebhookBodyError(ValueError):
    """The event cannot be delivered as a webhook (a bug: an undeliverable type, an oversized
    or secret-shaped body). The message never quotes a payload value."""


class WebhookSigningError(ValueError):
    """A signing input is malformed. The message never quotes a secret."""


def is_webhook_event_type(value: object) -> bool:
    return isinstance(value, str) and value in WEBHOOK_EVENT_TYPE_VALUES


def is_signing_secret(value: object) -> bool:
    """``whsec_`` followed by 43 base64url characters (§21.9.1)."""
    return isinstance(value, str) and _SIGNING_SECRET.fullmatch(value) is not None


# ---- body (§21.6.2) ----

type _Projection = Callable[[Mapping[str, JsonValue]], dict[str, JsonValue]]


def _copy(*names: str) -> _Projection:
    def project(payload: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        return {name: payload[name] for name in names}

    return project


def _execution(execution_status: str, *names: str) -> _Projection:
    def project(payload: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        data: dict[str, JsonValue] = {
            "execution_id": payload["execution_id"],
            "execution_status": execution_status,
        }
        data.update({name: payload[name] for name in names})
        return data

    return project


def _grant_issued(payload: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    return {
        "from_status": payload["from_status"],
        "grant_id": payload["grant_id"],
        "grant_expires_at": payload["expires_at"],
        "merchant_id": payload["merchant_id"],
        "amount_minor": payload["amount_minor"],
        "currency": payload["currency"],
    }


_PROJECTIONS: Final[Mapping[EventType, _Projection]] = MappingProxyType(
    {
        EventType.PURCHASE_REQUEST_CREATED: _copy(
            "merchant_id", "amount_minor", "currency", "decision", "reason_codes", "expires_at"
        ),
        EventType.PURCHASE_REQUEST_APPROVED: _copy("from_status"),
        EventType.PURCHASE_REQUEST_DENIED: _copy(
            "from_status", "source", "reason_codes", "grant_id"
        ),
        EventType.PURCHASE_REQUEST_CANCELLED: _copy("from_status", "source", "grant_id"),
        EventType.PURCHASE_REQUEST_EXPIRED: _copy("from_status", "source", "grant_id"),
        EventType.GRANT_ISSUED: _grant_issued,
        EventType.EXECUTION_REQUESTED: _execution(
            "PENDING", "grant_id", "merchant_id", "amount_minor", "currency"
        ),
        EventType.EXECUTION_SUCCEEDED: _execution("SUCCEEDED", "attempt_count", "settled_by"),
        EventType.EXECUTION_FAILED: _execution(
            "FAILED", "attempt_count", "failure_code", "settled_by"
        ),
        EventType.EXECUTION_RECONCILIATION_REQUIRED: _execution(
            "RECONCILIATION_REQUIRED", "attempt_count"
        ),
    }
)

# The purchase request's status after the event: execution payloads carry no request status,
# so it is the one each execution event implies (§21.6.2 table).
_IMPLIED_STATUS: Final[Mapping[EventType, PurchaseStatus]] = MappingProxyType(
    {
        EventType.EXECUTION_REQUESTED: PurchaseStatus.EXECUTING,
        EventType.EXECUTION_SUCCEEDED: PurchaseStatus.SUCCEEDED,
        EventType.EXECUTION_FAILED: PurchaseStatus.FAILED,
        EventType.EXECUTION_RECONCILIATION_REQUIRED: PurchaseStatus.EXECUTING,
    }
)


def _contains_refused_text(body: str) -> bool:
    # The body is ASCII (ensure_ascii), so the plain search is exact; whsec_ is named here as
    # well as in the shared prefix set so the check holds whichever lands first (ADR-180).
    return contains_plain_secret_prefix(body) or SIGNING_SECRET_PREFIX in body.lower()


def build_body(envelope: Envelope) -> str:
    """The exact body text of every attempt of a delivery of ``envelope``."""
    if not isinstance(envelope, Envelope):
        raise WebhookBodyError("build_body takes an Envelope")
    projection = _PROJECTIONS.get(envelope.event_type)
    if projection is None:
        raise WebhookBodyError(f"{envelope.event_type.value} is not a webhook event type")
    payload = envelope.payload
    data: dict[str, JsonValue] = {
        "purchase_request_id": str(envelope.aggregate_id),
        "agent_id": payload["agent_id"],
    }
    data.update(projection(payload))
    implied = _IMPLIED_STATUS.get(envelope.event_type)
    data["status"] = payload["status"] if implied is None else implied.value
    document: dict[str, JsonValue] = {
        "webhook_schema_version": WEBHOOK_SCHEMA_VERSION,
        "event_id": str(envelope.event_id),
        "event_type": envelope.event_type.value,
        "occurred_at": format_instant(envelope.occurred_at),
        "data": data,
    }
    body = json.dumps(document, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(body.encode("ascii")) > MAX_BODY_BYTES:
        raise WebhookBodyError(f"a webhook body is larger than {MAX_BODY_BYTES} bytes")
    if _contains_refused_text(body):
        raise WebhookBodyError("a webhook body holds a secret prefix")
    return body


# ---- signatures (§21.6.3, §21.7) ----


def format_timestamp(timestamp: int) -> str:
    """Unix seconds as ASCII digits, as sent in ``AgentPay-Webhook-Timestamp``."""
    if type(timestamp) is not int or timestamp < 0:
        raise WebhookSigningError("a timestamp is a non-negative integer of Unix seconds")
    text = str(timestamp)
    if len(text) > MAX_TIMESTAMP_DIGITS:
        raise WebhookSigningError(f"a timestamp has at most {MAX_TIMESTAMP_DIGITS} digits")
    return text


def _secret_key(secret: Secret) -> bytes:
    if not isinstance(secret, Secret):
        raise WebhookSigningError("a signing secret must be a Secret")
    raw = secret.reveal()
    if not isinstance(raw, str) or not is_signing_secret(raw):
        raise WebhookSigningError("a signing secret must be whsec_ and 43 base64url characters")
    return raw.encode("utf-8")


def _message(timestamp_text: str, raw_body: bytes) -> bytes:
    if not isinstance(raw_body, bytes):
        raise WebhookSigningError("the body is signed as raw bytes")
    return timestamp_text.encode("ascii") + b"." + raw_body


def sign(secret: Secret, timestamp: int, raw_body: bytes) -> str:
    """Lower-case hex HMAC-SHA256, 64 characters."""
    message = _message(format_timestamp(timestamp), raw_body)
    return hmac.new(_secret_key(secret), message, hashlib.sha256).hexdigest()


def signature_header(secrets: Sequence[Secret], timestamp: int, raw_body: bytes) -> str:
    """``v1=<current>`` and, during an overlap, ``, v1=<previous>``. At most two secrets."""
    if isinstance(secrets, Secret) or not 1 <= len(secrets) <= 2:
        raise WebhookSigningError("sign with the current secret and at most one previous secret")
    return ", ".join(SIGNATURE_SCHEME + sign(secret, timestamp, raw_body) for secret in secrets)


def delivery_headers(*, event_id: UUID, timestamp: int, signature: str) -> dict[str, str]:
    """The headers of one attempt (§21.6.3). ``signature`` is a ``signature_header`` value."""
    if not isinstance(event_id, UUID):
        raise WebhookSigningError("event_id must be a UUID")
    if not isinstance(signature, str) or not signature.startswith(SIGNATURE_SCHEME):
        raise WebhookSigningError("signature must be a signature_header value")
    return {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        HEADER_WEBHOOK_ID: str(event_id),
        HEADER_TIMESTAMP: format_timestamp(timestamp),
        HEADER_SIGNATURE: signature,
    }


def presented_signatures(header: str) -> list[str]:
    """The ``v1=`` values of an ``AgentPay-Signature`` header; other schemes are ignored."""
    if not isinstance(header, str):
        return []
    return [
        part.strip()[len(SIGNATURE_SCHEME) :]
        for part in header.split(",")
        if part.strip().startswith(SIGNATURE_SCHEME)
    ]


def verify_signature(
    secrets: Sequence[Secret],
    *,
    timestamp: str,
    signature: str,
    raw_body: bytes,
    now: int,
) -> bool:
    """True when ``timestamp`` is within ``TOLERANCE_SECONDS`` of ``now`` and some ``v1=``
    value in ``signature`` is the HMAC of some secret in ``secrets``. Every candidate is
    compared with ``hmac.compare_digest``."""
    if type(now) is not int:
        raise WebhookSigningError("now is an integer of Unix seconds")
    if (
        not isinstance(timestamp, str)
        or not (timestamp.isascii() and timestamp.isdigit())
        or len(timestamp) > MAX_TIMESTAMP_DIGITS
    ):
        return False
    if abs(now - int(timestamp)) > TOLERANCE_SECONDS:
        return False
    if not isinstance(raw_body, bytes):
        return False
    message = _message(timestamp, raw_body)
    expected = [
        hmac.new(_secret_key(secret), message, hashlib.sha256).hexdigest() for secret in secrets
    ]
    candidates = [value for value in presented_signatures(signature) if value.isascii()]
    valid = False
    for digest in expected:
        for candidate in candidates:
            # No early exit: every pair is compared, so timing does not reveal which matched.
            valid |= hmac.compare_digest(digest, candidate)
    return valid
