"""The M8-06d reference receiver (``apps.webhook_receiver``, ADR-188) against the §21.7
contract (task M8-06e; W1, W2, W3, W13). Activates when the receiver merges.

Every vector is signed by this file's own §21.6.3 HMAC, never by ``agentpay``, so the receiver
is checked against an implementation it shares no code with. The verdict of the production
``verify_delivery`` must equal the verbatim §21.7 function's on every vector.
"""

from __future__ import annotations

import ast
import uuid
from collections.abc import Callable
from pathlib import Path

import pytest

pytest.importorskip("apps.webhook_receiver")

from tests.integration.conftest import REPO_ROOT
from tests.integration.m8_webhook_qa_support import (
    MemoryDedupe,
    delivery_headers,
    new_secret,
    reference_signature,
    sample_body,
    verify_delivery,
)

NOW = 1_798_450_000


def production_verify() -> Callable[..., str]:
    from apps.webhook_receiver.app import verify_delivery as function

    return lambda *args, **kwargs: str(function(*args, **kwargs))


def _vectors() -> list[tuple[str, list[str], dict[str, str], bytes, int]]:
    secret, other, previous = new_secret(), new_secret(), new_secret()
    event = uuid.uuid4()
    body = sample_body(event).encode()
    good = delivery_headers(str(event), body, [secret], NOW)
    dual = delivery_headers(str(event), body, [secret, previous], NOW)
    flipped = bytearray(body)
    flipped[10] ^= 1
    mac = reference_signature(secret, str(NOW), body)
    filler = "v1=" + "0" * 64
    four = ", ".join([good["AgentPay-Signature"], filler, filler, filler])
    five = ", ".join([filler, filler, filler, filler, good["AgentPay-Signature"]])
    array_body = b"[]"
    array_headers = delivery_headers(str(event), array_body, [secret], NOW)
    return [
        (
            "id differs from body",
            [secret],
            {**good, "AgentPay-Webhook-Id": str(uuid.uuid4())},
            body,
            NOW,
        ),
        ("four candidates", [secret], {**good, "AgentPay-Signature": four}, body, NOW),
        ("five candidates", [secret], {**good, "AgentPay-Signature": five}, body, NOW),
        (
            "non-ascii candidate",
            [secret],
            {**good, "AgentPay-Signature": "v1=" + "é" * 64},
            body,
            NOW,
        ),
        ("signed array body", [secret], array_headers, array_body, NOW),
        ("valid", [secret], good, body, NOW),
        ("wrong secret", [other], good, body, NOW),
        ("changed byte", [secret], good, bytes(flipped), NOW),
        ("no signature", [secret], {**good, "AgentPay-Signature": ""}, body, NOW),
        ("v0 only", [secret], {**good, "AgentPay-Signature": f"v0={mac}"}, body, NOW),
        ("stale 301", [secret], good, body, NOW + 301),
        ("future 301", [secret], good, body, NOW - 301),
        ("edge 300", [secret], good, body, NOW + 300),
        ("tampered ts", [secret], {**good, "AgentPay-Webhook-Timestamp": str(NOW + 5)}, body, NOW),
        ("no id", [secret], {**good, "AgentPay-Webhook-Id": ""}, body, NOW),
        ("dual, previous only", [previous], dual, body, NOW),
        ("dual, current only", [secret], dual, body, NOW),
        ("dual, neither", [other], dual, body, NOW),
    ]


EXPECTED = {
    "valid": "accept",
    "edge 300": "accept",
    "dual, previous only": "accept",
    "dual, current only": "accept",
    "four candidates": "accept",
}


@pytest.mark.parametrize("index", range(len(_vectors())))
def test_production_verdict_equals_the_reference_verdict(index: int) -> None:
    name, secrets, headers, body, now = _vectors()[index]
    expected = verify_delivery(secrets, headers, body, MemoryDedupe(), now=now)
    actual = production_verify()(secrets, headers, body, MemoryDedupe(), now=now)
    assert expected == EXPECTED.get(name, "reject"), name
    assert actual == expected, name


def test_w2_production_rejects_a_replay_under_a_fresh_id_header() -> None:
    secret, store = new_secret(), MemoryDedupe()
    event = uuid.uuid4()
    body = sample_body(event).encode()
    headers = delivery_headers(str(event), body, [secret], NOW)
    verify = production_verify()
    assert verify([secret], dict(headers), body, store, now=NOW) == "accept"
    headers["AgentPay-Webhook-Id"] = str(uuid.uuid4())
    assert verify([secret], headers, body, store, now=NOW + 1) == "reject"
    assert len(store.seen) == 1


def test_w2_production_replay_within_window_is_duplicate_once() -> None:
    secret, store = new_secret(), MemoryDedupe()
    event = uuid.uuid4()
    body = sample_body(event).encode()
    headers = delivery_headers(str(event), body, [secret], NOW)
    verify = production_verify()
    assert [verify([secret], headers, body, store, now=NOW + d) for d in (0, 100, 300)] == [
        "accept",
        "duplicate",
        "duplicate",
    ]
    assert verify([secret], headers, body, store, now=NOW + 301) == "reject"


def test_w1_production_checks_signature_before_recording_the_id() -> None:
    secret, store = new_secret(), MemoryDedupe()
    event = uuid.uuid4()
    body = sample_body(event).encode()
    forged = delivery_headers(str(event), body, [new_secret()], NOW)
    assert production_verify()([secret], forged, body, store, now=NOW) == "reject"
    assert store.calls == 0


def test_the_receiver_imports_nothing_from_agentpay() -> None:
    """ADR-188: two independent implementations, or the signature tests prove nothing."""
    package = Path(REPO_ROOT) / "apps" / "webhook_receiver"
    offenders: list[str] = []
    for path in package.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            offenders += [
                f"{path.name}:{name}"
                for name in names
                if name.split(".")[0] in {"agentpay", "apps"} and "webhook_receiver" not in name
            ]
    assert offenders == []
