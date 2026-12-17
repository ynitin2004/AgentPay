"""The request columns of a security event never stop the record (QA-M1-18-5, ADR-068).

``normalise_request_path`` turns any path an ASGI server can decode into a value
``SecurityEventRecord`` accepts; ``client_address_from_peer`` turns the ASGI ``client`` host
into an IP address or ``None``.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from urllib.parse import unquote

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.audit.records import (
    MAX_REQUEST_PATH_LENGTH,
    SecurityEventReason,
    SecurityEventRecord,
    client_address_from_peer,
    normalise_request_path,
)

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)


def _record_with_path(path: str) -> SecurityEventRecord:
    return SecurityEventRecord(
        id=uuid.uuid4(),
        created_at=NOW,
        reason=SecurityEventReason.MISSING_AUTHORIZATION,
        correlation_id="req-1",
        request_method="GET",
        request_path=path,
    )


@pytest.mark.parametrize(
    ("decoded", "stored"),
    [
        ("/v1/agents/me", "/v1/agents/me"),
        ("/v1/agents/me?", "/v1/agents/me%3F"),
        ("/v1/agents/me?token=abc", "/v1/agents/me%3Ftoken=abc"),
        ("/v1/\x00agents", "/v1/%00agents"),
        ("/v1/\nagents\r", "/v1/%0Aagents%0D"),
        ("/v1/\x7f", "/v1/%7F"),
        ("/v1/a#b", "/v1/a%23b"),
        ("/v1/100%", "/v1/100%25"),
        ("/v1/café", "/v1/caf%C3%A9"),
        ("/v1/\u0085‮", "/v1/%C2%85%E2%80%AE"),
        ("/v1/a b", "/v1/a%20b"),
        ("/v1/\ud800", "/v1/%3F"),
        ("", "/"),
        ("*", "/*"),
        ("v1/agents", "/v1/agents"),
    ],
)
def test_a_decoded_path_is_re_encoded_into_an_acceptable_value(decoded: str, stored: str) -> None:
    assert normalise_request_path(decoded) == stored
    assert _record_with_path(stored).request_path == stored


def test_a_path_that_was_not_text_becomes_the_root() -> None:
    assert normalise_request_path(None) == "/"
    assert normalise_request_path(b"/v1") == "/"


def test_an_over_long_path_is_cut_to_the_column_limit() -> None:
    stored = normalise_request_path("/" + "a" * 5000)
    assert stored == "/" + "a" * (MAX_REQUEST_PATH_LENGTH - 1)
    _record_with_path(stored)


@pytest.mark.parametrize("padding", [MAX_REQUEST_PATH_LENGTH - 3, MAX_REQUEST_PATH_LENGTH - 2])
def test_the_cut_never_splits_a_percent_escape(padding: int) -> None:
    stored = normalise_request_path("/" + "a" * (padding - 1) + "?" * 10)
    assert len(stored) <= MAX_REQUEST_PATH_LENGTH
    assert not stored[-2:].startswith("%") and not stored.endswith("%")
    assert unquote(stored).startswith("/" + "a" * (padding - 1))
    _record_with_path(stored)


@given(st.text(max_size=3000))
def test_every_decodable_path_gives_a_value_the_record_accepts(decoded: str) -> None:
    stored = normalise_request_path(decoded)
    assert len(stored) <= MAX_REQUEST_PATH_LENGTH
    assert stored.isascii()
    _record_with_path(stored)


@given(st.text(alphabet=st.characters(exclude_categories=["Cs"]), max_size=500))
def test_a_short_path_maps_back_to_the_decoded_path(decoded: str) -> None:
    """'%' is encoded too, so two different decoded paths never share a stored value."""
    expected = decoded if decoded.startswith("/") else "/" + decoded
    assert unquote(normalise_request_path(decoded)) == expected


@pytest.mark.parametrize(
    ("host", "stored"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("127.0.0.1", "127.0.0.1"),
        ("2001:db8::1", "2001:db8::1"),
        ("::1", "::1"),
        ("fe80::1%eth0", "fe80::1"),
        ("fe80::1%25", "fe80::1"),
        ("2001:DB8::1", "2001:db8::1"),
    ],
)
def test_an_ip_peer_is_stored_without_a_zone_index(host: str, stored: str) -> None:
    assert client_address_from_peer(host) == stored


@pytest.mark.parametrize(
    "host",
    [
        None,
        "",
        "testclient",
        "/run/agentpay.sock",
        "203.0.113.7:443",
        "203.0.113.7%eth0",
        "localhost",
        b"127.0.0.1",
        ("127.0.0.1", 1),
        "%eth0",
    ],
)
def test_anything_else_is_no_address(host: object) -> None:
    assert client_address_from_peer(host) is None
