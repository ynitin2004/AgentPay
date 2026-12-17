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
from hypothesis import assume, given
from hypothesis import strategies as st

from agentpay.audit.records import (
    MAX_REQUEST_PATH_LENGTH,
    SecurityEventReason,
    SecurityEventRecord,
    client_address_from_peer,
    normalise_request_path,
)

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
REDACTED = "[REDACTED]"
"""ADR-072's marker, spelled out here rather than imported, so a change to it fails a test."""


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
    """'%' is encoded too, so two different unredacted paths never share a stored value.
    A redacted one no longer maps back (DATA_MODEL §3.7)."""
    stored = normalise_request_path(decoded)
    assume(REDACTED not in stored)
    expected = decoded if decoded.startswith("/") else "/" + decoded
    assert unquote(stored) == expected


# ---- ADR-072: no agent credential in the stored path ---------------------------------------

CREDENTIAL = "agp_0193e5a8-7b2c-7d4e-9f10-2a3b4c5d6e7f_Zm9vYmFyLWJhei1xdXV4LXNlY3JldC12YWx1ZQ"


@pytest.mark.parametrize(
    ("decoded", "stored"),
    [
        ("/v1/" + CREDENTIAL, "/v1/" + REDACTED),
        ("/v1/" + CREDENTIAL.upper(), "/v1/" + REDACTED),
        ("/v1/" + CREDENTIAL + "/rest", "/v1/" + REDACTED + "/rest"),
        ("/v1/me?access_token=" + CREDENTIAL, "/v1/me%3Faccess_token=" + REDACTED),
        ("/v1/me#" + CREDENTIAL, "/v1/me%23" + REDACTED),
        ("/v1/xAgP_y.z", "/v1/x" + REDACTED + ".z"),
        ("/v1/agp_", "/v1/" + REDACTED),
        ("agp_x", "/" + REDACTED),
        ("/v1/agp_a/agp_b", "/v1/" + REDACTED + "/" + REDACTED),
        # The run's 'a' is the second hex digit of an escape: the whole escape goes with it.
        ("/v1/\ngp_abc", "/v1/" + REDACTED),
        ("/v1/\xaagp_abc", "/v1/%C2" + REDACTED),
        ("/v1/Êgp_", "/v1/%C3" + REDACTED),
        # A literal '%' before the run is itself encoded, so its escape stays whole.
        ("/v1/%agp_x", "/v1/%25" + REDACTED),
        # Only agp_ followed by base64url is a run; other text is kept.
        ("/v1/agp-x/agp/ag_p", "/v1/agp-x/agp/ag_p"),
        ("/v1/agp_x~y", "/v1/" + REDACTED + "~y"),
        # Residual risk accepted by ADR-072: a double-encoded prefix is stored.
        ("/v1/agp%5Fx", "/v1/agp%255Fx"),
    ],
)
def test_every_credential_run_is_replaced_by_the_marker(decoded: str, stored: str) -> None:
    assert normalise_request_path(decoded) == stored
    assert _record_with_path(stored).request_path == stored


@pytest.mark.parametrize(
    "path", ["/v1/agp_x", "/v1/AGP_X", "/v1/aGp_", "/agp_", "/v1/%0Aagp_", "/v1/%0Agp_"]
)
def test_the_record_refuses_a_path_with_a_credential_prefix(path: str) -> None:
    with pytest.raises(ValueError, match="request_path") as info:
        _record_with_path(path)
    assert path not in str(info.value)


def test_a_marker_straddling_the_limit_is_cut_whole() -> None:
    # The marker would start at index 2041 and end past 2048: the cut drops all of it.
    prefix = "/" + "b" * (MAX_REQUEST_PATH_LENGTH - 8)
    stored = normalise_request_path(prefix + "agp_x")
    assert stored == prefix
    _record_with_path(stored)


def test_a_marker_ending_at_the_limit_is_kept() -> None:
    prefix = "/" + "b" * (MAX_REQUEST_PATH_LENGTH - len(REDACTED) - 1)
    stored = normalise_request_path(prefix + "agp_x/more")
    assert stored == prefix + REDACTED
    assert len(stored) == MAX_REQUEST_PATH_LENGTH


def test_redaction_can_lengthen_a_path_and_the_limit_is_applied_after_it() -> None:
    # 2048 decoded characters, all of them short runs: the redacted text is longer than the
    # limit and is cut, still without a split marker.
    stored = normalise_request_path("/" + "agp_/" * 409 + "ab")
    assert len(stored) <= MAX_REQUEST_PATH_LENGTH
    assert stored.endswith(REDACTED + "/")
    _record_with_path(stored)


def test_an_escape_after_a_complete_marker_is_still_not_split() -> None:
    padding = MAX_REQUEST_PATH_LENGTH - 1 - len(REDACTED) - 1
    stored = normalise_request_path("/agp_/" + "a" * (padding - 1) + "?" * 4)
    assert stored.startswith("/" + REDACTED + "/")
    assert len(stored) <= MAX_REQUEST_PATH_LENGTH
    assert not stored.endswith("%") and "%" not in stored[-2:]
    _record_with_path(stored)


_CREDENTIAL_ALPHABET = st.sampled_from(
    ["a", "g", "p", "_", "A", "G", "P", "/", "-", "%", "?", "\n", "\xaa", "\xca", "x", "é", "["]
)


@given(st.lists(_CREDENTIAL_ALPHABET, max_size=2500).map("".join))
def test_no_stored_path_contains_a_credential_prefix(decoded: str) -> None:
    stored = normalise_request_path(decoded)
    assert "agp_" not in stored.lower()
    assert len(stored) <= MAX_REQUEST_PATH_LENGTH
    assert "%" not in stored[-2:]
    if "[" in stored:
        assert stored.rfind("]") > stored.rfind("[")
    _record_with_path(stored)


@given(st.text(max_size=300), st.text(max_size=300))
def test_a_credential_between_any_two_texts_is_never_stored(before: str, after: str) -> None:
    stored = normalise_request_path(before + CREDENTIAL + after)
    assert "agp_" not in stored.lower()
    assert "Zm9vYmFy" not in stored
    _record_with_path(stored)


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
