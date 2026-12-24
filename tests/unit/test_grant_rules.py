"""Grant rules: state machine, effective status, token format, keyed hash, lifetime.

DATA_MODEL §19.1, §19.4 (grant trigger), §19.6, §19.8; API_SPEC §17.1, §17.2, §17.10; ADR-114,
ADR-124.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import string
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.authorization.lifetime import (
    DEFAULT_GRANT_TTL_SECONDS,
    MAX_GRANT_TTL_SECONDS,
    MIN_GRANT_TTL_SECONDS,
    InvalidGrantLifetimeError,
    grant_expires_at,
    validate_grant_ttl_seconds,
)
from agentpay.authorization.tokens import (
    GRANT_HASH_LABEL,
    GRANT_TOKEN_LENGTH,
    GRANT_TOKEN_PREFIX,
    MalformedGrantTokenError,
    format_grant_token,
    grant_hash,
    parse_grant_token,
    verify_grant_hash,
)
from agentpay.domain.grant import (
    INITIAL_STATUS,
    TERMINAL_STATUSES,
    GrantStatus,
    can_transition,
    effective_status,
    is_legal_update,
    is_usable,
)
from agentpay.domain.secret import Secret

G = GrantStatus
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
US = timedelta(microseconds=1)

# Transcribed from forbid_grant_reopen (DATA_MODEL §19.4): status moves, hash and key ID unchanged.
MOVES = {
    (G.ISSUED, G.CLAIMED),
    (G.ISSUED, G.REVOKED),
    (G.ISSUED, G.EXPIRED),
    (G.CLAIMED, G.CONSUMED),
}
TERMINAL = {G.CONSUMED, G.REVOKED, G.EXPIRED}

# --- state machine --------------------------------------------------------------------------


def test_status_set_is_plan_section_6() -> None:
    assert {s.value for s in G} == {"ISSUED", "CLAIMED", "CONSUMED", "REVOKED", "EXPIRED"}


def test_born_issued_and_terminal_set() -> None:
    assert INITIAL_STATUS is G.ISSUED
    assert set(TERMINAL_STATUSES) == TERMINAL


@pytest.mark.parametrize(("source", "target"), list(itertools.product(G, G)))
def test_status_moves_are_exactly_the_trigger_list(
    source: GrantStatus, target: GrantStatus
) -> None:
    assert can_transition(source, target) is ((source, target) in MOVES)


@pytest.mark.parametrize(("source", "target"), list(itertools.product(G, G)))
@pytest.mark.parametrize("hash_changed", [False, True])
@pytest.mark.parametrize("key_id_changed", [False, True])
def test_update_rule_equals_the_trigger(
    source: GrantStatus, target: GrantStatus, hash_changed: bool, key_id_changed: bool
) -> None:
    # Re-key: ISSUED stays ISSUED with a new hash (key ID free). Move: hash and key ID unchanged.
    rekey = source is G.ISSUED and target is G.ISSUED and hash_changed
    move = not hash_changed and not key_id_changed and (source, target) in MOVES
    expected = source not in TERMINAL and (rekey or move)
    assert (
        is_legal_update(source, target, hash_changed=hash_changed, key_id_changed=key_id_changed)
        is expected
    )


@pytest.mark.parametrize("source", sorted(TERMINAL))
def test_terminal_grant_refuses_every_update(source: GrantStatus) -> None:
    for target, changed, kid in itertools.product(G, (False, True), (False, True)):
        assert not is_legal_update(source, target, hash_changed=changed, key_id_changed=kid)


def test_claimed_hash_is_frozen_and_same_status_writes_refused() -> None:
    assert not is_legal_update(G.CLAIMED, G.CLAIMED, hash_changed=True, key_id_changed=False)
    assert not is_legal_update(G.CLAIMED, G.CONSUMED, hash_changed=True, key_id_changed=False)
    assert not is_legal_update(G.ISSUED, G.ISSUED, hash_changed=False, key_id_changed=True)
    assert not is_legal_update(G.ISSUED, G.ISSUED, hash_changed=False, key_id_changed=False)


# --- effective status and usability (API_SPEC §17.2) -----------------------------------------


@pytest.mark.parametrize(
    ("offset", "status", "usable"),
    [(-US, G.ISSUED, True), (timedelta(0), G.EXPIRED, False), (US, G.EXPIRED, False)],
)
def test_issued_grant_expires_at_its_instant_not_before(
    offset: timedelta, status: GrantStatus, usable: bool
) -> None:
    assert effective_status(G.ISSUED, NOW, NOW + offset) is status
    assert is_usable(G.ISSUED, NOW, NOW + offset) is usable


@pytest.mark.parametrize("stored", [G.CLAIMED, G.CONSUMED, G.REVOKED, G.EXPIRED])
@pytest.mark.parametrize("offset", [-US, timedelta(0), US])
def test_only_issued_is_derived_and_only_issued_is_usable(
    stored: GrantStatus, offset: timedelta
) -> None:
    assert effective_status(stored, NOW, NOW + offset) is stored
    assert not is_usable(stored, NOW, NOW + offset)


def test_effective_status_compares_instants_across_offsets() -> None:
    ist = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
    assert effective_status(G.ISSUED, NOW, ist) is G.EXPIRED
    assert effective_status(G.ISSUED, ist, NOW - US) is G.ISSUED


@pytest.mark.parametrize("which", ["expires_at", "now"])
def test_grant_time_rules_refuse_naive_instants(which: str) -> None:
    naive = datetime(2026, 12, 24, 12, 0)
    args = {"expires_at": NOW, "now": NOW, which: naive}
    with pytest.raises(ValueError, match=which):
        effective_status(G.ISSUED, **args)
    with pytest.raises(ValueError, match=which):
        is_usable(G.ISSUED, **args)


# --- token format (§19.6, API_SPEC §17.1) ---------------------------------------------------

ALPHABET = string.ascii_letters + string.digits + "-_"
SECRET_43 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123-_9"  # noqa: S105  # nosec B105 (test value)
TOKEN = "grt_" + SECRET_43


def test_token_constants() -> None:
    assert GRANT_TOKEN_PREFIX == "grt_"  # noqa: S105  # nosec B105 (public prefix)
    assert GRANT_TOKEN_LENGTH == 47 == len(TOKEN)


def test_parse_returns_the_43_characters_as_a_secret() -> None:
    secret = parse_grant_token(Secret(TOKEN))
    assert isinstance(secret, Secret)
    assert secret.reveal() == SECRET_43


def test_format_round_trips_and_stays_secret() -> None:
    token = format_grant_token(Secret(SECRET_43))
    assert isinstance(token, Secret)
    assert token.reveal() == TOKEN
    assert str(token) == "[REDACTED]"
    assert parse_grant_token(token).reveal() == SECRET_43


@given(st.text(st.sampled_from(ALPHABET), min_size=43, max_size=43))
def test_every_well_formed_token_parses(secret: str) -> None:
    assert parse_grant_token(format_grant_token(Secret(secret))).reveal() == secret


OFF_BY_ONE = [
    "grt_" + SECRET_43[:-1],  # 42 characters
    "grt_" + SECRET_43 + "A",  # 44 characters
    "grt" + SECRET_43,  # prefix missing its underscore
    "grt_" + SECRET_43[:-1] + "=",  # padding character
    "grt_" + SECRET_43[:-1] + "+",  # base64 (not url) alphabet
    "grt_" + SECRET_43[:-1] + "/",
    "GRT_" + SECRET_43,  # prefix case
    "Grt_" + SECRET_43,
    "agp_" + SECRET_43,  # credential prefix
    " grt_" + SECRET_43,  # surrounding whitespace
    "grt_" + SECRET_43 + " ",
    "grt_" + SECRET_43 + "\n",  # a trailing newline must not pass a $-style match
    "\ngrt_" + SECRET_43,
    "grt_" + SECRET_43[:-1] + "\u00e9",  # non-ASCII letter
    "grt_" + SECRET_43[:-1] + "\uff21",  # full-width A (would pass a Unicode \w)
    "grt_" + SECRET_43[:-1] + "\u0661",  # Arabic-Indic digit (would pass a Unicode \d)
    "",
    "grt_",
]


@pytest.mark.parametrize("value", OFF_BY_ONE)
def test_parse_refuses_every_off_by_one_shape(value: str) -> None:
    with pytest.raises(MalformedGrantTokenError) as info:
        parse_grant_token(Secret(value))
    assert SECRET_43 not in str(info.value)
    assert "grt_" not in str(info.value)


def test_underscore_is_part_of_the_alphabet() -> None:
    # "_" is a base64url character, so "grt__" + 42 characters is a well-formed token.
    assert parse_grant_token(Secret("grt__" + SECRET_43[:-1])).reveal() == "_" + SECRET_43[:-1]


@pytest.mark.parametrize("value", [TOKEN.encode("ascii"), bytearray(b"x")])
def test_parse_refuses_non_text(value: bytes) -> None:
    with pytest.raises(MalformedGrantTokenError):
        parse_grant_token(Secret(bytes(value)))


@given(st.text(max_size=60))
def test_parse_accepts_only_the_full_pattern(value: str) -> None:
    well_formed = (
        len(value) == 47 and value.startswith("grt_") and all(c in ALPHABET for c in value[4:])
    )
    if well_formed:
        assert parse_grant_token(Secret(value)).reveal() == value[4:]
    else:
        with pytest.raises(MalformedGrantTokenError):
            parse_grant_token(Secret(value))


@pytest.mark.parametrize("bad", [SECRET_43[:-1], SECRET_43 + "A", SECRET_43[:-1] + "="])
def test_format_refuses_a_secret_that_is_not_43_base64url(bad: str) -> None:
    with pytest.raises(ValueError):
        format_grant_token(Secret(bad))


# --- keyed hash (§19.6) ---------------------------------------------------------------------

KEY = Secret(b"agentpay-local-only")
GRANT_A = uuid.UUID("0b6f1c2e-3a4d-4e5f-8a9b-1c2d3e4f5a6b")
GRANT_B = uuid.UUID("00000000-0000-4000-8000-000000000001")


def test_hash_label_is_the_documented_bytes() -> None:
    assert GRANT_HASH_LABEL == b"agentpay.authorization-grant.v1"


def test_grant_hash_known_answer_local_key() -> None:
    expected_message = (
        b"agentpay.authorization-grant.v1\x000b6f1c2e-3a4d-4e5f-8a9b-1c2d3e4f5a6b\x00" + b"A" * 43
    )
    digest = grant_hash(KEY, GRANT_A, Secret("A" * 43))
    assert len(digest) == 32
    assert digest == hmac.new(b"agentpay-local-only", expected_message, hashlib.sha256).digest()
    assert digest.hex() == "b1b4864f318ff72d5c1db9dafc7875fff289b040bcc732e71e1c8f6a561e0a04"


def test_grant_hash_known_answer_zero_key_mixed_alphabet() -> None:
    digest = grant_hash(Secret(bytes(32)), GRANT_B, Secret(SECRET_43))
    assert digest.hex() == "5c887ea1019d9065fdca0c2a3e66f822be83ddf3a401c6ee9da66cfbea05639b"


def test_hash_from_grant_a_does_not_verify_for_grant_b() -> None:
    secret = Secret(SECRET_43)
    stored_for_a = grant_hash(KEY, GRANT_A, secret)
    assert verify_grant_hash(KEY, GRANT_A, secret, stored_for_a)
    assert not verify_grant_hash(KEY, GRANT_B, secret, stored_for_a)


@given(
    st.uuids(),
    st.uuids(),
    st.text(st.sampled_from(ALPHABET), min_size=43, max_size=43),
)
def test_grant_id_is_bound_into_the_hash(a: uuid.UUID, b: uuid.UUID, secret: str) -> None:
    if a == b:
        return
    assert grant_hash(KEY, a, Secret(secret)) != grant_hash(KEY, b, Secret(secret))


def test_wrong_secret_or_wrong_key_does_not_verify() -> None:
    stored = grant_hash(KEY, GRANT_A, Secret(SECRET_43))
    other_secret = Secret(SECRET_43[:-1] + "8")
    assert not verify_grant_hash(KEY, GRANT_A, other_secret, stored)
    assert not verify_grant_hash(Secret(b"another-key"), GRANT_A, Secret(SECRET_43), stored)


def test_grant_hash_is_separated_from_the_credential_hash() -> None:
    from agentpay.identity.credentials import credential_mac

    secret = Secret(SECRET_43)
    assert grant_hash(KEY, GRANT_A, secret) != credential_mac(KEY, GRANT_A, secret)


def test_secret_is_hashed_as_presented_not_decoded() -> None:
    # 43 base64url characters carry 258 bits: two spellings that decode alike must differ.
    a = grant_hash(KEY, GRANT_A, Secret("A" * 42 + "A"))
    b = grant_hash(KEY, GRANT_A, Secret("A" * 42 + "B"))
    assert a != b


def test_hash_refuses_a_text_key_and_a_malformed_secret() -> None:
    with pytest.raises(TypeError):
        grant_hash(Secret("text-key"), GRANT_A, Secret(SECRET_43))
    with pytest.raises(ValueError):
        grant_hash(KEY, GRANT_A, Secret("grt_" + SECRET_43))


def test_verify_refuses_a_stored_hash_of_the_wrong_length() -> None:
    stored = grant_hash(KEY, GRANT_A, Secret(SECRET_43))
    assert not verify_grant_hash(KEY, GRANT_A, Secret(SECRET_43), stored[:-1])


# --- lifetime (ADR-114, §19.1) ---------------------------------------------------------------


def test_ttl_bounds_and_default() -> None:
    assert (MIN_GRANT_TTL_SECONDS, DEFAULT_GRANT_TTL_SECONDS, MAX_GRANT_TTL_SECONDS) == (
        30,
        300,
        3600,
    )


@pytest.mark.parametrize("value", [30, 300, 3600])
def test_ttl_in_range_is_accepted(value: int) -> None:
    assert validate_grant_ttl_seconds(value) == value


@pytest.mark.parametrize("value", [29, 3601, 0, -1, 300.0, True, "300", None])
def test_ttl_out_of_range_or_not_int_is_refused(value: object) -> None:
    with pytest.raises(InvalidGrantLifetimeError):
        validate_grant_ttl_seconds(value)


def test_grant_expiry_is_now_plus_ttl_when_the_request_lives_longer() -> None:
    assert grant_expires_at(
        now=NOW, ttl_seconds=300, request_expires_at=NOW + timedelta(hours=1)
    ) == NOW + timedelta(seconds=300)


def test_grant_expiry_is_the_request_deadline_when_that_comes_first() -> None:
    deadline = NOW + timedelta(seconds=10)
    assert grant_expires_at(now=NOW, ttl_seconds=300, request_expires_at=deadline) == deadline


def test_grant_expiry_at_exactly_equal_instants() -> None:
    deadline = NOW + timedelta(seconds=300)
    assert grant_expires_at(now=NOW, ttl_seconds=300, request_expires_at=deadline) == deadline


@pytest.mark.parametrize("offset", [timedelta(0), -US])
def test_no_grant_expiry_at_or_past_the_request_deadline(offset: timedelta) -> None:
    with pytest.raises(ValueError):
        grant_expires_at(now=NOW, ttl_seconds=300, request_expires_at=NOW + offset)


@given(
    ttl=st.integers(min_value=30, max_value=3600),
    remaining=st.timedeltas(min_value=US, max_value=timedelta(days=30)),
)
def test_grant_expiry_is_the_min_rule_and_satisfies_the_lifetime_check(
    ttl: int, remaining: timedelta
) -> None:
    deadline = NOW + remaining
    expires = grant_expires_at(now=NOW, ttl_seconds=ttl, request_expires_at=deadline)
    assert expires == min(NOW + timedelta(seconds=ttl), deadline)
    # authorization_grants_lifetime: expires_at > created_at, at most 3600 s later (GR-6 too).
    assert NOW < expires <= NOW + timedelta(seconds=3600)
    assert expires <= deadline


def test_grant_expiry_refuses_naive_instants_and_bad_ttl() -> None:
    with pytest.raises(ValueError, match="now"):
        grant_expires_at(now=datetime(2026, 12, 24), ttl_seconds=300, request_expires_at=NOW)
    with pytest.raises(ValueError, match="request_expires_at"):
        grant_expires_at(now=NOW, ttl_seconds=300, request_expires_at=datetime(2026, 12, 25))
    with pytest.raises(InvalidGrantLifetimeError):
        grant_expires_at(now=NOW, ttl_seconds=10, request_expires_at=NOW + timedelta(hours=1))
