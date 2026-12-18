"""Agent credential format, keyed hash, lifetime and status rules (DATA_MODEL §5, §8.2)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import (
    CREDENTIAL_LENGTH,
    DEFAULT_LIFETIME_DAYS,
    LAST_USED_WRITE_INTERVAL,
    MAX_LIFETIME_DAYS,
    MIN_LIFETIME_DAYS,
    CredentialCheck,
    CredentialStatus,
    InvalidCredentialLifetimeError,
    MalformedCredentialError,
    RevocationReason,
    StoredCredential,
    check_stored_credential,
    credential_expires_at,
    credential_mac,
    credential_status,
    format_agent_credential,
    last_used_write_due,
    parse_agent_credential,
    verify_credential_mac,
    verify_unknown_credential,
)
from agentpay.identity.scopes import Scope

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
CREDENTIAL_ID = uuid.UUID("c7a91e02-4b6d-4e3f-9a58-1d2c3b4a5e6f")
KEY = Secret(b"test-pepper-not-a-real-secret-000")
OTHER_KEY = Secret(b"another-test-pepper-not-real-0000")


def _secret_text() -> str:
    return secrets.token_urlsafe(32)


def _presented(credential_id: uuid.UUID = CREDENTIAL_ID, secret_text: str | None = None) -> str:
    return f"agp_{credential_id}_{secret_text or _secret_text()}"


# ---- format and parsing (§5.1) -------------------------------------------------------------


def test_a_generated_secret_text_has_the_specified_shape() -> None:
    text = _secret_text()
    assert len(text) == 43
    assert len(base64.urlsafe_b64decode(text + "=")) == 32


def test_parse_splits_at_fixed_offsets() -> None:
    secret_text = "_" + "a" * 41 + "_"  # underscores inside the secret must not shift the split
    parsed = parse_agent_credential(Secret(_presented(secret_text=secret_text)))
    assert parsed.credential_id == CREDENTIAL_ID
    assert parsed.secret.reveal() == secret_text


def test_format_then_parse_round_trips() -> None:
    secret_text = _secret_text()
    formatted = format_agent_credential(CREDENTIAL_ID, Secret(secret_text))
    assert isinstance(formatted, Secret)
    raw = formatted.reveal()
    assert isinstance(raw, str)
    assert len(raw) == CREDENTIAL_LENGTH == 84
    parsed = parse_agent_credential(formatted)
    assert parsed.credential_id == CREDENTIAL_ID
    assert parsed.secret.reveal() == secret_text


@pytest.mark.parametrize(
    "value",
    [
        "",
        "agp_",
        _presented()[:-1],  # 83 characters
        _presented() + "a",  # 85 characters
        _presented().replace("agp_", "agx_", 1),
        _presented().replace("agp_", "AGP_", 1),
        _presented(uuid.UUID(int=CREDENTIAL_ID.int)).upper().replace("AGP_", "agp_", 1),
        "agp_" + str(CREDENTIAL_ID).replace("-", "") + "____" + _secret_text(),
        _presented()[:40] + "-" + _presented()[41:],  # separator is not "_"
        _presented()[:-1] + "=",  # padding is not base64url text
        _presented()[:-1] + "\N{LATIN SMALL LETTER E WITH ACUTE}",  # non-ASCII
        _presented()[:-1] + "\n",
        " " + _presented()[1:],
    ],
)
def test_parse_rejects_anything_outside_the_pattern(value: str) -> None:
    with pytest.raises(MalformedCredentialError):
        parse_agent_credential(Secret(value))


def test_parse_rejects_bytes() -> None:
    with pytest.raises(MalformedCredentialError):
        parse_agent_credential(Secret(_presented().encode("ascii")))


def test_parse_error_does_not_echo_the_presented_value() -> None:
    value = _presented()[:-1] + "!"
    with pytest.raises(MalformedCredentialError) as info:
        parse_agent_credential(Secret(value))
    assert value[41:] not in str(info.value)
    assert str(CREDENTIAL_ID) not in str(info.value)


def test_format_rejects_a_secret_that_is_not_43_base64url_characters() -> None:
    with pytest.raises(ValueError, match="secret"):
        format_agent_credential(CREDENTIAL_ID, Secret("short"))
    with pytest.raises(ValueError, match="secret"):
        format_agent_credential(CREDENTIAL_ID, Secret(b"x" * 43))


# ---- keyed hash (§5.2) ---------------------------------------------------------------------


def test_mac_matches_the_specified_construction() -> None:
    secret_text = _secret_text()
    expected = hmac.new(
        b"test-pepper-not-a-real-secret-000",
        b"agentpay.agent-credential.v1\x00"
        + str(CREDENTIAL_ID).encode("ascii")
        + b"\x00"
        + secret_text.encode("ascii"),
        hashlib.sha256,
    ).digest()
    assert credential_mac(KEY, CREDENTIAL_ID, Secret(secret_text)) == expected


def test_mac_never_equals_or_contains_the_raw_secret() -> None:
    secret_text = _secret_text()
    mac = credential_mac(KEY, CREDENTIAL_ID, Secret(secret_text))
    assert len(mac) == 32
    raw_forms = [
        secret_text.encode("ascii"),
        base64.urlsafe_b64decode(secret_text + "="),
        _presented(secret_text=secret_text).encode("ascii"),
    ]
    for raw in raw_forms:
        assert mac != raw
        assert raw not in mac
    assert secret_text not in mac.hex()
    assert secret_text not in base64.urlsafe_b64encode(mac).decode("ascii")


def test_mac_depends_on_the_credential_id() -> None:
    secret = Secret(_secret_text())
    other_id = uuid.UUID("00000000-0000-7000-8000-000000000001")
    mac = credential_mac(KEY, CREDENTIAL_ID, secret)
    assert credential_mac(KEY, other_id, secret) != mac
    # A hash copied onto another credential's row never verifies (ID binding, §5.2).
    assert not verify_credential_mac(KEY, other_id, secret, mac)


def test_mac_depends_on_the_key_and_the_secret() -> None:
    secret = Secret(_secret_text())
    mac = credential_mac(KEY, CREDENTIAL_ID, secret)
    assert credential_mac(OTHER_KEY, CREDENTIAL_ID, secret) != mac
    assert credential_mac(KEY, CREDENTIAL_ID, Secret(_secret_text())) != mac


def test_mac_is_deterministic() -> None:
    secret = Secret(_secret_text())
    assert credential_mac(KEY, CREDENTIAL_ID, secret) == credential_mac(KEY, CREDENTIAL_ID, secret)


def test_mac_requires_a_bytes_key_and_a_well_formed_secret() -> None:
    with pytest.raises(TypeError):
        credential_mac(Secret("text-key"), CREDENTIAL_ID, Secret(_secret_text()))
    with pytest.raises(ValueError, match="secret"):
        credential_mac(KEY, CREDENTIAL_ID, Secret("not-a-secret"))


def test_verify_accepts_the_right_secret_and_rejects_others() -> None:
    secret = Secret(_secret_text())
    mac = credential_mac(KEY, CREDENTIAL_ID, secret)
    assert verify_credential_mac(KEY, CREDENTIAL_ID, secret, mac)
    assert not verify_credential_mac(KEY, CREDENTIAL_ID, Secret(_secret_text()), mac)
    assert not verify_credential_mac(OTHER_KEY, CREDENTIAL_ID, secret, mac)
    assert not verify_credential_mac(KEY, CREDENTIAL_ID, secret, mac[:-1] + bytes([mac[-1] ^ 1]))


def test_verify_unknown_credential_always_fails() -> None:
    assert verify_unknown_credential(KEY, CREDENTIAL_ID, Secret(_secret_text())) is False


# ---- lifetime (§13: 1 to 365 days, default 90) ----------------------------------------------


def test_lifetime_constants() -> None:
    assert (MIN_LIFETIME_DAYS, DEFAULT_LIFETIME_DAYS, MAX_LIFETIME_DAYS) == (1, 90, 365)


@pytest.mark.parametrize("days", [1, 90, 365])
def test_expiry_is_whole_24_hour_days(days: int) -> None:
    assert credential_expires_at(NOW, days) == NOW + timedelta(hours=24 * days)


@pytest.mark.parametrize("days", [0, -1, 366, True, 1.0, "90"])
def test_lifetime_out_of_range_or_wrong_type_is_rejected(days: object) -> None:
    with pytest.raises(InvalidCredentialLifetimeError):
        credential_expires_at(NOW, days)  # type: ignore[arg-type]


def test_expiry_beyond_the_representable_range_is_rejected() -> None:
    # Python datetimes are always finite; the 'infinity' that QA found passing the database
    # lifetime CHECK (M1-22) cannot be produced here, and an overflowing expiry is an error.
    near_the_end = datetime(9999, 12, 31, tzinfo=UTC)
    with pytest.raises(InvalidCredentialLifetimeError, match="range"):
        credential_expires_at(near_the_end, 1)


def test_expiry_requires_an_aware_timestamp() -> None:
    with pytest.raises(ValueError, match="timezone"):
        credential_expires_at(NOW.replace(tzinfo=None), 90)


# ---- derived status (§8.2) -----------------------------------------------------------------


def test_status_is_derived_from_revocation_then_expiry() -> None:
    expires = NOW + timedelta(days=1)
    assert credential_status(None, expires, NOW) is CredentialStatus.ACTIVE
    assert credential_status(None, expires, expires) is CredentialStatus.EXPIRED
    assert credential_status(NOW, expires, NOW) is CredentialStatus.REVOKED
    assert credential_status(NOW, NOW, expires) is CredentialStatus.REVOKED


def test_last_used_is_written_at_most_once_per_interval() -> None:
    assert timedelta(seconds=60) == LAST_USED_WRITE_INTERVAL
    assert last_used_write_due(None, NOW)
    assert not last_used_write_due(NOW - timedelta(seconds=59), NOW)
    assert not last_used_write_due(NOW - timedelta(seconds=60), NOW)
    assert last_used_write_due(NOW - timedelta(seconds=60, microseconds=1), NOW)
    assert not last_used_write_due(NOW + timedelta(seconds=5), NOW)  # never backwards


# ---- verification decision (§5.3 steps 3-5, §8.2) ------------------------------------------


def _stored(
    secret: Secret,
    *,
    key: Secret = KEY,
    revoked_at: datetime | None = None,
    reason: RevocationReason | None = None,
    expires_at: datetime = NOW + timedelta(days=30),
    agent_status: AgentStatus = AgentStatus.ACTIVE,
) -> StoredCredential:
    return StoredCredential(
        credential_id=CREDENTIAL_ID,
        tenant_id=uuid.uuid4(),
        agent_id=uuid.uuid4(),
        credential_hash=credential_mac(key, CREDENTIAL_ID, secret),
        hash_key_id="k1",
        scopes=(Scope.PURCHASE_READ,),
        created_at=NOW - timedelta(days=1),
        expires_at=expires_at,
        revoked_at=revoked_at,
        revocation_reason=reason,
        last_used_at=None,
        agent_name="laptop-buyer",
        agent_status=agent_status,
    )


def test_check_accepts_an_active_credential_with_the_right_secret() -> None:
    secret = Secret(_secret_text())
    assert check_stored_credential(_stored(secret), KEY, secret, NOW) is CredentialCheck.ACCEPTED


def test_a_suspended_agent_still_authenticates() -> None:
    secret = Secret(_secret_text())
    stored = _stored(secret, agent_status=AgentStatus.SUSPENDED)
    assert check_stored_credential(stored, KEY, secret, NOW) is CredentialCheck.ACCEPTED


def test_wrong_secret_is_a_mismatch_even_when_revoked_or_expired() -> None:
    secret = Secret(_secret_text())
    wrong = Secret(_secret_text())
    for stored in (
        _stored(secret),
        _stored(secret, revoked_at=NOW, reason=RevocationReason.ROTATED),
        _stored(secret, expires_at=NOW),
    ):
        assert check_stored_credential(stored, KEY, wrong, NOW) is CredentialCheck.SECRET_MISMATCH


def test_revocation_is_reported_before_expiry() -> None:
    secret = Secret(_secret_text())
    rotated = _stored(secret, revoked_at=NOW, reason=RevocationReason.ROTATED, expires_at=NOW)
    assert check_stored_credential(rotated, KEY, secret, NOW) is CredentialCheck.ROTATED
    with_agent = _stored(
        secret,
        revoked_at=NOW,
        reason=RevocationReason.AGENT_REVOKED,
        agent_status=AgentStatus.REVOKED,
    )
    assert check_stored_credential(with_agent, KEY, secret, NOW) is CredentialCheck.AGENT_REVOKED


def test_revoked_agent_with_unrevoked_credential_is_treated_as_agent_revoked() -> None:
    secret = Secret(_secret_text())
    stored = _stored(secret, agent_status=AgentStatus.REVOKED)
    assert check_stored_credential(stored, KEY, secret, NOW) is CredentialCheck.AGENT_REVOKED


def test_expiry_is_exclusive_of_the_expiry_instant() -> None:
    secret = Secret(_secret_text())
    stored = _stored(secret, expires_at=NOW)
    assert check_stored_credential(stored, KEY, secret, NOW) is CredentialCheck.EXPIRED
    later = _stored(secret, expires_at=NOW + timedelta(microseconds=1))
    assert check_stored_credential(later, KEY, secret, NOW) is CredentialCheck.ACCEPTED


def test_key_not_loaded_fails_closed_for_an_active_credential() -> None:
    secret = Secret(_secret_text())
    assert check_stored_credential(_stored(secret), None, secret, NOW) is (
        CredentialCheck.KEY_UNAVAILABLE
    )


def test_key_not_loaded_is_unverifiable_for_a_revoked_or_expired_credential() -> None:
    secret = Secret(_secret_text())
    for stored in (
        _stored(secret, revoked_at=NOW, reason=RevocationReason.ROTATED),
        _stored(secret, expires_at=NOW),
        _stored(secret, agent_status=AgentStatus.REVOKED),
    ):
        assert check_stored_credential(stored, None, secret, NOW) is (
            CredentialCheck.SECRET_UNVERIFIABLE
        )
