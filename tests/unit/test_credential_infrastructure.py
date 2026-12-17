"""Pepper keyring with fail-closed startup, UUIDv7 IDs, secret generation (DATA_MODEL §1, §5)."""

from __future__ import annotations

import base64
import re
import uuid

import pytest

from agentpay.domain.secret import Secret
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import (
    LOCAL_ONLY_PEPPER,
    CredentialPepperConfigurationError,
    PepperKeyring,
    credential_keyring_from_settings,
)
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.infrastructure.ids import UuidV7Generator, uuid7
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.settings import Settings

STRONG = "Zk3J9w_nB6xYqR2tLm8VhC4pE1sAoD7uXfGiKjN0b5c"  # 43 characters; test value only
STRONG_2 = "Qm2V8x_rT5yZ1aB9cD3eF7gH4iJ6kL0nO2pS8uW4v1A"  # test value only


def _settings(**values: object) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[arg-type,call-arg]


# ---- keyring: fail-closed startup ----------------------------------------------------------


def test_missing_pepper_stops_startup() -> None:
    with pytest.raises(CredentialPepperConfigurationError, match="AGENTPAY_CREDENTIAL_PEPPER is"):
        credential_keyring_from_settings(_settings(credential_pepper_id="local"))


def test_missing_pepper_id_stops_startup() -> None:
    with pytest.raises(CredentialPepperConfigurationError, match="CREDENTIAL_PEPPER_ID"):
        credential_keyring_from_settings(_settings(credential_pepper=STRONG))


def test_settings_have_no_pepper_default() -> None:
    settings = _settings()
    assert settings.credential_pepper is None
    assert settings.credential_pepper_id is None
    assert settings.credential_peppers_previous is None


def test_settings_read_the_pepper_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER", STRONG)
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER_ID", "k2")
    keyring = credential_keyring_from_settings(_settings())
    key_id, key = keyring.current()
    assert key_id == "k2"
    assert key.reveal() == STRONG.encode("utf-8")


@pytest.mark.parametrize("pepper", ["", "   "])
def test_empty_pepper_stops_startup(pepper: str) -> None:
    with pytest.raises(CredentialPepperConfigurationError):
        credential_keyring_from_settings(
            _settings(credential_pepper=pepper, credential_pepper_id="local")
        )


@pytest.mark.parametrize("key_id", ["", "Local", "-x", "a" * 17, "k_1", "k:1", " k"])
def test_malformed_key_id_stops_startup(key_id: str) -> None:
    with pytest.raises(CredentialPepperConfigurationError, match="key ID"):
        credential_keyring_from_settings(
            _settings(credential_pepper=STRONG, credential_pepper_id=key_id)
        )


def test_local_literal_is_accepted_outside_hosted() -> None:
    for environment in ("local", "test"):
        keyring = credential_keyring_from_settings(
            _settings(
                environment=environment,
                credential_pepper=LOCAL_ONLY_PEPPER,
                credential_pepper_id="local",
            )
        )
        assert keyring.current()[0] == "local"


def test_hosted_refuses_the_local_literal() -> None:
    with pytest.raises(CredentialPepperConfigurationError, match="local-only"):
        credential_keyring_from_settings(
            _settings(
                environment="hosted", credential_pepper=LOCAL_ONLY_PEPPER, credential_pepper_id="k1"
            )
        )


def test_hosted_refuses_a_short_pepper() -> None:
    with pytest.raises(CredentialPepperConfigurationError, match="32 bytes"):
        credential_keyring_from_settings(
            _settings(environment="hosted", credential_pepper="x" * 31, credential_pepper_id="k1")
        )


def test_hosted_refuses_a_short_previous_pepper() -> None:
    with pytest.raises(CredentialPepperConfigurationError, match="32 bytes"):
        credential_keyring_from_settings(
            _settings(
                environment="hosted",
                credential_pepper=STRONG,
                credential_pepper_id="k2",
                credential_peppers_previous="k1:short",
            )
        )


def test_hosted_accepts_strong_peppers() -> None:
    keyring = credential_keyring_from_settings(
        _settings(
            environment="hosted",
            credential_pepper=STRONG,
            credential_pepper_id="k2",
            credential_peppers_previous=f"k1:{STRONG_2}",
        )
    )
    assert keyring.current()[0] == "k2"
    previous = keyring.get("k1")
    assert previous is not None
    assert previous.reveal() == STRONG_2.encode("utf-8")


def test_previous_peppers_are_parsed_and_looked_up_by_id() -> None:
    keyring = credential_keyring_from_settings(
        _settings(
            credential_pepper="current",
            credential_pepper_id="k3",
            credential_peppers_previous="k1:first:with:colons, k2:second",
        )
    )
    current = keyring.get("k3")
    first = keyring.get("k1")
    second = keyring.get("k2")
    assert current is not None and current.reveal() == b"current"
    assert first is not None and first.reveal() == b"first:with:colons"
    assert second is not None and second.reveal() == b"second"
    assert keyring.get("k9") is None


@pytest.mark.parametrize(
    "previous",
    [
        "k1",  # no pepper
        "k1:",  # empty pepper
        ":pepper",  # empty ID
        "K1:pepper",  # malformed ID
        "k1:a,k1:b",  # duplicate ID
        "local:pepper",  # repeats the current ID
        "k1:a,,k2:b",  # empty entry
    ],
)
def test_malformed_previous_peppers_stop_startup(previous: str) -> None:
    with pytest.raises(CredentialPepperConfigurationError):
        credential_keyring_from_settings(
            _settings(
                credential_pepper="current",
                credential_pepper_id="local",
                credential_peppers_previous=previous,
            )
        )


def test_an_empty_previous_peppers_variable_means_none(monkeypatch: pytest.MonkeyPatch) -> None:
    # Deployment templates set the variable to "" between rotations.
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER", STRONG)
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER_ID", "k2")
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPERS_PREVIOUS", "")
    keyring = credential_keyring_from_settings(_settings())
    assert keyring.current()[0] == "k2"
    assert keyring.get("k1") is None


@pytest.mark.parametrize("previous", [" ", "k1:a,", ",k1:a", "k1:a, "])
def test_blank_previous_entries_still_stop_startup(previous: str) -> None:
    with pytest.raises(CredentialPepperConfigurationError):
        credential_keyring_from_settings(
            _settings(
                credential_pepper="current",
                credential_pepper_id="local",
                credential_peppers_previous=previous,
            )
        )


@pytest.mark.parametrize("pepper", [" lead", "trail ", "trail\n", "\tboth "])
def test_a_pepper_with_edge_whitespace_stops_startup_as_current_or_previous(pepper: str) -> None:
    # Whitespace at either end is almost always a copy-paste or env-file artefact, and stripping
    # it silently would change the HMAC key; current and previous follow one rule.
    with pytest.raises(CredentialPepperConfigurationError, match="whitespace"):
        credential_keyring_from_settings(
            _settings(credential_pepper=pepper, credential_pepper_id="local")
        )
    with pytest.raises(CredentialPepperConfigurationError, match="whitespace"):
        credential_keyring_from_settings(
            _settings(
                credential_pepper="current",
                credential_pepper_id="local",
                credential_peppers_previous=f"k1:{pepper}",
            )
        )


def test_a_pepper_holding_the_entry_separator_stops_startup() -> None:
    # "k1:a,k2:b" must have one reading. A current pepper with a comma could never be moved to
    # the previous list intact, so it is refused up front.
    with pytest.raises(CredentialPepperConfigurationError, match="comma"):
        credential_keyring_from_settings(
            _settings(credential_pepper="ab,cd", credential_pepper_id="local")
        )


def test_inner_whitespace_in_a_pepper_is_kept() -> None:
    keyring = credential_keyring_from_settings(
        _settings(
            credential_pepper="cur rent",
            credential_pepper_id="k2",
            credential_peppers_previous="k1:pre vious",
        )
    )
    assert keyring.current()[1].reveal() == b"cur rent"
    previous = keyring.get("k1")
    assert previous is not None and previous.reveal() == b"pre vious"


def test_configuration_errors_never_contain_a_pepper() -> None:
    pepper = "very-distinctive-pepper-value"
    cases = [
        {"environment": "hosted", "credential_pepper": pepper, "credential_pepper_id": "k1"},
        {
            "credential_pepper": "ok",
            "credential_pepper_id": "k1",
            "credential_peppers_previous": f"BAD:{pepper}",
        },
        {
            "credential_pepper": "ok",
            "credential_pepper_id": "k1",
            "credential_peppers_previous": f"k1:{pepper}",
        },
    ]
    for values in cases:
        with pytest.raises(CredentialPepperConfigurationError) as info:
            credential_keyring_from_settings(_settings(**values))
        assert pepper not in str(info.value)
        assert pepper not in repr(info.value)


def test_keyring_repr_does_not_reveal_peppers() -> None:
    keyring = PepperKeyring("k1", Secret(b"distinctive-pepper"), {"k0": Secret(b"old-pepper-x")})
    assert "distinctive-pepper" not in repr(keyring)
    assert "old-pepper-x" not in repr(keyring)


def test_keyring_rejects_non_bytes_keys() -> None:
    with pytest.raises(TypeError):
        PepperKeyring("k1", Secret("text"), {})


# ---- UUIDv7 (ADR-062) ----------------------------------------------------------------------


def test_uuid7_layout() -> None:
    value = uuid7(0x0123_4567_89AB)
    assert value.version == 7
    assert value.variant == uuid.RFC_4122
    assert value.int >> 80 == 0x0123_4567_89AB
    assert re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", str(value)
    )


def test_uuid7_is_ordered_by_millisecond_and_random_within_one() -> None:
    earlier = [uuid7(1_000) for _ in range(50)]
    later = [uuid7(1_001) for _ in range(50)]
    assert max(earlier) < min(later)
    assert len(set(earlier)) == 50


def test_uuid7_rejects_out_of_range_timestamps() -> None:
    with pytest.raises(ValueError):
        uuid7(-1)
    with pytest.raises(ValueError):
        uuid7(1 << 48)


def test_generator_uses_the_injected_clock() -> None:
    generator = UuidV7Generator(time_ms=lambda: 42)
    assert generator.new_id().int >> 80 == 42
    assert UuidV7Generator().new_id().version == 7


# ---- secrets and clock ---------------------------------------------------------------------


def test_generated_secret_is_256_bits_of_base64url() -> None:
    generator = TokenSecretGenerator()
    seen = set()
    for _ in range(20):
        secret = generator.new_secret()
        assert isinstance(secret, Secret)
        text = secret.reveal()
        assert isinstance(text, str)
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", text)
        assert len(base64.urlsafe_b64decode(text + "=")) == 32
        seen.add(text)
    assert len(seen) == 20


def test_system_clock_is_utc_aware() -> None:
    now = SystemClock().now()
    assert now.tzinfo is not None
    assert now.utcoffset() is not None and now.utcoffset().total_seconds() == 0  # type: ignore[union-attr]


# ---- unit of work --------------------------------------------------------------------------


class _BeginFails:
    def __init__(self) -> None:
        self.closed = False

    def begin(self) -> None:
        raise ConnectionError("server closed the connection during BEGIN")

    def close(self) -> None:
        self.closed = True


class _Engine:
    def __init__(self, connection: _BeginFails) -> None:
        self._connection = connection

    def connect(self) -> _BeginFails:
        return self._connection


def test_a_failed_begin_returns_the_connection_to_the_pool() -> None:
    connection = _BeginFails()
    unit = SqlUnitOfWork(_Engine(connection))  # type: ignore[arg-type]
    with pytest.raises(ConnectionError), unit:
        pytest.fail("the block must not run when BEGIN fails")
    assert connection.closed
    with pytest.raises(RuntimeError):
        _ = unit.credentials
