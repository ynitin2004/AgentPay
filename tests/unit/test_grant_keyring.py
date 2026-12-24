"""Grant hash keys from settings (DATA_MODEL §19.6, ADR-124 with the ADR-060 rules; F-92).

The keyring refuses to build (so the API refuses to start) when a key or its ID is missing or
malformed, and, when hosted, for the local-only literal, a key under 32 bytes, or a key equal to
any credential pepper. No message ever carries a key value.
"""

from __future__ import annotations

from typing import Any

import pytest

from agentpay.domain.secret import Secret
from agentpay.infrastructure.grant_keyring import (
    LOCAL_ONLY_GRANT_KEY,
    GrantKeyConfigurationError,
    GrantKeyring,
    grant_keyring_from_settings,
)
from agentpay.infrastructure.settings import Settings

HOSTED_KEY = "hosted-grant-key-for-unit-tests-" + "k" * 16
HOSTED_PEPPER = "hosted-pepper-for-unit-tests-xx-" + "p" * 16


def _settings(**values: Any) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


def _local(**values: Any) -> Settings:
    base: dict[str, Any] = {"grant_hash_key": LOCAL_ONLY_GRANT_KEY, "grant_hash_key_id": "local"}
    return _settings(**(base | values))


def _hosted(**values: Any) -> Settings:
    base: dict[str, Any] = {
        "environment": "hosted",
        "grant_hash_key": HOSTED_KEY,
        "grant_hash_key_id": "g1",
        "credential_pepper": HOSTED_PEPPER,
        "credential_pepper_id": "p1",
    }
    return _settings(**(base | values))


@pytest.fixture(autouse=True)
def _no_grant_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "AGENTPAY_GRANT_HASH_KEY",
        "AGENTPAY_GRANT_HASH_KEY_ID",
        "AGENTPAY_GRANT_HASH_KEYS_PREVIOUS",
        "AGENTPAY_CREDENTIAL_PEPPER",
        "AGENTPAY_CREDENTIAL_PEPPERS_PREVIOUS",
        "AGENTPAY_ENVIRONMENT",
        "AGENTPAY_GRANT_TTL_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)


def test_the_local_literal_builds_a_keyring_with_its_id() -> None:
    keyring = grant_keyring_from_settings(_local())

    key_id, key = keyring.current()
    assert key_id == "local"
    assert key.reveal() == LOCAL_ONLY_GRANT_KEY.encode()
    assert keyring.get("local") is key
    assert keyring.get("other") is None
    assert LOCAL_ONLY_GRANT_KEY not in repr(keyring)


@pytest.mark.parametrize("missing", ["grant_hash_key", "grant_hash_key_id"])
def test_a_missing_setting_refuses_and_names_it(missing: str) -> None:
    values = {"grant_hash_key": LOCAL_ONLY_GRANT_KEY, "grant_hash_key_id": "local"}
    del values[missing]
    with pytest.raises(GrantKeyConfigurationError, match="AGENTPAY_GRANT_HASH_KEY"):
        grant_keyring_from_settings(_settings(**values))


@pytest.mark.parametrize("key_id", ["", "Local", "-local", "a" * 17, "lo cal", "loc_al"])
def test_a_malformed_key_id_is_refused(key_id: str) -> None:
    with pytest.raises(GrantKeyConfigurationError, match="AGENTPAY_GRANT_HASH_KEY_ID"):
        grant_keyring_from_settings(_local(grant_hash_key_id=key_id))


@pytest.mark.parametrize("key", ["", "   ", " padded-key", "padded-key ", "with,comma"], ids=repr)
def test_an_unusable_key_is_refused_everywhere_without_echo(key: str) -> None:
    with pytest.raises(GrantKeyConfigurationError) as refused:
        grant_keyring_from_settings(_local(grant_hash_key=key))
    if key.strip():
        assert key.strip() not in str(refused.value)


def test_a_hosted_strong_key_of_its_own_builds() -> None:
    keyring = grant_keyring_from_settings(_hosted())
    assert keyring.current()[0] == "g1"


@pytest.mark.parametrize(
    ("key", "rule"),
    [
        (LOCAL_ONLY_GRANT_KEY, "local-only"),
        ("s" * 31, "at least 32 bytes"),
        (HOSTED_PEPPER, "differ from every credential pepper"),
    ],
    ids=["local-literal", "short", "equal-to-pepper"],
)
def test_a_hosted_process_refuses_a_weak_key(key: str, rule: str) -> None:
    with pytest.raises(GrantKeyConfigurationError, match=rule) as refused:
        grant_keyring_from_settings(_hosted(grant_hash_key=key))
    assert key not in str(refused.value)


def test_a_hosted_key_equal_to_a_previous_pepper_is_refused() -> None:
    old_pepper = "an-older-hosted-pepper-value-xx-" + "o" * 16
    with pytest.raises(GrantKeyConfigurationError, match="credential pepper"):
        grant_keyring_from_settings(
            _hosted(grant_hash_key=old_pepper, credential_peppers_previous=f"p0:{old_pepper}")
        )


def test_the_local_literal_equal_to_the_local_pepper_is_allowed_outside_hosted() -> None:
    settings = _local(credential_pepper=LOCAL_ONLY_GRANT_KEY, credential_pepper_id="local")
    assert grant_keyring_from_settings(settings).current()[0] == "local"


def test_previous_keys_are_loaded_for_verification_only() -> None:
    keyring = grant_keyring_from_settings(
        _local(grant_hash_keys_previous="old1:first-old-key, old2:second:old:key")
    )
    assert keyring.current()[0] == "local"
    first, second = keyring.get("old1"), keyring.get("old2")
    assert first is not None and first.reveal() == b"first-old-key"
    assert second is not None and second.reveal() == b"second:old:key"


@pytest.mark.parametrize(
    ("previous", "fragment"),
    [
        ("no-separator", "expected key_id:key"),
        ("local:dup-of-current", "repeated"),
        ("old:one,old:two", "repeated"),
        ("BAD:key", "key ID must match"),
        ("old:", "must not be empty"),
    ],
)
def test_a_malformed_previous_list_is_refused(previous: str, fragment: str) -> None:
    with pytest.raises(GrantKeyConfigurationError, match=fragment):
        grant_keyring_from_settings(_local(grant_hash_keys_previous=previous))


def test_a_hosted_previous_key_obeys_the_hosted_rules() -> None:
    with pytest.raises(GrantKeyConfigurationError, match="at least 32 bytes"):
        grant_keyring_from_settings(_hosted(grant_hash_keys_previous="g0:short-old-key"))


def test_the_keyring_refuses_text_keys_and_a_repeated_id() -> None:
    with pytest.raises(TypeError):
        GrantKeyring("k1", Secret("text"), {})
    with pytest.raises(ValueError, match="repeats"):
        GrantKeyring("k1", Secret(b"a"), {"k1": Secret(b"b")})


@pytest.mark.parametrize("ttl", [29, 3601])
def test_a_grant_lifetime_out_of_range_refuses_the_settings(ttl: int) -> None:
    with pytest.raises(ValueError, match="grant_ttl_seconds"):
        _local(grant_ttl_seconds=ttl)


def test_the_grant_lifetime_defaults_to_300_seconds() -> None:
    assert _local().grant_ttl_seconds == 300
