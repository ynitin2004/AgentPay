"""Grant hash keys from settings, checked at startup (DATA_MODEL §19.6, ADR-124; ADR-060 rules).

The grant key is its own secret, separate from the credential pepper (SECURITY.md A-9). A
process that issues or verifies grants (the API) calls ``grant_keyring_from_settings`` while it
starts, and refuses to start if it raises (FAILURE_MATRIX F-92). The rules are the pepper's
(no default; a key ID of ``^[a-z0-9][a-z0-9-]{0,15}$``; no empty key, no surrounding whitespace,
no comma; in ``hosted`` no local-only literal and at least 32 bytes) plus one: in ``hosted`` a
grant key equal to any configured credential pepper is refused. Messages name the setting and
the rule, never a key value.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Mapping

from agentpay.domain.secret import Secret
from agentpay.infrastructure.settings import ENV_PREFIX, Settings

LOCAL_ONLY_GRANT_KEY = "agentpay-local-only"
"""The local-development literal (ADR-053), as for the pepper. Refused when hosted."""
MIN_HOSTED_GRANT_KEY_BYTES = 32

_KEY_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,15}", re.ASCII)
_KEY = ENV_PREFIX + "GRANT_HASH_KEY"
_KEY_ID_SETTING = ENV_PREFIX + "GRANT_HASH_KEY_ID"
_PREVIOUS = ENV_PREFIX + "GRANT_HASH_KEYS_PREVIOUS"
_ENTRY_SEPARATOR = ","


class GrantKeyConfigurationError(RuntimeError):
    """The grant key settings are missing or unsafe; the process must not start."""


class GrantKeyring:
    """Implements ``agentpay.application.ports.GrantKeyring``."""

    __slots__ = ("_current_id", "_keys")

    def __init__(self, current_id: str, current: Secret, previous: Mapping[str, Secret]) -> None:
        if current_id in previous:
            raise ValueError("a previous key ID repeats the current one")
        keys = {current_id: current, **previous}
        for key in keys.values():
            if not isinstance(key.reveal(), bytes):
                raise TypeError("grant hash keys must be bytes")
        self._current_id = current_id
        self._keys = keys

    def current(self) -> tuple[str, Secret]:
        return self._current_id, self._keys[self._current_id]

    def get(self, key_id: str) -> Secret | None:
        return self._keys.get(key_id)

    def __repr__(self) -> str:
        return f"GrantKeyring(current={self._current_id!r}, loaded={sorted(self._keys)!r})"


def _check_key_id(key_id: str, setting: str) -> None:
    if _KEY_ID.fullmatch(key_id) is None:
        raise GrantKeyConfigurationError(
            f"{setting}: a key ID must match ^[a-z0-9][a-z0-9-]{{0,15}}$"
        )


def _credential_peppers(settings: Settings) -> list[bytes]:
    """Every credential pepper the settings carry, raw, for the hosted equality refusal. The
    pepper settings themselves are checked by ``credential_keyring_from_settings``."""
    peppers: list[bytes] = []
    if settings.credential_pepper is not None:
        peppers.append(settings.credential_pepper.get_secret_value().encode("utf-8"))
    if settings.credential_peppers_previous is not None:
        for entry in settings.credential_peppers_previous.get_secret_value().split(","):
            _, separator, pepper = entry.lstrip().partition(":")
            if separator:
                peppers.append(pepper.encode("utf-8"))
    return peppers


def _check_key(key: str, setting: str, *, hosted: bool, peppers: list[bytes]) -> Secret:
    """One rule for the current and every previous key, so a current key can always be moved
    to ``_PREVIOUS`` unchanged when it is switched out."""
    if not key.strip():
        raise GrantKeyConfigurationError(f"{setting}: a grant key must not be empty")
    if key != key.strip():
        raise GrantKeyConfigurationError(
            f"{setting}: a grant key must not start or end with whitespace"
        )
    if _ENTRY_SEPARATOR in key:
        raise GrantKeyConfigurationError(
            f"{setting}: a grant key must not contain a comma (the {_PREVIOUS} entry separator)"
        )
    encoded = key.encode("utf-8")
    if hosted:
        if key == LOCAL_ONLY_GRANT_KEY:
            raise GrantKeyConfigurationError(
                f"{setting}: the local-only grant key is refused when environment is hosted"
            )
        if len(encoded) < MIN_HOSTED_GRANT_KEY_BYTES:
            raise GrantKeyConfigurationError(
                f"{setting}: a hosted grant key must be at least {MIN_HOSTED_GRANT_KEY_BYTES} bytes"
            )
        if any(hmac.compare_digest(encoded, pepper) for pepper in peppers):
            raise GrantKeyConfigurationError(
                f"{setting}: a hosted grant key must differ from every credential pepper"
            )
    return Secret(encoded)


def _parse_previous(
    text: str, current_id: str, *, hosted: bool, peppers: list[bytes]
) -> dict[str, Secret]:
    """``key_id:key[,key_id:key...]``; the empty string means no previous keys."""
    previous: dict[str, Secret] = {}
    if text == "":
        return previous
    for position, raw_entry in enumerate(text.split(_ENTRY_SEPARATOR), start=1):
        key_id, separator, key = raw_entry.lstrip().partition(":")
        where = f"{_PREVIOUS} entry {position}"
        if not separator:
            raise GrantKeyConfigurationError(f"{where}: expected key_id:key")
        _check_key_id(key_id, where)
        if key_id == current_id or key_id in previous:
            raise GrantKeyConfigurationError(f"{where}: key ID {key_id!r} is repeated")
        previous[key_id] = _check_key(key, where, hosted=hosted, peppers=peppers)
    return previous


def grant_keyring_from_settings(settings: Settings) -> GrantKeyring:
    """Build the keyring, or raise ``GrantKeyConfigurationError`` (fail closed)."""
    hosted = settings.environment == "hosted"
    if settings.grant_hash_key is None:
        raise GrantKeyConfigurationError(f"{_KEY} is not set")
    if settings.grant_hash_key_id is None:
        raise GrantKeyConfigurationError(f"{_KEY_ID_SETTING} is not set")
    current_id = settings.grant_hash_key_id
    _check_key_id(current_id, _KEY_ID_SETTING)
    peppers = _credential_peppers(settings)
    current = _check_key(
        settings.grant_hash_key.get_secret_value(), _KEY, hosted=hosted, peppers=peppers
    )
    previous: dict[str, Secret] = {}
    if settings.grant_hash_keys_previous is not None:
        previous = _parse_previous(
            settings.grant_hash_keys_previous.get_secret_value(),
            current_id,
            hosted=hosted,
            peppers=peppers,
        )
    return GrantKeyring(current_id, current, previous)
