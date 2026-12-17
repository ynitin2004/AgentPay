"""Credential hash peppers from settings, checked at startup (DATA_MODEL §5.4, ADR-060).

A process that issues or verifies agent credentials (the API, the admin CLI) calls
``credential_keyring_from_settings`` while it starts, and refuses to start if it raises.
Error messages name the setting and the rule, never a pepper value.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from agentpay.domain.secret import Secret
from agentpay.infrastructure.settings import ENV_PREFIX, Settings

LOCAL_ONLY_PEPPER = "agentpay-local-only"
"""The local-development literal (ADR-053, ADR-060). Refused when ``environment = hosted``."""
MIN_HOSTED_PEPPER_BYTES = 32

_KEY_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,15}", re.ASCII)
_PEPPER = ENV_PREFIX + "CREDENTIAL_PEPPER"
_PEPPER_ID = ENV_PREFIX + "CREDENTIAL_PEPPER_ID"
_PREVIOUS = ENV_PREFIX + "CREDENTIAL_PEPPERS_PREVIOUS"
_ENTRY_SEPARATOR = ","


class CredentialPepperConfigurationError(RuntimeError):
    """The pepper settings are missing or unsafe; the process must not start."""


class PepperKeyring:
    """Implements ``agentpay.application.ports.CredentialKeyring``."""

    __slots__ = ("_current_id", "_keys")

    def __init__(self, current_id: str, current: Secret, previous: Mapping[str, Secret]) -> None:
        keys = {current_id: current, **previous}
        if current_id in previous:
            raise ValueError("a previous key ID repeats the current one")
        for key in keys.values():
            if not isinstance(key.reveal(), bytes):
                raise TypeError("credential hash keys must be bytes")
        self._current_id = current_id
        self._keys = keys

    def current(self) -> tuple[str, Secret]:
        return self._current_id, self._keys[self._current_id]

    def get(self, key_id: str) -> Secret | None:
        return self._keys.get(key_id)

    def __repr__(self) -> str:
        return f"PepperKeyring(current={self._current_id!r}, loaded={sorted(self._keys)!r})"


def _check_key_id(key_id: str, setting: str) -> None:
    if _KEY_ID.fullmatch(key_id) is None:
        raise CredentialPepperConfigurationError(
            f"{setting}: a key ID must match ^[a-z0-9][a-z0-9-]{{0,15}}$"
        )


def _check_pepper(pepper: str, setting: str, *, hosted: bool) -> Secret:
    """One rule for the current and every previous pepper, so a current pepper can always be
    moved to ``_PREVIOUS`` unchanged when it is rotated out."""
    if not pepper.strip():
        raise CredentialPepperConfigurationError(f"{setting}: a pepper must not be empty")
    if pepper != pepper.strip():
        # Stripping it would silently change the HMAC key; keeping it hides an env-file typo.
        raise CredentialPepperConfigurationError(
            f"{setting}: a pepper must not start or end with whitespace"
        )
    if _ENTRY_SEPARATOR in pepper:
        raise CredentialPepperConfigurationError(
            f"{setting}: a pepper must not contain a comma (the {_PREVIOUS} entry separator)"
        )
    encoded = pepper.encode("utf-8")
    if hosted:
        if pepper == LOCAL_ONLY_PEPPER:
            raise CredentialPepperConfigurationError(
                f"{setting}: the local-only pepper is refused when environment is hosted"
            )
        if len(encoded) < MIN_HOSTED_PEPPER_BYTES:
            raise CredentialPepperConfigurationError(
                f"{setting}: a hosted pepper must be at least {MIN_HOSTED_PEPPER_BYTES} bytes"
            )
    return Secret(encoded)


def _parse_previous(text: str, current_id: str, *, hosted: bool) -> dict[str, Secret]:
    """``key_id:pepper[,key_id:pepper...]``; the empty string means no previous peppers.

    Peppers cannot contain a comma (``_check_pepper``), so the split has one reading. Only
    whitespace before a key ID is formatting; whitespace after a pepper belongs to it and is
    refused by ``_check_pepper``, as it is for the current pepper.
    """
    previous: dict[str, Secret] = {}
    if text == "":
        return previous
    for position, raw_entry in enumerate(text.split(_ENTRY_SEPARATOR), start=1):
        entry = raw_entry.lstrip()
        # Split at the first colon only: key IDs cannot contain one, peppers may.
        key_id, separator, pepper = entry.partition(":")
        where = f"{_PREVIOUS} entry {position}"
        if not separator:
            raise CredentialPepperConfigurationError(f"{where}: expected key_id:pepper")
        _check_key_id(key_id, where)
        if key_id == current_id or key_id in previous:
            raise CredentialPepperConfigurationError(f"{where}: key ID {key_id!r} is repeated")
        previous[key_id] = _check_pepper(pepper, where, hosted=hosted)
    return previous


def credential_keyring_from_settings(settings: Settings) -> PepperKeyring:
    """Build the keyring, or raise ``CredentialPepperConfigurationError`` (fail closed)."""
    hosted = settings.environment == "hosted"
    if settings.credential_pepper is None:
        raise CredentialPepperConfigurationError(f"{_PEPPER} is not set")
    if settings.credential_pepper_id is None:
        raise CredentialPepperConfigurationError(f"{_PEPPER_ID} is not set")
    current_id = settings.credential_pepper_id
    _check_key_id(current_id, _PEPPER_ID)
    current = _check_pepper(settings.credential_pepper.get_secret_value(), _PEPPER, hosted=hosted)
    previous: dict[str, Secret] = {}
    if settings.credential_peppers_previous is not None:
        previous = _parse_previous(
            settings.credential_peppers_previous.get_secret_value(), current_id, hosted=hosted
        )
    return PepperKeyring(current_id, current, previous)
