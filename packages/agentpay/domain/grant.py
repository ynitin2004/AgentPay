"""Authorization-grant state machine (DATA_MODEL §19.4, §19.8; API_SPEC §17.2, §17.10; ADR-124).

Pure: standard library only. A grant is born ``ISSUED``. Its legal changes are exactly those the
trigger ``forbid_grant_reopen`` admits:

- re-key: ``ISSUED`` stays ``ISSUED`` with a new hash (re-issue; the key ID may change with it);
- a status move ``ISSUED -> CLAIMED/REVOKED/EXPIRED`` or ``CLAIMED -> CONSUMED`` with the hash
  and key ID unchanged.

``CONSUMED``, ``REVOKED`` and ``EXPIRED`` are terminal and never change. The stored status
moves to ``EXPIRED`` only with its request (DATA_MODEL §19.12); a stored ``ISSUED`` row past
``expires_at`` is *reported* ``EXPIRED`` and refused by every use (``effective_status``).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Final


class GrantStatus(StrEnum):
    ISSUED = "ISSUED"
    CLAIMED = "CLAIMED"
    CONSUMED = "CONSUMED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


INITIAL_STATUS: Final = GrantStatus.ISSUED

TERMINAL_STATUSES: Final = frozenset(
    {GrantStatus.CONSUMED, GrantStatus.REVOKED, GrantStatus.EXPIRED}
)

# Status moves only; the re-key (ISSUED -> ISSUED) is not a status move and is judged by
# is_legal_update. Terminal statuses have no entry, so they can never be left.
TRANSITIONS: Final[Mapping[GrantStatus, frozenset[GrantStatus]]] = MappingProxyType(
    {
        GrantStatus.ISSUED: frozenset(
            {GrantStatus.CLAIMED, GrantStatus.REVOKED, GrantStatus.EXPIRED}
        ),
        GrantStatus.CLAIMED: frozenset({GrantStatus.CONSUMED}),
    }
)


def _require_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")


def can_transition(source: GrantStatus, target: GrantStatus) -> bool:
    return target in TRANSITIONS.get(source, frozenset())


def is_legal_update(
    source: GrantStatus, target: GrantStatus, *, hash_changed: bool, key_id_changed: bool
) -> bool:
    """Whether the trigger admits an ``UPDATE`` from ``source`` to ``target``.

    ``hash_changed``/``key_id_changed`` say whether ``grant_hash``/``hash_key_id`` differ
    between the old and new row.
    """
    if source in TERMINAL_STATUSES:
        return False
    if source is GrantStatus.ISSUED and target is GrantStatus.ISSUED and hash_changed:
        return True
    return not hash_changed and not key_id_changed and can_transition(source, target)


def effective_status(stored: GrantStatus, expires_at: datetime, now: datetime) -> GrantStatus:
    """The status every response reports: stored ``ISSUED`` at or past ``expires_at`` is
    ``EXPIRED`` (API_SPEC §17.2); every other stored status is reported as stored."""
    _require_aware(expires_at, "expires_at")
    _require_aware(now, "now")
    if stored is GrantStatus.ISSUED and now >= expires_at:
        return GrantStatus.EXPIRED
    return stored


def is_usable(stored: GrantStatus, expires_at: datetime, now: datetime) -> bool:
    """Stored ``ISSUED`` and ``now < expires_at`` (DATA_MODEL §19.1): the only grant that may be
    claimed or re-issued."""
    return effective_status(stored, expires_at, now) is GrantStatus.ISSUED
