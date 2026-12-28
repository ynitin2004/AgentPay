"""Which merchants an agent can usefully name in a purchase (API_SPEC §20.4, DATA_MODEL §22.1;
ADR-173).

The list is a hint for the agent, never the check: purchase evaluation (§13.3 checks 6-7) stays
the authority. It is empty whenever every purchase would be hard-denied before the merchant is
looked at: no policy version, an expired one (``now >= valid_until``, check 3), or an agent that
is not ``ACTIVE`` (check 1). The agent's status arrives as ``agent_active`` because
``agentpay.identity`` is a sibling layer this package may not import (as in ``evaluation``).

Only merchant IDs leave this function. Limits, thresholds, currencies, the blocked list and the
expiry are inputs at most and are never part of the result.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from agentpay.policy.document import check_aware


def usable_merchant_ids(
    *,
    allowed_merchants: Iterable[str] | None,
    valid_until: datetime | None,
    agent_active: bool,
    now: datetime,
) -> tuple[str, ...]:
    """``allowed_merchants`` of the current version in code-point order, or ``()``.

    ``allowed_merchants`` is ``None`` when the agent has no policy version. Raises
    ``PolicyError`` for a naive ``now`` or ``valid_until``."""
    check_aware(now, "now")
    if valid_until is not None:
        check_aware(valid_until, "valid_until")
    if allowed_merchants is None or not agent_active:
        return ()
    if valid_until is not None and now >= valid_until:
        return ()
    return tuple(sorted(allowed_merchants))
