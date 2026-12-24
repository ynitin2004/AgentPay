"""Grant lifetime (ADR-114; DATA_MODEL §19.1, §19.19; API_SPEC §17.2).

``grant.expires_at = min(now + GRANT_TTL_SECONDS, request.expires_at)``, fixed at issue and never
changed by re-issue, so a usable grant never outlives its budget hold (ADR-094, GR-6).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Final

MIN_GRANT_TTL_SECONDS: Final = 30
MAX_GRANT_TTL_SECONDS: Final = 3600
"""Also the bound in ``authorization_grants_lifetime``."""
DEFAULT_GRANT_TTL_SECONDS: Final = 300


class InvalidGrantLifetimeError(ValueError):
    """``GRANT_TTL_SECONDS`` is not an integer from 30 to 3600."""


def validate_grant_ttl_seconds(value: object) -> int:
    if type(value) is not int or not MIN_GRANT_TTL_SECONDS <= value <= MAX_GRANT_TTL_SECONDS:
        raise InvalidGrantLifetimeError(
            f"grant lifetime must be an integer from {MIN_GRANT_TTL_SECONDS}"
            f" to {MAX_GRANT_TTL_SECONDS} seconds"
        )
    return value


def grant_expires_at(*, now: datetime, ttl_seconds: int, request_expires_at: datetime) -> datetime:
    """The expiry of a grant issued at ``now``.

    The issue path reaches here only with ``now < request_expires_at`` (DATA_MODEL §19.9.1
    step 5 expires the request otherwise); anything else is refused rather than producing a
    grant that is born expired.
    """
    for name, value in (("now", now), ("request_expires_at", request_expires_at)):
        if not isinstance(value, datetime) or value.utcoffset() is None:
            raise ValueError(f"{name} must be a timezone-aware datetime")
    ttl = validate_grant_ttl_seconds(ttl_seconds)
    if now >= request_expires_at:
        raise ValueError("a grant cannot be issued at or past its request's deadline")
    return min(now + timedelta(seconds=ttl), request_expires_at)
