"""Agent credential scopes (API_SPEC §4.1, ADR-059 (8))."""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum

MAX_SCOPES = 16


class Scope(StrEnum):
    """Scopes accepted at issue. Each milestone adds its own with the matching migration, which
    widens ``agent_credentials_scopes_valid`` (M5: DATA_MODEL §19.3)."""

    PURCHASE_CREATE = "purchase:create"
    PURCHASE_READ = "purchase:read"
    # M5 (ADR-113, ADR-122): issue, execute and revoke a grant; read executions.
    EXECUTION_CREATE = "execution:create"
    EXECUTION_READ = "execution:read"


class InvalidScopesError(ValueError):
    """The requested scopes break a rule. The message never echoes caller input."""


def validate_scopes(values: Iterable[str]) -> tuple[Scope, ...]:
    """Return the scopes sorted, rejecting unknown values, duplicates, and more than 16."""
    if isinstance(values, str | bytes):
        raise InvalidScopesError("scopes must be a list of strings")
    items = list(values)
    if len(items) > MAX_SCOPES:
        raise InvalidScopesError(f"at most {MAX_SCOPES} scopes are allowed")
    accepted: set[Scope] = set()
    for index, value in enumerate(items):
        if not isinstance(value, str):
            raise InvalidScopesError(f"scope {index} is not a string")
        try:
            scope = Scope(value)
        except ValueError:
            raise InvalidScopesError(f"scope {index} is not an accepted scope") from None
        if scope in accepted:
            raise InvalidScopesError(f"scope {index} is a duplicate")
        accepted.add(scope)
    return tuple(sorted(accepted))
