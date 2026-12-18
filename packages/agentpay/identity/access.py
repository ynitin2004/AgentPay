"""Bearer-header classification (API_SPEC §3.5 R1-R3) and agent scope checks (R16).

Pure: the header values arrive as the raw bytes the server received, and the bearer value
leaves wrapped in ``Secret``. Nothing here reads a credential's content beyond its prefix,
which routes it to the agent verifier (``agp_``) or the human verifier (anything else,
API_SPEC §3.3).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum

from agentpay.domain.secret import Secret
from agentpay.identity.credentials import CREDENTIAL_PREFIX
from agentpay.identity.rejections import INVALID_CREDENTIAL, UNAUTHENTICATED
from agentpay.identity.scopes import Scope

MAX_AUTHORIZATION_BYTES = 8192
"""R2: a longer ``Authorization`` value is refused before any parsing (API_SPEC §3.5)."""
_BEARER = "bearer"
_WHITESPACE = frozenset(" \t")


class HeaderRejection(StrEnum):
    """Why the ``Authorization`` header was refused before any verifier saw it."""

    MISSING = "missing_authorization"  # R1
    MALFORMED = "malformed_authorization"  # R2

    @property
    def problem_code(self) -> str:
        return UNAUTHENTICATED if self is HeaderRejection.MISSING else INVALID_CREDENTIAL


@dataclass(frozen=True, slots=True, eq=False)
class AgentBearer:
    """A bearer value starting with ``agp_``: the agent verifier decides the rest (R3-R8)."""

    value: Secret


@dataclass(frozen=True, slots=True, eq=False)
class HumanBearer:
    """Any other bearer value: handed to the human verifier (API_SPEC §3.3)."""

    value: Secret


BearerClassification = HeaderRejection | AgentBearer | HumanBearer


def classify_authorization(values: Sequence[bytes]) -> BearerClassification:
    """Classify every ``Authorization`` header value the request carried.

    R1: none. R2: more than one, a value over 8,192 bytes, a value that is not ASCII, a scheme
    other than ``Bearer``, or a bearer value that is empty or contains whitespace. The scheme
    is compared case-insensitively, as RFC 9110 §11.1 defines auth schemes.
    """
    if not values:
        return HeaderRejection.MISSING
    if len(values) != 1:
        return HeaderRejection.MALFORMED
    raw = values[0]
    if len(raw) > MAX_AUTHORIZATION_BYTES:
        return HeaderRejection.MALFORMED
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return HeaderRejection.MALFORMED
    scheme, separator, token = text.partition(" ")
    if scheme.lower() != _BEARER or not separator or not token:
        return HeaderRejection.MALFORMED
    if any(character in _WHITESPACE for character in token):
        return HeaderRejection.MALFORMED
    if token.startswith(CREDENTIAL_PREFIX):
        return AgentBearer(Secret(token))
    return HumanBearer(Secret(token))


def missing_scopes(held: Iterable[Scope], required: Iterable[Scope]) -> tuple[Scope, ...]:
    """The required scopes the credential does not hold, sorted; empty means allowed (R16).

    An agent has no implicit scope and scopes are compared exactly (API_SPEC §4.1).
    """
    have = frozenset(held)
    return tuple(sorted(scope for scope in frozenset(required) if scope not in have))
