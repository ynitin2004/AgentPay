"""``Secret``: a value that cannot be printed, logged, compared, or pickled by accident.

Raw agent credentials, raw grants, hash peppers and database passwords are carried as
``Secret`` from the point they enter the process to the point they are used (ADR-015,
task M1-13). Every text rendering of a ``Secret`` -- ``str()``, ``repr()``, ``format()``,
f-strings, ``%`` formatting, and the ``repr`` of any container or dataclass holding it --
is ``[REDACTED]``. The value is reached only through ``reveal()``, so every place that uses
the raw value is visible in a search.

Decisions:

- **Comparison.** ``==`` and ``!=`` raise ``TypeError``: a plain equality check on a secret
  is a timing side channel. Use ``matches()``, which compares in constant time with
  ``hmac.compare_digest``. A consequence is that ``x in [secret, ...]`` and ``==`` on a
  dataclass holding a ``Secret`` also raise; that is deliberate.
- **Hashing.** A ``Secret`` is unhashable, so it cannot become a dict key or set member.
  Nothing needs to look secrets up by value; credentials are looked up by their ID and
  verified with a keyed hash elsewhere.
- **Serialisation.** ``pickle`` raises, and so does a direct ``__getstate__()`` call.
  ``json.dumps`` raises ``TypeError`` as for any unknown object; with ``default=str`` it
  writes ``"[REDACTED]"``. ``copy`` and ``deepcopy`` return the same object (it is
  immutable), so ``dataclasses.asdict`` works.
- **No length or iteration.** ``len()`` and iteration are not defined, so the size or the
  characters of the value cannot be read without ``reveal()``.

``Secret`` is the primary control. The log formatter in ``agentpay.observability.logging``
also redacts any ``Secret`` it meets, but its name and text rules are a safety net only.
"""

from __future__ import annotations

import hmac
from typing import Any, NoReturn, final

REDACTED = "[REDACTED]"


@final
class Secret:
    """An immutable ``str`` or ``bytes`` secret whose only way out is ``reveal()``."""

    __slots__ = ("_value",)
    _value: str | bytes

    def __init__(self, value: str | bytes) -> None:
        if not isinstance(value, str | bytes):
            raise TypeError("Secret wraps a str or bytes value")
        object.__setattr__(self, "_value", value)

    def reveal(self) -> str | bytes:
        """Return the raw value. Call it only where the value is used, never to log it."""
        return self._value

    def matches(self, candidate: str | bytes | Secret) -> bool:
        """Constant-time comparison with ``candidate``; ``str`` is compared as UTF-8."""
        other = candidate.reveal() if isinstance(candidate, Secret) else candidate
        if not isinstance(other, str | bytes):
            raise TypeError("a Secret can only be matched against str, bytes, or Secret")
        return hmac.compare_digest(_as_bytes(self._value), _as_bytes(other))

    def __str__(self) -> str:
        return REDACTED

    def __repr__(self) -> str:
        return REDACTED

    def __format__(self, format_spec: str) -> str:
        return REDACTED

    def __eq__(self, other: object) -> bool:
        raise TypeError("compare Secret values with Secret.matches(), not ==")

    def __ne__(self, other: object) -> bool:
        raise TypeError("compare Secret values with Secret.matches(), not !=")

    # Unhashable on purpose: see the module docstring.
    __hash__ = None  # type: ignore[assignment]

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("Secret is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("Secret is immutable")

    def __reduce_ex__(self, protocol: Any) -> NoReturn:
        raise TypeError("Secret values cannot be pickled")

    # On Python 3.11+ object.__getstate__ returns slot values, i.e. (None, {"_value": raw}),
    # to any serialiser or cache that calls it directly.
    def __getstate__(self) -> NoReturn:
        raise TypeError("Secret values cannot be pickled")

    def __copy__(self) -> Secret:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Secret:
        return self


def _as_bytes(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value
