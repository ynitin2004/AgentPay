"""Retry delay with full jitter (ADR-032, ADR-130; DATA_MODEL §19.10.1, §19.19).

``delay = uniform(0, min(max, base * 2^(n-1)))``, then at least the simulator's ``Retry-After``
(itself capped by ``max``). Delays are seconds of wall time, never money, so ``float`` is fine
here. The random source is passed in so tests can inject a seeded one.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Final, Protocol

from agentpay.domain.execution import MAX_ATTEMPT_COUNT

MIN_BASE_SECONDS: Final = 0.1
MAX_BASE_SECONDS: Final = 60.0
MIN_CAP_SECONDS: Final = 1.0
MAX_CAP_SECONDS: Final = 3600.0


class RandomSource(Protocol):
    """``random.Random`` matches; the worker passes ``random.SystemRandom()``."""

    def uniform(self, a: float, b: float) -> float: ...


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """``EXECUTION_RETRY_BASE_SECONDS`` and ``EXECUTION_RETRY_MAX_SECONDS`` (§19.19 ranges)."""

    base_seconds: float
    max_seconds: float

    def __post_init__(self) -> None:
        base, cap = self.base_seconds, self.max_seconds
        for name, value in (("base_seconds", base), ("max_seconds", cap)):
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"{name} must be a number")
            if not math.isfinite(value):
                raise ValueError(f"{name} must be finite")
        if not MIN_BASE_SECONDS <= base <= MAX_BASE_SECONDS:
            raise ValueError(f"base_seconds must be from {MIN_BASE_SECONDS} to {MAX_BASE_SECONDS}")
        if not MIN_CAP_SECONDS <= cap <= MAX_CAP_SECONDS:
            raise ValueError(f"max_seconds must be from {MIN_CAP_SECONDS} to {MAX_CAP_SECONDS}")
        if cap < base:
            raise ValueError("max_seconds must be at least base_seconds")

    def ceiling(self, attempt_count: int) -> float:
        """``min(max, base * 2^(n-1))``."""
        return min(self.max_seconds, self.base_seconds * 2.0 ** (attempt_count - 1))


def retry_delay(
    attempt_count: int,
    *,
    policy: RetryPolicy,
    retry_after_seconds: int | None,
    rng: RandomSource,
) -> float:
    """Seconds until the next dispatch after the ``attempt_count``-th one failed."""
    if type(attempt_count) is not int or not 1 <= attempt_count <= MAX_ATTEMPT_COUNT:
        raise ValueError(f"attempt_count must be an integer from 1 to {MAX_ATTEMPT_COUNT}")
    ceiling = policy.ceiling(attempt_count)
    # Clamped: a random source may return its upper bound, or beyond it through rounding.
    delay = min(max(rng.uniform(0.0, ceiling), 0.0), ceiling)
    if retry_after_seconds is not None:
        if type(retry_after_seconds) is not int or retry_after_seconds < 0:
            raise ValueError("retry_after_seconds must be a non-negative integer")
        delay = max(delay, min(float(retry_after_seconds), policy.max_seconds))
    return delay
