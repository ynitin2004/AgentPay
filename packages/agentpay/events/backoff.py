"""Full-jitter backoff of the event path (ADR-141, ADR-142; DATA_MODEL §20.6, §20.7).

``delay = uniform(0, min(cap, base * 2^(n-1)))`` after the ``n``-th consecutive failure. The
publisher uses base 1 s, cap 60 s for a failed row (P4) and for its loop after a failed batch;
the consumer base uses base 0.5 s, cap 30 s between in-process handler retries. Code constants,
not settings (§20.13). Delays are seconds of wall time, never money, so ``float`` is fine. The
random source is passed in so tests can inject a seeded one.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Final, Protocol


class RandomSource(Protocol):
    """``random.Random`` matches; processes pass ``random.SystemRandom()``."""

    def uniform(self, a: float, b: float) -> float: ...


@dataclass(frozen=True, slots=True)
class Backoff:
    base_seconds: float
    cap_seconds: float

    def __post_init__(self) -> None:
        for name in ("base_seconds", "cap_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"{name} must be a number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be positive and finite")
        if self.cap_seconds < self.base_seconds:
            raise ValueError("cap_seconds must be at least base_seconds")

    def ceiling(self, failures: int) -> float:
        """``min(cap, base * 2^(n-1))``; exact for any ``n`` (no overflow past the cap)."""
        _check_failures(failures)
        # 2^(n-1) exceeds every cap once n - 1 passes log2(cap / base); stop doubling there.
        exponent = min(failures - 1, 1 + math.ceil(math.log2(self.cap_seconds / self.base_seconds)))
        return min(self.cap_seconds, self.base_seconds * 2.0**exponent)

    def delay(self, failures: int, rng: RandomSource) -> float:
        ceiling = self.ceiling(failures)
        # Clamped: a random source may return its upper bound, or beyond it through rounding.
        return min(max(rng.uniform(0.0, ceiling), 0.0), ceiling)


def _check_failures(failures: int) -> None:
    if type(failures) is not int or failures < 1:
        raise ValueError("failures must be a positive integer")


PUBLISHER_BACKOFF: Final = Backoff(base_seconds=1.0, cap_seconds=60.0)
"""ADR-141: a failed outbox row (P4) and the publisher loop after a failed batch."""
CONSUMER_BACKOFF: Final = Backoff(base_seconds=0.5, cap_seconds=30.0)
"""ADR-142 (2): in-process handler retries of one message."""
