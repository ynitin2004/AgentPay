"""Fixed-window rate-limit counters for the API (ADR-145, API_SPEC §18, ARCHITECTURE §17).

One counter per ``(class, principal kind, principal ID, UTC minute)``. The key is built here
from values the API took from the verified principal; nothing a client sends reaches it
(T-23). Windows are aligned to epoch minutes (``epoch seconds // 60``): a new minute admits
again at once, with no carry-over.

Three backends, chosen by ``RATE_LIMIT_BACKEND`` (DATA_MODEL §20.13):

- ``redis``: ``INCR`` and ``EXPIRE 120 NX`` in one ``MULTI``, so a key never lives without
  an expiry and two API processes share counts. Unreachable, erroring, or slower than
  ``RATE_LIMIT_REDIS_TIMEOUT_SECONDS`` is *unavailable* (``increment`` returns ``None``); the
  API decides per class whether that refuses the call (ADR-145 (4)).
- ``memory``: the same arithmetic in this process only (``local`` and ``test``); never
  unavailable.
- ``disabled``: no counter at all (``None`` from ``rate_limit_counter_from_settings``).

Business correctness never depends on these counts (INV-1): they are disposable.
"""

from __future__ import annotations

import math
import re
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import Final

import redis
from redis.backoff import NoBackoff
from redis.exceptions import RedisError
from redis.retry import Retry

from agentpay.infrastructure.settings import Settings

WINDOW_SECONDS: Final = 60
KEY_TTL_SECONDS: Final = 120
"""Two windows: a key outlives its minute, so a slow request at the boundary still finds it."""
KEY_PREFIX: Final = "agentpay:rl:v1"
PRINCIPAL_KINDS: Final = ("agent", "human")

_CLASS_NAME = re.compile(r"[a-z][a-z_]{0,31}", re.ASCII)

EpochClock = Callable[[], float]
"""Seconds since the Unix epoch (``time.time``); a test passes a fixed one."""


class RateLimitConfigurationError(Exception):
    """The configured backend is not allowed in this environment (F-110)."""


@dataclass(frozen=True, slots=True)
class WindowCount:
    """The principal's count in the current window, this call included, and the whole
    seconds until the window ends (``Retry-After``, 1-60)."""

    count: int
    retry_after_seconds: int


def window_of(epoch_seconds: float) -> int:
    """The fixed UTC-minute window containing ``epoch_seconds``."""
    return int(epoch_seconds // WINDOW_SECONDS)


def seconds_to_window_end(epoch_seconds: float) -> int:
    """Whole seconds until the window ends, rounded up so a client that waits exactly that
    long lands in the next window; at least 1 and at most 60 (API_SPEC §18.4, §18.8 note 4)."""
    end = (window_of(epoch_seconds) + 1) * WINDOW_SECONDS
    return min(WINDOW_SECONDS, max(1, math.ceil(end - epoch_seconds)))


def rate_limit_key(
    limit_class: str, principal_kind: str, principal_id: uuid.UUID, window: int
) -> str:
    """``agentpay:rl:v1:{class}:{agent|human}:{principal_id}:{window}`` (ADR-145 (1)).

    ``principal_id`` must be a ``UUID`` (the agent ID or human principal ID of the verified
    principal), so no caller-supplied text can be spliced into the key."""
    if not isinstance(limit_class, str) or _CLASS_NAME.fullmatch(limit_class) is None:
        raise ValueError("limit_class must be a rate-limit class name")
    if principal_kind not in PRINCIPAL_KINDS:
        raise ValueError("principal_kind must be agent or human")
    if not isinstance(principal_id, uuid.UUID):
        raise TypeError("principal_id must be a UUID")
    if type(window) is not int or window < 0:
        raise ValueError("window must be a non-negative integer")
    return f"{KEY_PREFIX}:{limit_class}:{principal_kind}:{principal_id}:{window}"


MAX_REDIS_CALLS_IN_FLIGHT: Final = 64
"""Worker threads per counter for the Redis step, and so the most calls that can be waiting
on Redis at once (ADR-145 (4), ADR-162, M6 drill D-1). Well above the API's 40 threads for
sync dependencies (anyio's default limiter), which is where every ``increment`` runs: while
Redis answers, a request never has to wait behind a full pool, let alone be treated as an
outage because of one (M6 security review F1)."""


class RedisWindowCounter:
    """The ``redis`` backend. Any Redis or socket error, a reply that is not an integer, or
    an answer slower than ``timeout_seconds`` from the start of the call is *unavailable*.

    The socket timeouts do not bound name resolution: with the Redis container gone, Docker
    DNS took about 3.8 s to fail ``getaddrinfo`` (M6 drill D-1). So the Redis step runs on a
    worker thread and the caller waits at most ``timeout_seconds`` for it, waiting for a free
    worker included; a call still running then is unavailable, and its thread finishes or
    fails on its own (at worst one more ``INCR`` on a disposable counter).

    Threads are bounded by ``max_in_flight``. A call that finds every worker busy waits for
    one within its deadline, so a burst against a healthy Redis is counted in full. If a busy
    worker is already past its own deadline, Redis is stuck, and the call is unavailable at
    once rather than queueing behind it."""

    def __init__(
        self,
        client: redis.Redis,
        timeout_seconds: float,
        clock: EpochClock = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        max_in_flight: int = MAX_REDIS_CALLS_IN_FLIGHT,
    ) -> None:
        if max_in_flight < 1:
            raise ValueError("max_in_flight must be at least 1")
        self._client = client
        self._timeout = timeout_seconds
        self._clock = clock
        self._monotonic = monotonic
        self._slots = threading.BoundedSemaphore(max_in_flight)
        self._executor = ThreadPoolExecutor(
            max_workers=max_in_flight, thread_name_prefix="agentpay-rate-limit"
        )
        self._in_flight_lock = threading.Lock()
        self._in_flight_started: dict[object, float] = {}

    def _execute(self, key: str) -> list[object]:
        pipeline = self._client.pipeline(transaction=True)
        pipeline.incr(key)
        pipeline.expire(key, KEY_TTL_SECONDS, nx=True)
        return list(pipeline.execute())

    def _a_worker_is_past_its_deadline(self) -> bool:
        now = self._monotonic()
        with self._in_flight_lock:
            return any(now - since > self._timeout for since in self._in_flight_started.values())

    def _acquire_slot(self, deadline: float) -> bool:
        if self._slots.acquire(blocking=False):
            return True
        if self._a_worker_is_past_its_deadline():
            return False
        remaining = deadline - self._monotonic()
        return remaining > 0 and self._slots.acquire(timeout=remaining)

    def _hold_slot(self, future: Future[list[object]], since: float) -> None:
        token = object()
        with self._in_flight_lock:
            self._in_flight_started[token] = since

        def release(_future: Future[list[object]]) -> None:
            with self._in_flight_lock:
                del self._in_flight_started[token]
            self._slots.release()

        future.add_done_callback(release)

    def increment(
        self, limit_class: str, principal_kind: str, principal_id: uuid.UUID
    ) -> WindowCount | None:
        now = self._clock()
        key = rate_limit_key(limit_class, principal_kind, principal_id, window_of(now))
        started = self._monotonic()
        deadline = started + self._timeout
        if not self._acquire_slot(deadline):
            return None
        try:
            future = self._executor.submit(self._execute, key)
        except RuntimeError:
            self._slots.release()
            return None
        self._hold_slot(future, self._monotonic())
        try:
            count, _ = future.result(timeout=max(0.0, deadline - self._monotonic()))
        except (RedisError, OSError, ValueError):
            # TimeoutError (the deadline) is an OSError; ValueError is a reply of the wrong
            # length. All of them are a Redis that did not answer properly.
            return None
        # The socket timeouts bound each step; the whole call is bounded here, so a slow
        # connect followed by a slow reply also counts as down (ADR-145 (4)).
        if self._monotonic() - started > self._timeout:
            return None
        if type(count) is not int or count < 1:
            return None
        return WindowCount(count, seconds_to_window_end(now))


class MemoryWindowCounter:
    """The ``memory`` backend: the same windows and keys in this process only. Windows older
    than the previous one are dropped as time moves on, so memory stays bounded by the
    principals seen in two minutes."""

    def __init__(self, clock: EpochClock = time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._counts: dict[int, dict[str, int]] = {}

    def increment(
        self, limit_class: str, principal_kind: str, principal_id: uuid.UUID
    ) -> WindowCount:
        now = self._clock()
        window = window_of(now)
        key = rate_limit_key(limit_class, principal_kind, principal_id, window)
        with self._lock:
            for old in [w for w in self._counts if w < window - 1]:
                del self._counts[old]
            counts = self._counts.setdefault(window, {})
            count = counts.get(key, 0) + 1
            counts[key] = count
        return WindowCount(count, seconds_to_window_end(now))


def redis_rate_limit_client(settings: Settings) -> redis.Redis:
    """A client that never retries and never waits longer than the rate-limit timeout per
    step. It connects lazily, so the API starts while Redis is down (fail open or closed per
    class, never at startup). ``driver_info=None`` skips ``CLIENT SETINFO`` on connect."""
    timeout = settings.rate_limit_redis_timeout_seconds
    return redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        socket_timeout=timeout,
        socket_connect_timeout=timeout,
        retry=Retry(NoBackoff(), 0),
        health_check_interval=0,
        driver_info=None,
    )


def rate_limit_counter_from_settings(
    settings: Settings, clock: EpochClock = time.time
) -> RedisWindowCounter | MemoryWindowCounter | None:
    """The configured backend, or ``None`` for ``disabled`` (API_SPEC §18.6).

    ``Settings`` already refuses anything but ``redis`` in ``hosted``; this repeats the check
    so a settings object built without validation cannot start a hosted API unlimited."""
    backend = settings.rate_limit_backend
    if settings.environment == "hosted" and backend != "redis":
        raise RateLimitConfigurationError("the hosted environment requires the redis backend")
    if backend == "redis":
        return RedisWindowCounter(
            redis_rate_limit_client(settings), settings.rate_limit_redis_timeout_seconds, clock
        )
    if backend == "memory":
        return MemoryWindowCounter(clock)
    if backend == "disabled":
        return None
    raise RateLimitConfigurationError("unknown rate-limit backend")
