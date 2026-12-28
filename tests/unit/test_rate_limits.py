"""Rate limiting (task M6-06; ADR-145; API_SPEC §1.6 step 3a, §18; FAILURE_MATRIX F-02, F-109).

No Redis here: the class table, window and ``Retry-After`` arithmetic, key construction, the
``memory`` backend, the ``redis`` backend against a scripted client, and the fail-open /
fail-closed rule with a counter that reports the limiter unavailable. Real Redis is in
``tests/integration/test_rate_limits.py`` and ``tests/failure/test_redis_unavailable.py``.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from hypothesis import given
from hypothesis import strategies as st
from prometheus_client import CollectorRegistry
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import ResponseError
from redis.exceptions import TimeoutError as RedisTimeoutError

from agentpay.application.context import RequestOrigin
from agentpay.identity.agents import AgentStatus
from agentpay.identity.principals import AgentPrincipal, HumanPrincipal, Role
from agentpay.identity.scopes import Scope
from agentpay.infrastructure.rate_limit import (
    KEY_TTL_SECONDS,
    MemoryWindowCounter,
    RateLimitConfigurationError,
    RedisWindowCounter,
    WindowCount,
    rate_limit_counter_from_settings,
    rate_limit_key,
    seconds_to_window_end,
    window_of,
)
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import RateLimitMetrics
from apps.api import rate_limits
from apps.api.app import create_app
from apps.api.auth import AgentAuthServices
from apps.api.errors import ProblemError
from apps.api.rate_limits import (
    FAILS_CLOSED,
    LIMITS,
    PRINCIPAL_TYPES,
    RATE_LIMIT_UNAVAILABLE_DETAIL,
    RATE_LIMITED_DETAIL,
    ROUTE_CLASSES,
    RateLimitClass,
    RateLimiter,
    check_route_classes,
    route_class,
    route_methods,
)

TENANT = uuid.UUID("01930000-0000-7000-8000-0000000000a1")
AGENT = uuid.UUID("01930000-0000-7000-8000-0000000000b1")
CREDENTIAL = uuid.UUID("01930000-0000-7000-8000-0000000000c1")
HUMAN = uuid.UUID("01930000-0000-7000-8000-0000000000d1")
T0 = 1_798_000_040.0
"""A fixed instant 20 s into a UTC minute (window 29_966_667 starts at 1_798_000_020)."""
ORIGIN = RequestOrigin(
    method="GET",
    path="/v1/agents/me",
    route="/v1/agents/me",
    client_address=None,
    correlation_id="unit-rate-limit-cid",
)


def agent(agent_id: uuid.UUID = AGENT, credential_id: uuid.UUID = CREDENTIAL) -> AgentPrincipal:
    return AgentPrincipal(
        tenant_id=TENANT,
        agent_id=agent_id,
        credential_id=credential_id,
        scopes=(Scope.PURCHASE_READ,),
        agent_name="rate-limit-agent",
        agent_status=AgentStatus.ACTIVE,
        expires_at=datetime(2027, 1, 1, tzinfo=UTC),
    )


def human(principal_id: uuid.UUID | None = HUMAN) -> HumanPrincipal:
    return HumanPrincipal(
        issuer="https://issuer.agentpay.test",
        subject=f"user-{principal_id}",
        human_principal_id=principal_id,
        tenant_id=TENANT if principal_id is not None else None,
        roles=frozenset({Role.APPROVER}) if principal_id is not None else frozenset(),
        platform_admin=False,
    )


def metrics() -> tuple[RateLimitMetrics, CollectorRegistry]:
    registry = CollectorRegistry()
    return RateLimitMetrics(registry, [c.value for c in RateLimitClass], PRINCIPAL_TYPES), registry


def limited(registry: CollectorRegistry, limit_class: str, principal_type: str) -> float:
    value = registry.get_sample_value(
        "agentpay_rate_limited_total", {"class": limit_class, "principal_type": principal_type}
    )
    assert value is not None
    return value


def unavailable(registry: CollectorRegistry, limit_class: str, outcome: str) -> float:
    value = registry.get_sample_value(
        "agentpay_rate_limit_unavailable_total", {"class": limit_class, "outcome": outcome}
    )
    assert value is not None
    return value


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@dataclass
class ScriptedCounter:
    """Answers every call with ``answer`` (``None`` = limiter unavailable) and records it."""

    answer: WindowCount | None
    calls: list[tuple[str, str, uuid.UUID]] = field(default_factory=list)

    def increment(
        self, limit_class: str, principal_kind: str, principal_id: uuid.UUID
    ) -> WindowCount | None:
        self.calls.append((limit_class, principal_kind, principal_id))
        return self.answer


# ---- the class table (API_SPEC §18.2) ---------------------------------------------------------


def test_every_route_of_the_inventory_has_exactly_one_class() -> None:
    by_class = {c: [k for k, v in ROUTE_CLASSES.items() if v is c] for c in RateLimitClass}
    assert {c: len(routes) for c, routes in by_class.items()} == {
        RateLimitClass.AUTHORITY_GRANT: 8,
        RateLimitClass.AUTHORITY_REMOVAL: 6,
        RateLimitClass.PURCHASE_CREATE: 1,
        RateLimitClass.READ: 15,
    }
    assert len(ROUTE_CLASSES) == 30
    # M7 (API_SPEC §19.6): both new routes are reads.
    assert route_class("GET", "/v1/audit-events") is RateLimitClass.READ
    assert route_class("GET", "/v1/humans/me") is RateLimitClass.READ
    # M8 (API_SPEC §20.4): the agent's own allow-list is a read.
    assert route_class("GET", "/v1/agents/me/allowed-merchants") is RateLimitClass.READ
    # M8 (API_SPEC §21.11.3): the three webhook reads are reads.
    for path in (
        "/v1/webhook-endpoints",
        "/v1/webhook-endpoints/{webhook_endpoint_id}",
        "/v1/webhook-endpoints/{webhook_endpoint_id}/deliveries",
    ):
        assert route_class("GET", path) is RateLimitClass.READ
    assert {method for (method, _), c in ROUTE_CLASSES.items() if c is RateLimitClass.READ} == {
        "GET"
    }
    assert all(
        method != "GET" for (method, _), c in ROUTE_CLASSES.items() if c is not RateLimitClass.READ
    )


def test_the_classes_are_the_adr_145_table() -> None:
    grant = {
        ("POST", "/v1/tenants"),
        ("POST", "/v1/agents"),
        ("PATCH", "/v1/agents/{agent_id}"),
        ("PUT", "/v1/agents/{agent_id}/policies"),
        ("POST", "/v1/purchase-requests/{request_id}/approve"),
        ("POST", "/v1/purchase-requests/{request_id}/authorization"),
        ("POST", "/v1/authorizations/{grant_id}/execute"),
        # M8 (API_SPEC §21.11.3, ADR-181 (3)): fails closed, it opens a data channel.
        ("POST", "/v1/webhook-endpoints"),
    }
    removal = {
        ("POST", "/v1/purchase-requests/{request_id}/deny"),
        ("POST", "/v1/authorizations/{grant_id}/revoke"),
        ("POST", "/v1/agents/{agent_id}/revoke"),
        ("POST", "/v1/agents/{agent_id}/credentials/rotate"),
        # M8: removing a data channel stays possible during a limiter outage.
        ("POST", "/v1/webhook-endpoints/{webhook_endpoint_id}/disable"),
        ("POST", "/v1/webhook-endpoints/{webhook_endpoint_id}/rotate-secret"),
    }
    assert {k for k, v in ROUTE_CLASSES.items() if v is RateLimitClass.AUTHORITY_GRANT} == grant
    assert {k for k, v in ROUTE_CLASSES.items() if v is RateLimitClass.AUTHORITY_REMOVAL} == removal
    assert route_class("POST", "/v1/purchase-requests") is RateLimitClass.PURCHASE_CREATE
    assert LIMITS == {
        RateLimitClass.AUTHORITY_GRANT: 60,
        RateLimitClass.AUTHORITY_REMOVAL: 60,
        RateLimitClass.PURCHASE_CREATE: 60,
        RateLimitClass.READ: 600,
    }
    assert frozenset({RateLimitClass.AUTHORITY_GRANT}) == FAILS_CLOSED


def _app() -> FastAPI:
    async def reachable() -> None:
        return None

    return create_app(
        Settings(environment="test"), readiness_checks=[ReadinessCheck("postgres", reachable)]
    )


def test_the_app_serves_exactly_the_classified_v1_routes() -> None:
    served = route_methods(_app().routes)
    assert len(served) == len(set(served)) == 30
    assert set(served) == set(ROUTE_CLASSES)


def test_unversioned_routes_are_not_limited() -> None:
    paths = {path for _, path in route_methods(_app().routes)}
    assert not {"/healthz", "/readyz", "/openapi.json", "/docs", "/redoc"} & paths
    assert all(path.startswith("/v1/") for path in paths)


def test_a_new_v1_route_without_a_class_is_refused() -> None:
    app = _app()

    @app.get("/v1/new-thing")
    def new_thing() -> dict[str, str]:  # pragma: no cover - never served
        return {}

    with pytest.raises(ValueError, match="no class"):
        check_route_classes(app.routes)


def test_create_app_refuses_a_table_that_misses_a_route(monkeypatch: pytest.MonkeyPatch) -> None:
    trimmed = dict(ROUTE_CLASSES)
    del trimmed[("GET", "/v1/approvals")]
    monkeypatch.setattr(rate_limits, "ROUTE_CLASSES", trimmed)
    with pytest.raises(ValueError, match="/v1/approvals"):
        _app()


def test_create_app_refuses_a_class_for_a_route_that_does_not_exist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    padded = {**ROUTE_CLASSES, ("DELETE", "/v1/agents/{agent_id}"): RateLimitClass.READ}
    monkeypatch.setattr(rate_limits, "ROUTE_CLASSES", padded)
    with pytest.raises(ValueError, match="no route"):
        _app()


def test_an_unclassified_route_raises_instead_of_picking_a_class() -> None:
    with pytest.raises(LookupError):
        route_class("GET", "/v1/unknown")


# ---- windows and Retry-After (API_SPEC §18.3, §18.4) ------------------------------------------


@pytest.mark.parametrize(
    ("now", "window", "retry_after"),
    [
        (0.0, 0, 60),
        (59.999, 0, 1),
        (60.0, 1, 60),
        (120.5, 2, 60),
        (150.0, 2, 30),
        (179.0, 2, 1),
        (179.9, 2, 1),
        (T0, 29_966_667, 40),
    ],
)
def test_window_and_retry_after(now: float, window: int, retry_after: int) -> None:
    assert window_of(now) == window
    assert seconds_to_window_end(now) == retry_after


@given(st.floats(min_value=0, max_value=4_102_444_800, allow_nan=False, allow_infinity=False))
def test_waiting_retry_after_always_lands_in_the_next_window(now: float) -> None:
    retry_after = seconds_to_window_end(now)
    assert 1 <= retry_after <= 60
    assert window_of(now + retry_after) == window_of(now) + 1


# ---- keys (ADR-145 (1)) ----------------------------------------------------------------------


def test_the_key_is_class_kind_principal_and_window() -> None:
    assert rate_limit_key("read", "agent", AGENT, 7) == f"agentpay:rl:v1:read:agent:{AGENT}:7"
    assert (
        rate_limit_key("authority_grant", "human", HUMAN, 29_966_667)
        == f"agentpay:rl:v1:authority_grant:human:{HUMAN}:29966667"
    )


@pytest.mark.parametrize(
    ("limit_class", "kind", "principal_id", "window"),
    [
        ("read", "agent", str(AGENT), 1),
        ("read:x", "agent", AGENT, 1),
        ("", "agent", AGENT, 1),
        ("Read", "agent", AGENT, 1),
        ("read", "operator", AGENT, 1),
        ("read", "agent", AGENT, -1),
        ("read", "agent", AGENT, True),
    ],
)
def test_a_key_is_built_from_typed_principal_values_only(
    limit_class: str, kind: str, principal_id: Any, window: Any
) -> None:
    with pytest.raises((ValueError, TypeError)):
        rate_limit_key(limit_class, kind, principal_id, window)


# ---- the memory backend ----------------------------------------------------------------------


def test_memory_counts_per_class_kind_and_principal_and_resets_next_window() -> None:
    clock = Clock(T0)
    counter = MemoryWindowCounter(clock)
    assert counter.increment("read", "agent", AGENT) == WindowCount(1, 40)
    assert counter.increment("read", "agent", AGENT).count == 2
    assert counter.increment("authority_grant", "agent", AGENT).count == 1
    assert counter.increment("read", "agent", HUMAN).count == 1
    assert counter.increment("read", "human", AGENT).count == 1
    clock.now = T0 + 39.5
    assert counter.increment("read", "agent", AGENT) == WindowCount(3, 1)
    clock.now = T0 + 40
    assert counter.increment("read", "agent", AGENT) == WindowCount(1, 60)


def test_memory_drops_windows_older_than_the_previous_one() -> None:
    clock = Clock(T0)
    counter = MemoryWindowCounter(clock)
    counter.increment("read", "agent", AGENT)
    clock.now = T0 + 60
    counter.increment("read", "agent", AGENT)
    clock.now = T0 + 180
    counter.increment("read", "agent", AGENT)
    assert sorted(counter._counts) == [window_of(T0 + 180)]


# ---- the redis backend against a scripted client --------------------------------------------


class FakePipeline:
    def __init__(self, client: FakeRedis) -> None:
        self._client = client
        self.commands: list[tuple[Any, ...]] = []

    def incr(self, key: str) -> None:
        self.commands.append(("incr", key))

    def expire(self, key: str, seconds: int, nx: bool = False) -> None:
        self.commands.append(("expire", key, seconds, nx))

    def execute(self) -> list[Any]:
        self._client.executed.append(self.commands)
        self._client.monotonic.now += self._client.delay
        if self._client.error is not None:
            raise self._client.error
        return list(self._client.reply)


class FakeRedis:
    def __init__(self, reply: list[Any], error: BaseException | None = None) -> None:
        self.reply = reply
        self.error = error
        self.delay = 0.0
        self.monotonic = Clock(0.0)
        self.transactions: list[bool] = []
        self.executed: list[list[tuple[Any, ...]]] = []

    def pipeline(self, transaction: bool = True) -> FakePipeline:
        self.transactions.append(transaction)
        return FakePipeline(self)


def _redis_counter(client: FakeRedis) -> RedisWindowCounter:
    return RedisWindowCounter(client, 0.2, Clock(T0), client.monotonic)  # type: ignore[arg-type]


def test_redis_increments_and_sets_the_expiry_in_one_transaction() -> None:
    client = FakeRedis([5, True])
    counted = _redis_counter(client).increment("purchase_create", "agent", AGENT)
    assert counted == WindowCount(5, 40)
    key = f"agentpay:rl:v1:purchase_create:agent:{AGENT}:{window_of(T0)}"
    assert client.transactions == [True]
    assert client.executed == [[("incr", key), ("expire", key, KEY_TTL_SECONDS, True)]]
    assert KEY_TTL_SECONDS == 120


@pytest.mark.parametrize(
    "error",
    [
        RedisConnectionError("refused"),
        RedisTimeoutError("slow"),
        ResponseError("READONLY"),
        OSError("network unreachable"),
    ],
)
def test_redis_errors_are_unavailable(error: BaseException) -> None:
    assert _redis_counter(FakeRedis([], error)).increment("read", "agent", AGENT) is None


@pytest.mark.parametrize("reply", [[b"5", True], [0, True], [None, True]])
def test_a_reply_that_is_not_a_positive_count_is_unavailable(reply: list[Any]) -> None:
    assert _redis_counter(FakeRedis(reply)).increment("read", "agent", AGENT) is None


def test_an_answer_slower_than_the_timeout_is_unavailable() -> None:
    client = FakeRedis([1, True])
    client.delay = 0.21
    assert _redis_counter(client).increment("read", "agent", AGENT) is None
    client.delay = 0.19
    assert _redis_counter(client).increment("read", "agent", AGENT) == WindowCount(1, 40)


# ---- the deadline covers time the socket timeouts do not (M6 drill D-1) ---------------------

TIMEOUT = 0.2
MARGIN = 0.3
"""Scheduling slack on a loaded CI runner; the stuck call below lasts 2 s, ten times more."""
STUCK_SECONDS = 2.0


class StuckRedis:
    """A client whose transaction blocks, as ``getaddrinfo`` did for about 3.8 s while
    Docker DNS had dropped the ``redis`` name: no socket timeout applies to it."""

    def __init__(self) -> None:
        self.release = threading.Event()
        self.started = 0
        self._lock = threading.Lock()

    def pipeline(self, transaction: bool = True) -> StuckPipeline:
        return StuckPipeline(self)


class StuckPipeline:
    def __init__(self, client: StuckRedis) -> None:
        self._client = client

    def incr(self, key: str) -> None:
        return None

    def expire(self, key: str, seconds: int, nx: bool = False) -> None:
        return None

    def execute(self) -> list[Any]:
        with self._client._lock:
            self._client.started += 1
        self._client.release.wait(STUCK_SECONDS)
        return [1, True]


def _stuck_counter(client: StuckRedis, max_in_flight: int = 4) -> RedisWindowCounter:
    return RedisWindowCounter(
        client,  # type: ignore[arg-type]
        TIMEOUT,
        Clock(T0),
        max_in_flight=max_in_flight,
    )


def _timed(call: Callable[[], Any]) -> tuple[Any, float]:
    started = time.monotonic()
    result = call()
    return result, time.monotonic() - started


def test_a_redis_step_stuck_outside_the_socket_timeouts_is_unavailable_within_the_bound() -> None:
    client = StuckRedis()
    try:
        counted, elapsed = _timed(lambda: _stuck_counter(client).increment("read", "agent", AGENT))
        assert counted is None
        assert elapsed < TIMEOUT + MARGIN
        assert client.started == 1
    finally:
        client.release.set()


def test_a_stuck_redis_fails_closed_and_open_within_the_bound_with_the_unavailable_metric() -> None:
    client = StuckRedis()
    limiter_metrics, registry = metrics()
    limiter = RateLimiter(_stuck_counter(client), limiter_metrics)
    try:
        started = time.monotonic()
        with pytest.raises(ProblemError) as refused:
            limiter.check("POST", "/v1/tenants", human(), ORIGIN)
        assert time.monotonic() - started < TIMEOUT + MARGIN
        body, headers = _problem(refused)
        assert body["status"] == 503
        assert body["code"] == "rate_limit_unavailable"
        assert headers["Retry-After"] == "1"
        started = time.monotonic()
        with pytest.raises(ProblemError):
            limiter.check("POST", "/v1/agents", human(), ORIGIN)
        assert time.monotonic() - started < TIMEOUT + MARGIN
        _, elapsed = _timed(lambda: limiter.check("GET", "/v1/approvals", human(), ORIGIN))
        assert elapsed < TIMEOUT + MARGIN
        assert unavailable(registry, "authority_grant", "refused") == 2.0
        assert unavailable(registry, "read", "allowed") == 1.0
    finally:
        client.release.set()


def test_stuck_calls_hold_at_most_max_in_flight_threads_and_the_rest_do_not_wait() -> None:
    client = StuckRedis()
    before = set(threading.enumerate())
    counter = _stuck_counter(client, max_in_flight=2)
    try:
        for _ in range(2):
            counted, elapsed = _timed(lambda: counter.increment("read", "agent", AGENT))
            assert counted is None
            assert elapsed < TIMEOUT + MARGIN
        for _ in range(20):
            counted, elapsed = _timed(lambda: counter.increment("read", "agent", AGENT))
            assert counted is None
            assert elapsed < TIMEOUT / 2
        assert client.started == 2
        # Other tests' counters may still have stuck workers of their own: count new ones.
        workers = set(threading.enumerate()) - before
        assert len([t for t in workers if t.name.startswith("agentpay-rate-limit")]) <= 2
    finally:
        client.release.set()
    # Once the stuck calls finish their workers are free again, so Redis answering is seen
    # on the next call (API_SPEC §18.5: limiting resumes).
    deadline = time.monotonic() + STUCK_SECONDS
    while time.monotonic() < deadline:
        if counter.increment("read", "agent", AGENT) == WindowCount(1, 40):
            break
        time.sleep(0.01)
    else:
        pytest.fail("the workers were not freed after the stuck calls finished")


def test_max_in_flight_must_be_positive() -> None:
    with pytest.raises(ValueError):
        _stuck_counter(StuckRedis(), max_in_flight=0)


# ---- a healthy Redis under concurrency counts every call (M6 security review F1) ------------

API_THREADPOOL_SIZE = 40
"""anyio's default thread limiter: the most sync auth dependencies the API runs at once."""


class HealthyRedis:
    """Answers every transaction after ``round_trip`` seconds of real time, counting per key
    as Redis does."""

    def __init__(self, round_trip: float) -> None:
        self.round_trip = round_trip
        self.counts: dict[str, int] = {}
        self._lock = threading.Lock()

    def pipeline(self, transaction: bool = True) -> HealthyPipeline:
        return HealthyPipeline(self)


class HealthyPipeline:
    def __init__(self, client: HealthyRedis) -> None:
        self._client = client
        self._key = ""

    def incr(self, key: str) -> None:
        self._key = key

    def expire(self, key: str, seconds: int, nx: bool = False) -> None:
        return None

    def execute(self) -> list[Any]:
        time.sleep(self._client.round_trip)
        with self._client._lock:
            count = self._client.counts.get(self._key, 0) + 1
            self._client.counts[self._key] = count
        return [count, True]


def _concurrently(calls: int, threads: int, call: Callable[[], Any]) -> list[Any]:
    start = threading.Barrier(threads)

    def one(index: int) -> Any:
        # The first wave starts together, so every worker is busy at the same moment.
        if index < threads:
            start.wait()
        return call()

    with ThreadPoolExecutor(threads) as pool:
        return list(pool.map(one, range(calls)))


@pytest.mark.parametrize("wave", [50, 10])
def test_every_concurrent_call_to_a_healthy_redis_is_counted(wave: int) -> None:
    # wave 50: all 50 INCRs in flight at once; wave 10: five overlapping groups of ten.
    client = WaveRedis(wave)
    counter = _answered_in_time(client)
    results = _concurrently(50, 50, lambda: counter.increment("purchase_create", "agent", AGENT))
    assert client.waves == 50 // wave
    assert [r for r in results if r is None] == []
    assert sorted(r.count for r in results) == list(range(1, 51))
    assert sum(client.counts.values()) == 50


def test_calls_beyond_the_workers_wait_for_one_while_redis_answers_in_time() -> None:
    client = HealthyRedis(0.01)
    counter = RedisWindowCounter(client, TIMEOUT, max_in_flight=2)  # type: ignore[arg-type]
    results = _concurrently(10, 10, lambda: counter.increment("read", "agent", AGENT))
    assert [r for r in results if r is None] == []
    assert sum(client.counts.values()) == 10


def test_waiting_for_a_worker_counts_against_the_whole_call_bound() -> None:
    # Each answer is in time on its own, but the second call waits for the only worker first.
    client = HealthyRedis(0.15)
    counter = RedisWindowCounter(client, TIMEOUT, max_in_flight=1)  # type: ignore[arg-type]

    def timed() -> tuple[Any, float]:
        return _timed(lambda: counter.increment("read", "agent", AGENT))

    results = _concurrently(2, 2, timed)
    assert sorted(r is None for r, _ in results) == [False, True]
    assert all(elapsed < TIMEOUT + MARGIN for _, elapsed in results)


class WaveRedis:
    """Counts per key as Redis does, but holds each transaction until ``wave`` of them are
    inside ``execute`` at once: every wave of INCRs is provably in flight together, with no
    sleep standing in for latency."""

    def __init__(self, wave: int) -> None:
        self.counts: dict[str, int] = {}
        self.waves = 0
        self._lock = threading.Lock()
        # A wave that never fills is a hang: break the barrier and fail loudly instead.
        self._wave = threading.Barrier(wave, action=self._wave_full, timeout=30)

    def _wave_full(self) -> None:
        self.waves += 1

    def pipeline(self, transaction: bool = True) -> WavePipeline:
        return WavePipeline(self)


class WavePipeline:
    def __init__(self, client: WaveRedis) -> None:
        self._client = client
        self._key = ""

    def incr(self, key: str) -> None:
        self._key = key

    def expire(self, key: str, seconds: int, nx: bool = False) -> None:
        return None

    def execute(self) -> list[Any]:
        self._client._wave.wait()
        with self._client._lock:
            count = self._client.counts.get(self._key, 0) + 1
            self._client.counts[self._key] = count
        return [count, True]


ANSWERED_IN_TIME = 3600.0
"""A call bound no answer here reaches. With the monotonic clock frozen, the only way a call
can be unavailable is Redis not answering at all, never the machine being slow to schedule a
thread (which made these tests fail open, or closed, on a loaded runner)."""


def _answered_in_time(client: WaveRedis) -> RedisWindowCounter:
    """The default worker pool (more workers than the API's 40 threads, M6 security review F1):
    a smaller pool could never fill a wave, so the barrier would break and the test fail."""
    return RedisWindowCounter(
        client,  # type: ignore[arg-type]
        ANSWERED_IN_TIME,
        Clock(T0),
        monotonic=lambda: 0.0,
    )


def test_one_agent_cannot_exceed_its_limit_by_sending_concurrently() -> None:
    calls = 200
    client = WaveRedis(API_THREADPOOL_SIZE)
    measured, registry = metrics()
    limiter = RateLimiter(_answered_in_time(client), measured)

    def create() -> int:
        try:
            limiter.check("POST", "/v1/purchase-requests", agent(), ORIGIN)
        except ProblemError as error:
            return error.problem.status
        return 201

    statuses = _concurrently(calls, API_THREADPOOL_SIZE, create)
    # Every call reached Redis in a full wave of API_THREADPOOL_SIZE concurrent INCRs.
    assert client.waves == calls // API_THREADPOOL_SIZE
    assert sum(client.counts.values()) == calls
    assert statuses.count(201) == LIMITS[RateLimitClass.PURCHASE_CREATE]
    assert statuses.count(429) == 200 - LIMITS[RateLimitClass.PURCHASE_CREATE]
    assert unavailable(registry, "purchase_create", "allowed") == 0.0


def test_concurrent_authority_grants_are_not_refused_while_redis_answers() -> None:
    # Two waves of 25: the 40 API threads keep 25 fail-closed calls in flight at once, twice.
    client = WaveRedis(25)
    measured, registry = metrics()
    limiter = RateLimiter(_answered_in_time(client), measured)

    def execute() -> int:
        # 50 calls from one approver: under the limit of 60, so every one must be admitted.
        try:
            limiter.check("POST", "/v1/authorizations/{grant_id}/execute", human(), ORIGIN)
        except ProblemError as error:
            return error.problem.status
        return 200

    statuses = _concurrently(50, API_THREADPOOL_SIZE, execute)
    assert client.waves == 2
    assert sum(client.counts.values()) == 50
    assert statuses == [200] * 50
    assert unavailable(registry, "authority_grant", "refused") == 0.0


# ---- backends by environment (API_SPEC §18.6, F-110) ----------------------------------------


def test_the_test_environment_defaults_to_disabled() -> None:
    assert rate_limit_counter_from_settings(Settings(environment="test")) is None


def test_memory_and_redis_are_built_when_chosen() -> None:
    memory = Settings(environment="test", rate_limit_backend="memory")
    assert isinstance(rate_limit_counter_from_settings(memory), MemoryWindowCounter)
    local = Settings(environment="local")
    assert isinstance(rate_limit_counter_from_settings(local), RedisWindowCounter)


@pytest.mark.parametrize("backend", ["memory", "disabled"])
def test_a_hosted_settings_object_built_without_validation_is_still_refused(backend: str) -> None:
    settings = Settings.model_construct(environment="hosted", rate_limit_backend=backend)
    with pytest.raises(RateLimitConfigurationError):
        rate_limit_counter_from_settings(settings)


# ---- the limiter: counting, 429, fail open and closed --------------------------------------


def _problem(error: pytest.ExceptionInfo[ProblemError]) -> tuple[dict[str, Any], dict[str, str]]:
    return error.value.problem.to_dict(), dict(error.value.headers or {})


def test_disabled_counts_nothing() -> None:
    limiter = RateLimiter(None, metrics()[0])
    assert not limiter.enabled
    limiter.check("POST", "/v1/tenants", human(), ORIGIN)


@pytest.mark.parametrize(
    ("method", "path", "limit"),
    [
        ("POST", "/v1/tenants", 60),
        ("POST", "/v1/agents/{agent_id}/revoke", 60),
        ("POST", "/v1/purchase-requests", 60),
        ("GET", "/v1/approvals", 600),
    ],
)
def test_the_limit_admits_its_last_call_and_refuses_the_next(
    method: str, path: str, limit: int
) -> None:
    measured, registry = metrics()
    counter = ScriptedCounter(WindowCount(limit, 17))
    limiter = RateLimiter(counter, measured)
    limiter.check(method, path, agent(), ORIGIN)
    counter.answer = WindowCount(limit + 1, 17)
    with pytest.raises(ProblemError) as refused:
        limiter.check(method, path, agent(), ORIGIN)
    body, headers = _problem(refused)
    assert body == {
        "type": "urn:agentpay:problem:rate-limited",
        "title": "Rate limited",
        "status": 429,
        "detail": RATE_LIMITED_DETAIL,
        "code": "rate_limited",
        "correlation_id": ORIGIN.correlation_id,
    }
    assert headers == {"Retry-After": "17"}
    assert limited(registry, route_class(method, path).value, "agent") == 1.0
    assert sum(limited(registry, c.value, "human") for c in RateLimitClass) == 0.0


def test_the_bucket_is_the_agent_not_the_credential() -> None:
    counter = ScriptedCounter(WindowCount(1, 30))
    limiter = RateLimiter(counter, metrics()[0])
    limiter.check("GET", "/v1/agents/me", agent(credential_id=CREDENTIAL), ORIGIN)
    limiter.check("GET", "/v1/agents/me", agent(credential_id=uuid.uuid4()), ORIGIN)
    limiter.check("POST", "/v1/purchase-requests/{request_id}/approve", human(), ORIGIN)
    assert counter.calls == [
        ("read", "agent", AGENT),
        ("read", "agent", AGENT),
        ("authority_grant", "human", HUMAN),
    ]


def test_a_human_with_no_principal_row_is_not_counted() -> None:
    counter = ScriptedCounter(WindowCount(10_000, 30))
    RateLimiter(counter, metrics()[0]).check("POST", "/v1/tenants", human(None), ORIGIN)
    assert counter.calls == []


def test_unavailable_fails_closed_for_authority_grant_only() -> None:
    measured, registry = metrics()
    limiter = RateLimiter(ScriptedCounter(None), measured)
    for (method, path), limit_class in ROUTE_CLASSES.items():
        if limit_class is RateLimitClass.AUTHORITY_GRANT:
            with pytest.raises(ProblemError) as refused:
                limiter.check(method, path, human(), ORIGIN)
            body, headers = _problem(refused)
            assert body == {
                "type": "urn:agentpay:problem:rate-limit-unavailable",
                "title": "Rate limiting unavailable",
                "status": 503,
                "detail": RATE_LIMIT_UNAVAILABLE_DETAIL,
                "code": "rate_limit_unavailable",
                "correlation_id": ORIGIN.correlation_id,
            }
            assert headers == {"Retry-After": "1"}
        else:
            limiter.check(method, path, human(), ORIGIN)
    assert unavailable(registry, "authority_grant", "refused") == 8.0
    assert unavailable(registry, "authority_grant", "allowed") == 0.0
    assert unavailable(registry, "authority_removal", "allowed") == 6.0
    assert unavailable(registry, "purchase_create", "allowed") == 1.0
    assert unavailable(registry, "read", "allowed") == 15.0
    for limit_class in ("authority_removal", "purchase_create", "read"):
        assert unavailable(registry, limit_class, "refused") == 0.0
    assert sum(limited(registry, c.value, p) for c in RateLimitClass for p in PRINCIPAL_TYPES) == 0


def test_the_unavailable_warning_is_logged_at_most_once_a_minute(
    caplog: pytest.LogCaptureFixture,
) -> None:
    monotonic = Clock(1000.0)
    limiter = RateLimiter(ScriptedCounter(None), metrics()[0], monotonic)

    def warnings() -> list[logging.LogRecord]:
        return [r for r in caplog.records if r.getMessage() == "rate_limit.unavailable"]

    with caplog.at_level(logging.WARNING, logger="agentpay.api.rate_limit"):
        for _ in range(5):
            limiter.check("GET", "/v1/approvals", human(), ORIGIN)
        with pytest.raises(ProblemError):
            limiter.check("POST", "/v1/tenants", human(), ORIGIN)
        assert len(warnings()) == 1
        monotonic.now += 59.9
        limiter.check("GET", "/v1/approvals", human(), ORIGIN)
        assert len(warnings()) == 1
        monotonic.now += 0.1
        limiter.check("GET", "/v1/approvals", human(), ORIGIN)
        assert len(warnings()) == 2
    for record in warnings():
        assert record.levelno == logging.WARNING
        assert str(HUMAN) not in repr(record.__dict__)


# ---- over HTTP: step 3a after authentication, the response on the wire -----------------------


class FixedAuthentication:
    """Authenticates every request as ``principal``; counts the calls."""

    def __init__(self, principal: AgentPrincipal | HumanPrincipal) -> None:
        self.principal = principal
        self.calls = 0

    def __call__(self, values: Any, origin: RequestOrigin) -> AgentPrincipal | HumanPrincipal:
        self.calls += 1
        return self.principal


def _client(counter: ScriptedCounter | MemoryWindowCounter) -> tuple[TestClient, Callable[[], int]]:
    async def reachable() -> None:
        return None

    authenticate = FixedAuthentication(agent())
    services = AgentAuthServices(
        authenticate=authenticate,  # type: ignore[arg-type]
        record_rejection=None,  # type: ignore[arg-type]
    )
    app = create_app(
        Settings(environment="test"),
        readiness_checks=[ReadinessCheck("postgres", reachable)],
        agent_auth=services,
        limiter=RateLimiter(counter, metrics()[0]),
    )
    return TestClient(app, raise_server_exceptions=False), lambda: authenticate.calls


def test_a_limited_call_is_a_429_problem_with_retry_after_and_no_limit_headers() -> None:
    client, _ = _client(ScriptedCounter(WindowCount(601, 23)))
    with client:
        response = client.get("/v1/agents/me", headers={"X-Correlation-ID": "rl-unit-1"})
    assert response.status_code == 429
    assert response.headers["content-type"] == "application/problem+json"
    assert response.headers["retry-after"] == "23"
    assert response.headers["cache-control"] == "no-store"
    assert not [h for h in response.headers if "ratelimit" in h.lower()]
    assert response.json() == {
        "type": "urn:agentpay:problem:rate-limited",
        "title": "Rate limited",
        "status": 429,
        "detail": RATE_LIMITED_DETAIL,
        "code": "rate_limited",
        "correlation_id": "rl-unit-1",
    }


def test_a_read_fails_open_when_the_limiter_is_unavailable() -> None:
    client, _ = _client(ScriptedCounter(None))
    with client:
        response = client.get("/v1/agents/me")
    assert response.status_code == 200, response.text
    assert response.json()["agent_id"] == str(AGENT)
    assert not [h for h in response.headers if "ratelimit" in h.lower() or h == "retry-after"]


def test_the_memory_backend_limits_the_601st_read_and_admits_the_next_window() -> None:
    clock = Clock(T0)
    client, calls = _client(MemoryWindowCounter(clock))
    with client:
        statuses = [client.get("/v1/agents/me").status_code for _ in range(601)]
        clock.now = T0 + 40
        after = client.get("/v1/agents/me").status_code
    assert statuses[:600] == [200] * 600
    assert statuses[600] == 429
    assert after == 200
    assert calls() == 602


def test_an_unauthenticated_or_unknown_route_call_is_never_counted() -> None:
    counter = ScriptedCounter(WindowCount(10_000, 5))
    client, _ = _client(counter)
    with client:
        assert client.get("/v1/nothing-here").status_code == 404
        assert client.get("/healthz").status_code == 200
    assert counter.calls == []


def test_the_limit_never_reads_a_value_the_caller_sent() -> None:
    counter = ScriptedCounter(WindowCount(1, 5))
    client, _ = _client(counter)
    other = str(uuid.uuid4())
    with client:
        client.get(
            f"/v1/agents/me?agent_id={other}",
            headers={
                "X-Correlation-ID": other,
                "Idempotency-Key": other,
                "X-Forwarded-For": "203.0.113.9",
                "X-Agent-Id": other,
            },
        )
        client.get("/v1/agents/me")
    assert counter.calls == [("read", "agent", AGENT), ("read", "agent", AGENT)]


def test_timestamps_in_this_module_are_consistent() -> None:
    # T0 must sit 20 s into its minute for the Retry-After values above.
    assert seconds_to_window_end(T0) == 40
    start = datetime.fromtimestamp(window_of(T0) * 60, UTC)
    assert datetime.fromtimestamp(T0, UTC) - start == timedelta(seconds=20)
