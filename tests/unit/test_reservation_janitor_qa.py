"""QA: the worker loop isolates its two jobs, and actor ``system`` is shaped as ADR-096 says."""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable

import pytest
from sqlalchemy.exc import DBAPIError, OperationalError

from agentpay.application.expire_reservations import ExpiryResult
from agentpay.application.purge_idempotency_records import PurgeResult
from agentpay.audit.records import Actor
from agentpay.domain.principals import ActorType
from apps.worker.main import run_janitor

_PURGED = PurgeResult(deleted=1, batches=1, stopped_early=False)
_EXPIRED = ExpiryResult(expired=1, skipped=0, busy=0, batches=1, stopped_early=False)


def test_a_purge_failing_on_every_tick_never_skips_an_expiry_pass() -> None:
    stop = threading.Event()
    expiries = 0

    def purge(_should_stop: Callable[[], bool]) -> PurgeResult:
        raise OperationalError("DELETE", None, Exception("server closed the connection"))

    def expire(_should_stop: Callable[[], bool]) -> ExpiryResult:
        nonlocal expiries
        expiries += 1
        if expiries == 3:
            stop.set()
        return _EXPIRED

    run_janitor(purge, 0, stop, expire=expire)
    assert expiries == 3


def test_an_expiry_failing_on_every_tick_never_skips_a_purge_pass() -> None:
    stop = threading.Event()
    purges = 0
    expiries = 0

    def purge(_should_stop: Callable[[], bool]) -> PurgeResult:
        nonlocal purges
        purges += 1
        return _PURGED

    def expire(_should_stop: Callable[[], bool]) -> ExpiryResult:
        nonlocal expiries
        expiries += 1
        if expiries == 3:
            stop.set()
        raise DBAPIError("UPDATE", None, Exception("could not serialize access"))

    run_janitor(purge, 0, stop, expire=expire)
    assert (purges, expiries) == (3, 3)


def test_the_expiry_pass_gets_the_live_stop_check() -> None:
    stop = threading.Event()
    seen: list[bool] = []

    def purge(_should_stop: Callable[[], bool]) -> PurgeResult:
        return _PURGED

    def expire(should_stop: Callable[[], bool]) -> ExpiryResult:
        seen.append(should_stop())
        stop.set()
        seen.append(should_stop())
        return _EXPIRED

    run_janitor(purge, 0, stop, expire=expire)
    assert seen == [False, True]


def test_a_non_database_error_in_the_expiry_ends_the_loop() -> None:
    # A bug is not retried silently (run_janitor docstring).
    stop = threading.Event()

    def purge(_should_stop: Callable[[], bool]) -> PurgeResult:
        return _PURGED

    def expire(_should_stop: Callable[[], bool]) -> ExpiryResult:
        raise RuntimeError("expected one bucket row, updated 0")

    with pytest.raises(RuntimeError):
        run_janitor(purge, 0, stop, expire=expire)


def test_actor_system_has_no_id_and_cannot_be_given_one() -> None:
    assert Actor.system() == Actor(ActorType.SYSTEM, None)
    assert ActorType.SYSTEM.value == "system"
    with pytest.raises(ValueError, match="actor"):
        Actor(ActorType.SYSTEM, uuid.uuid4())
    with pytest.raises(ValueError, match="actor"):
        Actor(ActorType.AGENT, None)
