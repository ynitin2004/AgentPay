"""Idempotency janitor rules (DATA_MODEL §16.11, §16.13; ADR-087), with a fake clock."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy.exc import DBAPIError

from agentpay.application.purge_idempotency_records import (
    IDEMPOTENCY_PURGE_BATCH_SIZE,
    PurgeResult,
    purge_idempotency_records,
)
from agentpay.infrastructure.settings import Settings
from apps.worker.main import run_janitor

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


class FakeClock:
    def __init__(self, now: datetime) -> None:
        self.current = now
        self.reads = 0

    def now(self) -> datetime:
        self.reads += 1
        return self.current


class FakeRecords:
    """Expiry times of stored records; deletes the way the SQL adapter does."""

    def __init__(self, expires_at: list[datetime]) -> None:
        self.expires_at = list(expires_at)
        self.calls: list[tuple[datetime, int]] = []

    def delete_expired_batch(self, now: datetime, limit: int) -> int:
        self.calls.append((now, limit))
        expired = [e for e in self.expires_at if e <= now][:limit]
        for e in expired:
            self.expires_at.remove(e)
        return len(expired)


def test_batch_size_is_500() -> None:
    assert IDEMPOTENCY_PURGE_BATCH_SIZE == 500


def test_only_records_expired_at_the_clock_time_are_deleted() -> None:
    expired = [NOW - timedelta(hours=1), NOW]  # expires_at <= now is expired
    live = [NOW + timedelta(microseconds=1), NOW + timedelta(hours=23)]
    records = FakeRecords(expired + live)

    result = purge_idempotency_records(records, FakeClock(NOW))

    assert result == PurgeResult(deleted=2, batches=1, stopped_early=False)
    assert records.expires_at == live


def test_batches_of_500_until_a_batch_comes_back_short() -> None:
    records = FakeRecords([NOW - timedelta(minutes=1)] * 1_200)

    result = purge_idempotency_records(records, FakeClock(NOW))

    assert [limit for _, limit in records.calls] == [500, 500, 500]
    assert result == PurgeResult(deleted=1_200, batches=3, stopped_early=False)
    assert records.expires_at == []


def test_an_exact_multiple_needs_one_empty_batch_to_finish() -> None:
    records = FakeRecords([NOW - timedelta(minutes=1)] * 1_000)

    result = purge_idempotency_records(records, FakeClock(NOW))

    assert result == PurgeResult(deleted=1_000, batches=3, stopped_early=False)


def test_nothing_expired_is_one_empty_batch() -> None:
    records = FakeRecords([NOW + timedelta(hours=1)])

    result = purge_idempotency_records(records, FakeClock(NOW))

    assert result == PurgeResult(deleted=0, batches=1, stopped_early=False)
    assert len(records.expires_at) == 1


def test_the_clock_is_read_once_per_pass_and_every_batch_uses_that_time() -> None:
    clock = FakeClock(NOW)
    records = FakeRecords([NOW - timedelta(minutes=1)] * 501)

    purge_idempotency_records(records, clock)

    assert clock.reads == 1
    assert {now for now, _ in records.calls} == {NOW}


def test_a_later_clock_reaches_records_that_were_live_earlier() -> None:
    records = FakeRecords([NOW + timedelta(hours=24)])
    clock = FakeClock(NOW)

    assert purge_idempotency_records(records, clock).deleted == 0
    clock.current = NOW + timedelta(hours=24)
    assert purge_idempotency_records(records, clock).deleted == 1


def test_a_stop_request_is_honoured_between_batches() -> None:
    records = FakeRecords([NOW - timedelta(minutes=1)] * 1_500)

    result = purge_idempotency_records(
        records, FakeClock(NOW), should_stop=lambda: len(records.calls) >= 1
    )

    assert result == PurgeResult(deleted=500, batches=1, stopped_early=True)
    assert len(records.expires_at) == 1_000


def test_batch_size_below_one_is_refused() -> None:
    with pytest.raises(ValueError, match="batch_size"):
        purge_idempotency_records(FakeRecords([]), FakeClock(NOW), batch_size=0)


# ---- worker loop -----------------------------------------------------------------------------


def _passes(
    outcomes: list[PurgeResult | Exception], stop: threading.Event
) -> Callable[[Callable[[], bool]], PurgeResult]:
    """A purge pass that plays ``outcomes`` in order and sets ``stop`` after the last one."""

    def purge(_should_stop: Callable[[], bool]) -> PurgeResult:
        outcome = outcomes.pop(0)
        if not outcomes:
            stop.set()
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    return purge


def test_the_loop_runs_passes_until_stopped(caplog: pytest.LogCaptureFixture) -> None:
    stop = threading.Event()
    done = PurgeResult(deleted=3, batches=1, stopped_early=False)
    outcomes: list[PurgeResult | Exception] = [done, done]

    with caplog.at_level(logging.INFO, logger="agentpay.worker.janitor"):
        run_janitor(_passes(outcomes, stop), 0, stop)

    completed = [r for r in caplog.records if r.getMessage() == "janitor.pass_completed"]
    assert len(completed) == 2
    assert completed[0].__dict__["deleted"] == 3


def test_a_database_error_ends_only_that_pass(caplog: pytest.LogCaptureFixture) -> None:
    stop = threading.Event()
    failure = DBAPIError("DELETE", None, Exception("connection refused"))
    outcomes: list[PurgeResult | Exception] = [
        failure,
        PurgeResult(deleted=0, batches=1, stopped_early=False),
    ]

    with caplog.at_level(logging.INFO, logger="agentpay.worker.janitor"):
        run_janitor(_passes(outcomes, stop), 0, stop)

    messages = [r.getMessage() for r in caplog.records]
    assert messages == ["janitor.pass_failed", "janitor.pass_completed"]


def test_any_other_error_ends_the_process() -> None:
    stop = threading.Event()
    outcomes: list[PurgeResult | Exception] = [RuntimeError("bug"), RuntimeError("unreached")]

    with pytest.raises(RuntimeError, match="bug"):
        run_janitor(_passes(outcomes, stop), 0, stop)


def test_a_stop_set_before_the_loop_runs_no_pass() -> None:
    stop = threading.Event()
    stop.set()
    outcomes: list[PurgeResult | Exception] = [RuntimeError("must not run")]

    run_janitor(_passes(outcomes, stop), 0, stop)

    assert len(outcomes) == 1


# ---- setting ---------------------------------------------------------------------------------


def test_interval_defaults_to_300_seconds() -> None:
    assert Settings(_env_file=None).janitor_interval_seconds == 300  # type: ignore[call-arg]


def test_interval_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTPAY_JANITOR_INTERVAL_SECONDS", "60")
    assert Settings(_env_file=None).janitor_interval_seconds == 60  # type: ignore[call-arg]


@pytest.mark.parametrize("value", [9, 3601, 0, -1])
def test_interval_outside_10_to_3600_is_refused(value: int) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, janitor_interval_seconds=value)  # type: ignore[call-arg]


@pytest.mark.parametrize("value", [10, 3600])
def test_interval_bounds_are_inclusive(value: int) -> None:
    settings = Settings(_env_file=None, janitor_interval_seconds=value)  # type: ignore[call-arg]
    assert settings.janitor_interval_seconds == value
