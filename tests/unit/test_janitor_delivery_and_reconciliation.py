"""Janitor M6 jobs with fakes (task M6-03; DATA_MODEL §20.10; ADR-140, ADR-146): the outbox and
inbox retention pass, and the periodic reconciliation run that sets
``agentpay_reconciliation_discrepancies{check}``. The SQL is tested against PostgreSQL in
``tests/integration/test_delivery_retention.py``.
"""

from __future__ import annotations

import logging
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from prometheus_client import CollectorRegistry
from sqlalchemy.exc import DBAPIError

from agentpay.application.check_reconciliation import CheckReconciliation, Finding
from agentpay.application.purge_delivery_records import (
    DeliveryPurgeResult,
    purge_delivery_records,
)
from agentpay.application.purge_idempotency_records import PurgeResult
from agentpay.observability.metrics import ReconciliationDiscrepancyMetrics
from apps.worker.main import RECONCILIATION_SINCE, reconciliation_gauge_pass, run_janitor

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


class FixedClock:
    def now(self) -> datetime:
        return NOW


@dataclass
class FakeRetention:
    outbox_batches: list[int]
    inbox_batches: list[int]
    calls: list[tuple[str, datetime, int, int]] = field(default_factory=list)

    def delete_published_events_batch(self, *, now: datetime, days: int, limit: int) -> int:
        self.calls.append(("outbox", now, days, limit))
        return self.outbox_batches.pop(0)

    def delete_processed_inbox_batch(self, *, now: datetime, days: int, limit: int) -> int:
        self.calls.append(("inbox", now, days, limit))
        return self.inbox_batches.pop(0)


def test_retention_purges_the_outbox_then_the_inbox_until_a_short_batch() -> None:
    store = FakeRetention(outbox_batches=[500, 500, 3], inbox_batches=[500, 0])

    result = purge_delivery_records(
        store, FixedClock(), outbox_retention_days=7, inbox_retention_days=30
    )

    assert result == DeliveryPurgeResult(
        outbox_deleted=1003, inbox_deleted=500, batches=5, stopped_early=False
    )
    assert [c[0] for c in store.calls] == ["outbox"] * 3 + ["inbox"] * 2
    assert {(c[0], c[2]) for c in store.calls} == {("outbox", 7), ("inbox", 30)}
    assert {c[1] for c in store.calls} == {NOW}
    assert {c[3] for c in store.calls} == {500}


def test_retention_stops_between_batches() -> None:
    store = FakeRetention(outbox_batches=[500, 500], inbox_batches=[0])
    checks = iter([False, True])

    result = purge_delivery_records(
        store,
        FixedClock(),
        outbox_retention_days=7,
        inbox_retention_days=30,
        should_stop=lambda: next(checks),
    )

    assert result == DeliveryPurgeResult(
        outbox_deleted=500, inbox_deleted=0, batches=1, stopped_early=True
    )


@pytest.mark.parametrize("days", [0, -1, True, 7.0])
def test_retention_refuses_a_retention_that_is_not_a_positive_integer(days: Any) -> None:
    store = FakeRetention(outbox_batches=[], inbox_batches=[])
    with pytest.raises(ValueError, match="retention_days"):
        purge_delivery_records(
            store, FixedClock(), outbox_retention_days=days, inbox_retention_days=30
        )
    with pytest.raises(ValueError, match="retention_days"):
        purge_delivery_records(
            store, FixedClock(), outbox_retention_days=7, inbox_retention_days=days
        )
    assert store.calls == []


# ---- reconciliation gauge ----------------------------------------------------------------------


@dataclass
class FakeQueries:
    bucket: list[Finding] = field(default_factory=list)
    undelivered: list[Finding] = field(default_factory=list)
    since_seen: list[datetime] = field(default_factory=list)

    def bucket_discrepancies(self) -> list[Finding]:
        return self.bucket

    def decision_discrepancies(self, *, since: datetime) -> list[Finding]:
        self.since_seen.append(since)
        return []

    def request_reservation_discrepancies(self, *, now: datetime) -> list[Finding]:
        return []

    def approval_discrepancies(self) -> list[Finding]:
        return []

    def execution_discrepancies(self) -> list[Finding]:
        return []

    def executions_needing_attention(self, *, now: datetime, stale: timedelta) -> list[Finding]:
        return []

    def undelivered_events(self, *, now: datetime, stale: timedelta) -> list[Finding]:
        return self.undelivered


def _finding() -> Finding:
    return Finding(tenant_id=uuid.uuid4(), subject_id=uuid.uuid4())


def test_the_reconciliation_pass_sets_the_five_invariant_gauges() -> None:
    queries = FakeQueries(bucket=[_finding(), _finding()], undelivered=[_finding()])

    @contextmanager
    def open_queries() -> Any:
        yield queries

    registry = CollectorRegistry()
    gauge = ReconciliationDiscrepancyMetrics(registry)
    report = reconciliation_gauge_pass(CheckReconciliation(open_queries, FixedClock()), gauge)()

    assert report.counts()["g"] == 1
    assert queries.since_seen == [RECONCILIATION_SINCE]
    values = {
        check: registry.get_sample_value("agentpay_reconciliation_discrepancies", {"check": check})
        for check in ("a", "b", "c_prime", "d_prime", "e")
    }
    assert values == {"a": 2, "b": 0, "c_prime": 0, "d_prime": 0, "e": 0}


# ---- the loop ----------------------------------------------------------------------------------


@dataclass
class Ticks:
    """Stops ``run_janitor`` after ``limit`` ticks; each tick advances monotonic time."""

    stop: threading.Event
    limit: int
    seconds_per_tick: float
    now: float = 0.0
    ticks: int = 0

    def purge(self, _should_stop: Any) -> PurgeResult:
        self.ticks += 1
        if self.ticks > 1:
            self.now += self.seconds_per_tick
        if self.ticks >= self.limit:
            self.stop.set()
        return PurgeResult(deleted=0, batches=1, stopped_early=False)

    def monotonic(self) -> float:
        return self.now


def test_the_janitor_runs_retention_each_tick_and_reconciliation_when_due(
    caplog: pytest.LogCaptureFixture,
) -> None:
    stop = threading.Event()
    # Ticks at 0, 300, 600, ..., 2100 s; interval 900 s -> runs at 0, 900, 1800.
    ticks = Ticks(stop=stop, limit=8, seconds_per_tick=300)
    deliveries: list[int] = []
    reconciled: list[float] = []
    empty = DeliveryPurgeResult(outbox_deleted=0, inbox_deleted=0, batches=2, stopped_early=False)

    def purge_delivery(_should_stop: Any) -> DeliveryPurgeResult:
        deliveries.append(ticks.ticks)
        return empty

    queries = FakeQueries()

    @contextmanager
    def open_queries() -> Any:
        yield queries

    check = CheckReconciliation(open_queries, FixedClock())

    def reconcile() -> Any:
        reconciled.append(ticks.now)
        return check(since=RECONCILIATION_SINCE)

    # The stop is set inside the last tick's purge, so only ticks 1-7 run the later jobs.
    with caplog.at_level(logging.INFO, logger="agentpay.worker.janitor"):
        run_janitor(
            ticks.purge,
            0,
            stop,
            purge_delivery=purge_delivery,
            reconcile=reconcile,
            reconciliation_interval_seconds=900,
            monotonic=ticks.monotonic,
        )

    assert deliveries == [1, 2, 3, 4, 5, 6, 7]
    assert reconciled == [0, 900, 1800]
    assert [r for r in caplog.records if r.getMessage() == "delivery_retention.pass_completed"]
    assert any(r.getMessage() == "janitor.reconciliation_completed" for r in caplog.records)


def test_a_database_error_in_either_m6_job_ends_only_that_job(
    caplog: pytest.LogCaptureFixture,
) -> None:
    stop = threading.Event()
    ticks = Ticks(stop=stop, limit=3, seconds_per_tick=1000)
    failure = DBAPIError("DELETE", None, Exception("connection refused"))

    def purge_delivery(_should_stop: Any) -> DeliveryPurgeResult:
        raise failure

    def reconcile() -> Any:
        raise failure

    with caplog.at_level(logging.INFO, logger="agentpay.worker.janitor"):
        run_janitor(
            ticks.purge,
            0,
            stop,
            purge_delivery=purge_delivery,
            reconcile=reconcile,
            reconciliation_interval_seconds=900,
            monotonic=ticks.monotonic,
        )

    messages = [r.getMessage() for r in caplog.records]
    assert messages.count("delivery_retention.pass_failed") == 2
    assert messages.count("janitor.reconciliation_failed") == 2
    assert messages.count("janitor.pass_completed") == 3
