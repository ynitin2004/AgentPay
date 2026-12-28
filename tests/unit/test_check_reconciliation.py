"""``CheckReconciliation`` (task M6-14, ADR-146, DATA_MODEL §20.11): runs the five invariant
checks and the two reports on one set of queries, with the clock's ``now``, and classifies the
result. The queries are a fake here; their SQL is tested in tests/integration."""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest

from agentpay.application.check_reconciliation import (
    DEFAULT_STALE,
    INVARIANT_CHECKS,
    REPORT_CHECKS,
    SUBJECT,
    CheckReconciliation,
    Finding,
    ReconciliationCheck,
    ReconciliationOutcome,
    ReconciliationReport,
)

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
SINCE = datetime(2026, 12, 1, tzinfo=UTC)


class FixedClock:
    def now(self) -> datetime:
        return NOW


def _findings(count: int) -> list[Finding]:
    return [Finding(tenant_id=uuid.uuid4(), subject_id=uuid.uuid4()) for _ in range(count)]


class FakeQueries:
    """Returns ``counts[check]`` findings per check and records each call's arguments."""

    def __init__(self, counts: dict[ReconciliationCheck, int] | None = None) -> None:
        self.counts = counts or {}
        self.calls: list[tuple[ReconciliationCheck, dict[str, object]]] = []

    def _answer(self, check: ReconciliationCheck, **arguments: object) -> Sequence[Finding]:
        self.calls.append((check, arguments))
        return _findings(self.counts.get(check, 0))

    def bucket_discrepancies(self) -> Sequence[Finding]:
        return self._answer(ReconciliationCheck.A)

    def decision_discrepancies(self, *, since: datetime) -> Sequence[Finding]:
        return self._answer(ReconciliationCheck.B, since=since)

    def request_reservation_discrepancies(self, *, now: datetime) -> Sequence[Finding]:
        return self._answer(ReconciliationCheck.C_PRIME, now=now)

    def approval_discrepancies(self) -> Sequence[Finding]:
        return self._answer(ReconciliationCheck.D_PRIME)

    def execution_discrepancies(self) -> Sequence[Finding]:
        return self._answer(ReconciliationCheck.E)

    def executions_needing_attention(self, *, now: datetime, stale: timedelta) -> Sequence[Finding]:
        return self._answer(ReconciliationCheck.F, now=now, stale=stale)

    def undelivered_events(self, *, now: datetime, stale: timedelta) -> Sequence[Finding]:
        return self._answer(ReconciliationCheck.G, now=now, stale=stale)


class Opener:
    def __init__(self, queries: FakeQueries) -> None:
        self.queries = queries
        self.opened = 0
        self.closed = 0

    @contextmanager
    def __call__(self) -> Iterator[FakeQueries]:
        self.opened += 1
        try:
            yield self.queries
        finally:
            self.closed += 1


def _run(
    counts: dict[ReconciliationCheck, int] | None = None, stale: timedelta = DEFAULT_STALE
) -> tuple[FakeQueries, Opener, ReconciliationReport]:
    queries = FakeQueries(counts)
    opener = Opener(queries)
    report = CheckReconciliation(opener, FixedClock())(since=SINCE, stale=stale)
    return queries, opener, report


def test_the_checks_are_the_seven_of_adr_146_in_order() -> None:
    assert [c.value for c in ReconciliationCheck] == ["a", "b", "c_prime", "d_prime", "e", "f", "g"]
    assert tuple(ReconciliationCheck)[:5] == INVARIANT_CHECKS
    assert (ReconciliationCheck.F, ReconciliationCheck.G) == REPORT_CHECKS
    assert timedelta(seconds=300) == DEFAULT_STALE
    assert set(SUBJECT) == set(ReconciliationCheck)


def test_every_check_runs_once_in_one_session_with_the_clock_and_the_arguments() -> None:
    stale = timedelta(seconds=42)
    queries, opener, _ = _run(stale=stale)
    assert (opener.opened, opener.closed) == (1, 1)
    assert queries.calls == [
        (ReconciliationCheck.A, {}),
        (ReconciliationCheck.B, {"since": SINCE}),
        (ReconciliationCheck.C_PRIME, {"now": NOW}),
        (ReconciliationCheck.D_PRIME, {}),
        (ReconciliationCheck.E, {}),
        (ReconciliationCheck.F, {"now": NOW, "stale": stale}),
        (ReconciliationCheck.G, {"now": NOW, "stale": stale}),
    ]


def test_a_clean_database_is_clean() -> None:
    _, _, report = _run()
    assert report.outcome is ReconciliationOutcome.CLEAN
    assert report.checked_at == NOW
    assert report.counts() == {c.value: 0 for c in ReconciliationCheck}


@pytest.mark.parametrize("check", list(INVARIANT_CHECKS))
def test_any_invariant_row_is_a_discrepancy_whatever_the_reports(
    check: ReconciliationCheck,
) -> None:
    _, _, report = _run({check: 2, ReconciliationCheck.F: 1, ReconciliationCheck.G: 3})
    assert report.outcome is ReconciliationOutcome.DISCREPANCIES
    assert report.count(check) == 2


@pytest.mark.parametrize("check", list(REPORT_CHECKS))
def test_report_rows_alone_are_reports_only(check: ReconciliationCheck) -> None:
    _, _, report = _run({check: 1})
    assert report.outcome is ReconciliationOutcome.REPORTS_ONLY


def test_the_gauge_counts_are_the_five_invariant_checks_only() -> None:
    counts = {check: index + 1 for index, check in enumerate(ReconciliationCheck)}
    _, _, report = _run(counts)
    assert report.invariant_counts() == {"a": 1, "b": 2, "c_prime": 3, "d_prime": 4, "e": 5}
    assert report.counts() == {c.value: n for c, n in counts.items()}
    assert [r.check for r in report.results] == list(ReconciliationCheck)
    assert [len(r.findings) for r in report.results] == list(counts.values())
    assert [r.is_invariant for r in report.results] == [True] * 5 + [False] * 2


def test_the_gauge_label_set_matches_the_metric_family() -> None:
    from agentpay.observability.metrics import RECONCILIATION_CHECKS

    assert tuple(c.value for c in INVARIANT_CHECKS) == RECONCILIATION_CHECKS


def test_since_must_be_timezone_aware_and_stale_not_negative() -> None:
    use_case = CheckReconciliation(Opener(FakeQueries()), FixedClock())
    with pytest.raises(ValueError, match="since"):
        use_case(since=datetime(2026, 12, 1))
    with pytest.raises(ValueError, match="stale"):
        use_case(since=SINCE, stale=-timedelta(microseconds=1))
