"""Run the reconciliation checks once (task M6-14, ADR-146, DATA_MODEL §20.11).

The five invariant checks (a), (b), (c'), (d'), (e) and the two reports (f) executions needing
attention and (g) undelivered outbox events, all read through one ``ReconciliationQueries``
session, so the adapter can give them one read-only snapshot. The result is classified for the
operator command's exit status and gives the per-check counts that the janitor exports as
``agentpay_reconciliation_discrepancies{check}``.

Nothing here corrects anything: a finding is a bug to investigate (§17.9). A finding carries
only the tenant and one row ID, so no caller can print a row's contents by accident.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final, Protocol

from agentpay.application.ports import Clock


class ReconciliationCheck(StrEnum):
    """The checks in the order they run and print. The values are the gauge's labels."""

    A = "a"
    B = "b"
    C_PRIME = "c_prime"
    D_PRIME = "d_prime"
    E = "e"
    F = "f"
    G = "g"


INVARIANT_CHECKS: Final = (
    ReconciliationCheck.A,
    ReconciliationCheck.B,
    ReconciliationCheck.C_PRIME,
    ReconciliationCheck.D_PRIME,
    ReconciliationCheck.E,
)
"""Empty is the pass; any row is a discrepancy (exit 1, gauge > 0)."""

REPORT_CHECKS: Final = (ReconciliationCheck.F, ReconciliationCheck.G)
"""Operational reports: normally empty, non-empty while a dependency is down (exit 3)."""

SUBJECT: Final[Mapping[ReconciliationCheck, str]] = {
    # A bucket has no ID in query (a); its agent identifies it within the tenant.
    ReconciliationCheck.A: "agent_id",
    ReconciliationCheck.B: "purchase_request_id",
    ReconciliationCheck.C_PRIME: "purchase_request_id",
    ReconciliationCheck.D_PRIME: "purchase_request_id",
    ReconciliationCheck.E: "purchase_request_id",
    ReconciliationCheck.F: "execution_id",
    ReconciliationCheck.G: "event_id",
}
"""What ``Finding.subject_id`` names for each check."""

DEFAULT_STALE: Final = timedelta(seconds=300)
"""ADR-146 ``--stale-seconds`` default, for (f) overdue ``PENDING`` executions and (g)."""


@dataclass(frozen=True, slots=True)
class Finding:
    """One row a check reported: its tenant and the ID named by ``SUBJECT[check]``."""

    tenant_id: uuid.UUID
    subject_id: uuid.UUID


class ReconciliationQueries(Protocol):
    """The seven queries over one read-only session (``infrastructure/db/reconciliation.py``)."""

    def bucket_discrepancies(self) -> Sequence[Finding]: ...

    def decision_discrepancies(self, *, since: datetime) -> Sequence[Finding]: ...

    def request_reservation_discrepancies(self, *, now: datetime) -> Sequence[Finding]: ...

    def approval_discrepancies(self) -> Sequence[Finding]: ...

    def execution_discrepancies(self) -> Sequence[Finding]: ...

    def executions_needing_attention(
        self, *, now: datetime, stale: timedelta
    ) -> Sequence[Finding]: ...

    def undelivered_events(self, *, now: datetime, stale: timedelta) -> Sequence[Finding]: ...


class ReconciliationOutcome(StrEnum):
    CLEAN = "clean"
    DISCREPANCIES = "discrepancies"
    """At least one invariant row, whatever the reports say."""
    REPORTS_ONLY = "reports_only"
    """No invariant row; at least one report row."""


@dataclass(frozen=True, slots=True)
class CheckResult:
    check: ReconciliationCheck
    findings: tuple[Finding, ...]

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def is_invariant(self) -> bool:
        return self.check in INVARIANT_CHECKS


@dataclass(frozen=True, slots=True)
class ReconciliationReport:
    checked_at: datetime
    results: tuple[CheckResult, ...]
    """One per check, in ``ReconciliationCheck`` order."""

    def count(self, check: ReconciliationCheck) -> int:
        return next(r.count for r in self.results if r.check is check)

    def counts(self) -> dict[str, int]:
        return {r.check.value: r.count for r in self.results}

    def invariant_counts(self) -> dict[str, int]:
        """The gauge's values: exactly the five invariant labels (ADR-146)."""
        return {r.check.value: r.count for r in self.results if r.is_invariant}

    @property
    def outcome(self) -> ReconciliationOutcome:
        if any(r.count for r in self.results if r.is_invariant):
            return ReconciliationOutcome.DISCREPANCIES
        if any(r.count for r in self.results):
            return ReconciliationOutcome.REPORTS_ONLY
        return ReconciliationOutcome.CLEAN


class CheckReconciliation:
    """``open_queries`` opens one read-only session; every check runs in it, then it closes."""

    def __init__(
        self,
        open_queries: Callable[[], AbstractContextManager[ReconciliationQueries]],
        clock: Clock,
    ) -> None:
        self._open_queries = open_queries
        self._clock = clock

    def __call__(
        self, *, since: datetime, stale: timedelta = DEFAULT_STALE
    ) -> ReconciliationReport:
        """``since`` is query (b)'s cutoff (§17.9): purchases created before it are not
        required to have a reservation. ``stale`` bounds (f) and (g)."""
        if since.tzinfo is None or since.utcoffset() is None:
            raise ValueError("since must be timezone-aware")
        if stale < timedelta(0):
            raise ValueError("stale must not be negative")
        now = self._clock.now()
        with self._open_queries() as queries:
            found: dict[ReconciliationCheck, Sequence[Finding]] = {
                ReconciliationCheck.A: queries.bucket_discrepancies(),
                ReconciliationCheck.B: queries.decision_discrepancies(since=since),
                ReconciliationCheck.C_PRIME: queries.request_reservation_discrepancies(now=now),
                ReconciliationCheck.D_PRIME: queries.approval_discrepancies(),
                ReconciliationCheck.E: queries.execution_discrepancies(),
                ReconciliationCheck.F: queries.executions_needing_attention(now=now, stale=stale),
                ReconciliationCheck.G: queries.undelivered_events(now=now, stale=stale),
            }
        return ReconciliationReport(
            checked_at=now,
            results=tuple(CheckResult(check, tuple(found[check])) for check in ReconciliationCheck),
        )
