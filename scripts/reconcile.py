"""Reconciliation command: run the M6 checks once and exit with their verdict (ADR-146).

    uv run python scripts/reconcile.py [--stale-seconds N] [--since INSTANT]

Runs the invariant checks (a), (b), (c'), (d'), (e) and the reports (f) executions needing
attention and (g) outbox events undelivered for more than ``--stale-seconds`` (default 300; it
also bounds how overdue a ``PENDING`` execution must be for (f)), through the
``CheckReconciliation`` use case (DATA_MODEL §20.11). ``--since`` is query (b)'s cutoff, an
ISO 8601 instant with an offset: a non-``DENY`` purchase created before it is not required to
have a reservation (§17.9). The default, the Unix epoch, requires one of every purchase; a
database holding purchases from before M3 passes the M3 deployment instant.

Read-only: connects as ``agentpay_app`` with the ``AGENTPAY_POSTGRES_*`` settings and runs every
check in one ``REPEATABLE READ READ ONLY`` transaction, which it rolls back. It takes no lock.

Output, on stdout: one ``check=<name> kind=<invariant|report> count=<n>`` line per check, one
``check=<name> tenant_id=<uuid> <id name>=<uuid>`` line per row found, and a last
``outcome=<outcome> exit=<status>`` line. Nothing but check names, counts and IDs: no amount,
merchant, payload, error text or setting value is ever printed.

Exit status: 0 every check empty; 1 any invariant row; 3 report rows only; 2 a usage error, an
invalid setting, or a database error (named by its class only, on stderr).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Final, TextIO

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from agentpay.application.check_reconciliation import (
    DEFAULT_STALE,
    SUBJECT,
    CheckReconciliation,
    ReconciliationOutcome,
    ReconciliationReport,
)
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reconciliation import read_only_reconciliation
from agentpay.infrastructure.settings import MissingDatabaseCredentialError, Settings

PROGRAM = "reconcile"

EXIT_USAGE_OR_CONNECTION: Final = 2
_EXIT_CODES: Final = {
    ReconciliationOutcome.CLEAN: 0,
    ReconciliationOutcome.DISCREPANCIES: 1,
    ReconciliationOutcome.REPORTS_ONLY: 3,
}
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


def exit_code(outcome: ReconciliationOutcome) -> int:
    """ADR-146: 0 clean, 1 any invariant row, 3 report rows only."""
    return _EXIT_CODES[outcome]


def _stale_seconds(text: str) -> int:
    try:
        value = int(text, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("--stale-seconds must be a whole number") from None
    if value < 0:
        raise argparse.ArgumentTypeError("--stale-seconds must not be negative")
    return value


def _instant(text: str) -> datetime:
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError("--since must be an ISO 8601 instant") from None
    if value.tzinfo is None or value.utcoffset() is None:
        raise argparse.ArgumentTypeError("--since must carry a UTC offset")
    return value.astimezone(UTC)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROGRAM, description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--stale-seconds",
        type=_stale_seconds,
        default=int(DEFAULT_STALE.total_seconds()),
        help="age after which an unpublished event (g) or a due PENDING execution (f) is"
        " reported (default 300)",
    )
    parser.add_argument(
        "--since",
        type=_instant,
        default=_EPOCH,
        help="query (b) cutoff: the M3 deployment instant (default the Unix epoch)",
    )
    return parser


def parse_arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    """Exits 2 on a usage error (argparse)."""
    return _parser().parse_args(argv)


def render(report: ReconciliationReport) -> list[str]:
    lines: list[str] = []
    for result in report.results:
        kind = "invariant" if result.is_invariant else "report"
        lines.append(f"check={result.check.value} kind={kind} count={result.count}")
        subject = SUBJECT[result.check]
        lines.extend(
            f"check={result.check.value} tenant_id={finding.tenant_id}"
            f" {subject}={finding.subject_id}"
            for finding in result.findings
        )
    lines.append(f"outcome={report.outcome.value} exit={exit_code(report.outcome)}")
    return lines


def _fail(err: TextIO, message: str) -> int:
    print(f"{PROGRAM}: {message}", file=err)
    return EXIT_USAGE_OR_CONNECTION


def execute(
    arguments: argparse.Namespace,
    check: Callable[..., ReconciliationReport],
    out: TextIO,
    err: TextIO,
) -> int:
    """Run the checks and print the report; a database error prints nothing on stdout."""
    try:
        report = check(since=arguments.since, stale=timedelta(seconds=arguments.stale_seconds))
    except SQLAlchemyError as error:
        # The class only: the message can hold the server's text and connection details.
        return _fail(err, f"database error ({type(error).__name__})")
    for line in render(report):
        print(line, file=out)
    return exit_code(report.outcome)


def main(
    argv: Sequence[str] | None = None, out: TextIO | None = None, err: TextIO | None = None
) -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    arguments = parse_arguments(argv)
    try:
        settings = Settings()
    except ValidationError as error:
        # Name the settings only: pydantic's message would repeat the rejected values.
        names = sorted({str(detail["loc"][0]) for detail in error.errors() if detail["loc"]})
        return _fail(err, f"invalid AGENTPAY_ settings: {', '.join(names)}")
    try:
        engine = create_app_engine(settings)
    except MissingDatabaseCredentialError as error:
        return _fail(err, f"refusing to start: {error}")
    try:
        use_case = CheckReconciliation(lambda: read_only_reconciliation(engine), SystemClock())
        return execute(arguments, use_case, out, err)
    finally:
        engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
