"""``scripts/reconcile.py`` without a database (task M6-14, ADR-146): the exit-code mapping, the
argument rules and the output, which holds check names, counts and IDs and nothing else. The
command against real PostgreSQL is tests/integration/test_reconcile_command.py."""

from __future__ import annotations

import importlib.util
import io
import re
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest
import sqlalchemy as sa

from agentpay.application.check_reconciliation import (
    CheckResult,
    Finding,
    ReconciliationCheck,
    ReconciliationOutcome,
    ReconciliationReport,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_CHECK = r"(a|b|c_prime|d_prime|e|f|g)"
# The whole output grammar: a count line per check, an ID line per finding, one outcome line.
_SUBJECT = r"(agent_id|purchase_request_id|execution_id|event_id)"
LINE = re.compile(
    rf"check={_CHECK} kind=(invariant|report) count=\d+"
    rf"|check={_CHECK} tenant_id={_UUID} {_SUBJECT}={_UUID}"
    r"|outcome=(clean|discrepancies|reports_only) exit=[013]"
)


def _load_script() -> ModuleType:
    path = REPO_ROOT / "scripts" / "reconcile.py"
    spec = importlib.util.spec_from_file_location("reconcile", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("reconcile", module)
    spec.loader.exec_module(module)
    return module


reconcile = _load_script()


def _report(counts: dict[ReconciliationCheck, int] | None = None) -> ReconciliationReport:
    counts = counts or {}
    return ReconciliationReport(
        checked_at=NOW,
        results=tuple(
            CheckResult(
                check,
                tuple(Finding(uuid.uuid4(), uuid.uuid4()) for _ in range(counts.get(check, 0))),
            )
            for check in ReconciliationCheck
        ),
    )


def _execute(check: Callable[..., ReconciliationReport], *argv: str) -> tuple[int, list[str], str]:
    out, err = io.StringIO(), io.StringIO()
    code = reconcile.execute(reconcile.parse_arguments(list(argv)), check, out, err)
    return code, out.getvalue().splitlines(), err.getvalue()


def test_the_exit_codes_are_those_of_adr_146() -> None:
    assert reconcile.exit_code(ReconciliationOutcome.CLEAN) == 0
    assert reconcile.exit_code(ReconciliationOutcome.DISCREPANCIES) == 1
    assert reconcile.exit_code(ReconciliationOutcome.REPORTS_ONLY) == 3
    assert reconcile.EXIT_USAGE_OR_CONNECTION == 2
    assert {reconcile.exit_code(o) for o in ReconciliationOutcome} == {0, 1, 3}


def test_a_clean_report_prints_every_check_at_zero_and_exits_0() -> None:
    code, lines, err = _execute(lambda **_: _report())
    assert code == 0
    assert err == ""
    assert lines == [
        "check=a kind=invariant count=0",
        "check=b kind=invariant count=0",
        "check=c_prime kind=invariant count=0",
        "check=d_prime kind=invariant count=0",
        "check=e kind=invariant count=0",
        "check=f kind=report count=0",
        "check=g kind=report count=0",
        "outcome=clean exit=0",
    ]


@pytest.mark.parametrize(
    ("counts", "code"),
    [
        ({ReconciliationCheck.A: 1}, 1),
        ({ReconciliationCheck.E: 2, ReconciliationCheck.G: 1}, 1),
        ({ReconciliationCheck.F: 1}, 3),
        ({ReconciliationCheck.G: 2}, 3),
    ],
)
def test_findings_print_only_ids_under_their_check(
    counts: dict[ReconciliationCheck, int], code: int
) -> None:
    report = _report(counts)
    exit_status, lines, _ = _execute(lambda **_: report)
    assert exit_status == code
    for line in lines:
        assert LINE.fullmatch(line), line
    for result in report.results:
        name = result.check.value
        kind = "invariant" if result.is_invariant else "report"
        assert f"check={name} kind={kind} count={result.count}" in lines
        for finding in result.findings:
            matching = [line for line in lines if str(finding.subject_id) in line]
            assert len(matching) == 1
            assert matching[0].startswith(f"check={name} tenant_id={finding.tenant_id} ")
    assert lines[-1] == f"outcome={report.outcome.value} exit={code}"


def test_the_arguments_reach_the_use_case() -> None:
    seen: dict[str, object] = {}

    def check(**arguments: object) -> ReconciliationReport:
        seen.update(arguments)
        return _report()

    _execute(check, "--stale-seconds", "60", "--since", "2026-12-01T00:00:00+05:30")
    assert seen == {
        "since": datetime(2026, 11, 30, 18, 30, tzinfo=UTC),
        "stale": timedelta(seconds=60),
    }
    seen.clear()
    _execute(check)
    assert seen == {"since": datetime(1970, 1, 1, tzinfo=UTC), "stale": timedelta(seconds=300)}


@pytest.mark.parametrize(
    "argv",
    [
        ["--stale-seconds", "-1"],
        ["--stale-seconds", "1.5"],
        ["--stale-seconds", "x"],
        ["--since", "2026-12-01T00:00:00"],  # naive
        ["--since", "yesterday"],
        ["--unknown"],
    ],
)
def test_a_usage_error_exits_2(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        reconcile.parse_arguments(argv)
    assert raised.value.code == 2
    assert capsys.readouterr().out == ""


def test_a_database_error_exits_2_naming_only_its_class() -> None:
    # Not a credential: text a driver error could carry, which must not be printed.
    secret_text = "password=hunter2 host=db.internal"  # noqa: S105

    def check(**_: object) -> ReconciliationReport:
        raise sa.exc.OperationalError(secret_text, None, Exception(secret_text))

    code, lines, err = _execute(check)
    assert code == 2
    assert lines == []
    assert "OperationalError" in err
    assert "hunter2" not in err
    assert "db.internal" not in err
