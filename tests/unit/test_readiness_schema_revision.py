"""How ``/readyz`` turns the version table's rows into ready or not ready (ADR-071, §4.1).

The query itself runs against real PostgreSQL in ``tests/integration/test_readiness.py``.
"""

from __future__ import annotations

import logging

import pytest

from agentpay.infrastructure.db.schema_revision import (
    EXPECTED_SCHEMA_REVISION,
    KNOWN_SCHEMA_REVISIONS,
)
from agentpay.infrastructure.readiness import (
    SchemaRevisionBehindError,
    SchemaRevisionInvalidError,
    readiness_statement_timeout_ms,
    require_ready_schema_revision,
)

UNRECOGNISED = "readiness.schema_revision_unrecognised"


def _warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage() == UNRECOGNISED]


def test_the_expected_revision_is_ready_without_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.DEBUG):
        require_ready_schema_revision([(EXPECTED_SCHEMA_REVISION,)])

    assert _warnings(caplog) == []


@pytest.mark.parametrize("revision", KNOWN_SCHEMA_REVISIONS[:-1])
def test_an_earlier_known_revision_is_not_ready(revision: str) -> None:
    with pytest.raises(SchemaRevisionBehindError):
        require_ready_schema_revision([(revision,)])


@pytest.mark.parametrize(
    "rows",
    [[], [(EXPECTED_SCHEMA_REVISION,), (EXPECTED_SCHEMA_REVISION,)], [(None,)], [()]],
)
def test_rows_that_are_not_one_revision_are_not_ready(rows: list[tuple[object, ...]]) -> None:
    with pytest.raises(SchemaRevisionInvalidError):
        require_ready_schema_revision(rows)


def test_an_unknown_revision_is_ready_and_warns_with_the_revision(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        require_ready_schema_revision([("ffffffffffff",)])

    records = _warnings(caplog)
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING
    assert getattr(records[0], "schema_revision", None) == "ffffffffffff"
    assert getattr(records[0], "dependency", None) == "postgres"


def test_an_unknown_revision_warns_on_every_probe(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        for _ in range(3):
            require_ready_schema_revision([("ffffffffffff",)])

    assert len(_warnings(caplog)) == 3


@pytest.mark.parametrize(
    ("seconds", "milliseconds"),
    [(2.0, 2000), (0.5, 500), (0.0001, 1), (1.2345, 1235)],
)
def test_the_statement_timeout_is_the_readiness_timeout_and_never_zero(
    seconds: float, milliseconds: int
) -> None:
    # 0 would disable statement_timeout in PostgreSQL, so the smallest value is 1 ms.
    assert readiness_statement_timeout_ms(seconds) == milliseconds
