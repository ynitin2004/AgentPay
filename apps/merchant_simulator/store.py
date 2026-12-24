"""The simulator's repository: execution records and merchant scenarios (DATA_MODEL §19.14).

One transaction per call. Lock order is the execution record, then the merchant's scenario;
the admin routes lock only the scenario row. Concurrent first calls with one ``execution_id``
serialise on the record (the primary key makes the second ``INSERT`` wait, then the row lock
orders the rest), so there is one record and at most one effect (SM-1, F-89).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

import psycopg

from apps.merchant_simulator.schema import Database

DECLINE_CODE = "SIMULATED_DECLINE"
DEFAULT_TIMEOUT_DELAY_MS = 30_000


class ScenarioOutcome(StrEnum):
    SUCCESS = "SUCCESS"
    TRANSIENT = "TRANSIENT"
    PERMANENT = "PERMANENT"
    TIMEOUT = "TIMEOUT"


class Outcome(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    DECLINED = "DECLINED"


@dataclass(frozen=True)
class Binding:
    merchant_id: str
    amount_minor: int
    currency: str


@dataclass(frozen=True)
class ExecutionRecord:
    execution_id: uuid.UUID
    binding: Binding
    outcome: Outcome | None
    simulator_reference: str | None
    decline_code: str | None
    effect_count: int
    request_count: int
    first_seen_at: datetime
    recorded_at: datetime | None


@dataclass(frozen=True)
class Scenario:
    merchant_id: str
    outcome: ScenarioOutcome
    remaining_calls: int | None
    delay_ms: int | None
    updated_at: datetime


@dataclass(frozen=True)
class Answered:
    """The record has a definitive outcome. ``delay_ms`` is set only for the call that stored
    it under a ``TIMEOUT`` scenario: that reply is held back after the commit."""

    record: ExecutionRecord
    replayed: bool
    delay_ms: int | None = None


@dataclass(frozen=True)
class Unavailable:
    """A ``TRANSIENT`` answer: no outcome was stored."""

    record: ExecutionRecord


@dataclass(frozen=True)
class BindingMismatch:
    """The ``execution_id`` is known with another merchant, amount or currency."""


CallResult = Answered | Unavailable | BindingMismatch

_RECORD_COLUMNS = (
    "execution_id, merchant_id, amount_minor, currency, outcome, simulator_reference,"
    " decline_code, effect_count, request_count, first_seen_at, recorded_at"
)
_SCENARIO_COLUMNS = "merchant_id, outcome, remaining_calls, delay_ms, updated_at"


def _record(row: tuple[Any, ...]) -> ExecutionRecord:
    return ExecutionRecord(
        execution_id=row[0],
        binding=Binding(merchant_id=row[1], amount_minor=int(row[2]), currency=row[3]),
        outcome=None if row[4] is None else Outcome(row[4]),
        simulator_reference=row[5],
        decline_code=row[6],
        effect_count=int(row[7]),
        request_count=int(row[8]),
        first_seen_at=row[9],
        recorded_at=row[10],
    )


def _scenario(row: tuple[Any, ...]) -> Scenario:
    return Scenario(
        merchant_id=row[0],
        outcome=ScenarioOutcome(row[1]),
        remaining_calls=None if row[2] is None else int(row[2]),
        delay_ms=None if row[3] is None else int(row[3]),
        updated_at=row[4],
    )


class Store:
    def __init__(self, database: Database) -> None:
        self._database = database

    def record_call(self, execution_id: uuid.UUID, binding: Binding) -> CallResult:
        """The ``POST /v1/executions`` transaction (DATA_MODEL §19.14 steps 1-5)."""
        with self._database.connect() as connection:
            inserted = connection.execute(
                "INSERT INTO simulator.executions (execution_id, merchant_id, amount_minor,"
                " currency, outcome, simulator_reference, decline_code, effect_count,"
                " request_count, first_seen_at, recorded_at)"
                " VALUES (%s, %s, %s, %s, NULL, NULL, NULL, 0, 1, now(), NULL)"
                " ON CONFLICT (execution_id) DO NOTHING RETURNING execution_id",
                (execution_id, binding.merchant_id, binding.amount_minor, binding.currency),
            ).fetchone()
            first_call = inserted is not None
            row = connection.execute(
                f"SELECT {_RECORD_COLUMNS} FROM simulator.executions"  # noqa: S608 -- constant columns  # nosec B608
                " WHERE execution_id = %s FOR UPDATE",
                (execution_id,),
            ).fetchone()
            if row is None:  # pragma: no cover - the row was just inserted or already existed
                raise RuntimeError("execution record vanished inside its own transaction")
            record = _record(row)
            if record.binding != binding:
                connection.rollback()
                return BindingMismatch()
            if not first_call:
                row = connection.execute(
                    "UPDATE simulator.executions SET request_count = request_count + 1"  # noqa: S608 -- constant columns  # nosec B608
                    f" WHERE execution_id = %s RETURNING {_RECORD_COLUMNS}",
                    (execution_id,),
                ).fetchone()
                assert row is not None  # noqa: S101 -- locked above, cannot disappear  # nosec B101
                record = _record(row)
            if record.outcome is not None:
                return Answered(record=record, replayed=True)
            return self._apply_scenario(connection, record)

    def _apply_scenario(
        self, connection: psycopg.Connection[tuple[Any, ...]], record: ExecutionRecord
    ) -> CallResult:
        merchant_id = record.binding.merchant_id
        row = connection.execute(
            f"SELECT {_SCENARIO_COLUMNS} FROM simulator.scenarios"  # noqa: S608 -- constant columns  # nosec B608
            " WHERE merchant_id = %s FOR UPDATE",
            (merchant_id,),
        ).fetchone()
        scenario = None if row is None else _scenario(row)
        if scenario is not None and scenario.remaining_calls is not None:
            if scenario.remaining_calls <= 1:
                connection.execute(
                    "DELETE FROM simulator.scenarios WHERE merchant_id = %s", (merchant_id,)
                )
            else:
                connection.execute(
                    "UPDATE simulator.scenarios SET remaining_calls = remaining_calls - 1"
                    " WHERE merchant_id = %s",
                    (merchant_id,),
                )
        decided = ScenarioOutcome.SUCCESS if scenario is None else scenario.outcome

        if decided is ScenarioOutcome.TRANSIENT:
            return Unavailable(record=record)
        if decided is ScenarioOutcome.PERMANENT:
            outcome, reference, decline = Outcome.DECLINED, None, DECLINE_CODE
        else:
            outcome, reference, decline = Outcome.SUCCEEDED, f"sim_{uuid.uuid4()}", None
        row = connection.execute(
            "UPDATE simulator.executions SET outcome = %s, simulator_reference = %s,"  # noqa: S608 -- constant columns  # nosec B608
            " decline_code = %s, effect_count = %s, recorded_at = now()"
            f" WHERE execution_id = %s RETURNING {_RECORD_COLUMNS}",
            (
                outcome.value,
                reference,
                decline,
                1 if outcome is Outcome.SUCCEEDED else 0,
                record.execution_id,
            ),
        ).fetchone()
        assert row is not None  # noqa: S101 -- locked by record_call  # nosec B101
        delay = None
        if decided is ScenarioOutcome.TIMEOUT:
            assert scenario is not None  # noqa: S101 -- TIMEOUT only comes from a stored row  # nosec B101
            delay = scenario.delay_ms
        return Answered(record=_record(row), replayed=False, delay_ms=delay)

    def get_execution(self, execution_id: uuid.UUID) -> ExecutionRecord | None:
        with self._database.connect() as connection:
            row = connection.execute(
                f"SELECT {_RECORD_COLUMNS} FROM simulator.executions"  # noqa: S608 -- constant columns  # nosec B608
                " WHERE execution_id = %s",
                (execution_id,),
            ).fetchone()
        return None if row is None else _record(row)

    def put_scenario(
        self,
        merchant_id: str,
        outcome: ScenarioOutcome,
        remaining_calls: int | None,
        delay_ms: int | None,
    ) -> Scenario:
        with self._database.connect() as connection:
            row = connection.execute(
                "INSERT INTO simulator.scenarios (merchant_id, outcome, remaining_calls,"  # noqa: S608 -- constant columns  # nosec B608
                " delay_ms, updated_at) VALUES (%s, %s, %s, %s, now())"
                " ON CONFLICT (merchant_id) DO UPDATE SET outcome = EXCLUDED.outcome,"
                " remaining_calls = EXCLUDED.remaining_calls, delay_ms = EXCLUDED.delay_ms,"
                f" updated_at = EXCLUDED.updated_at RETURNING {_SCENARIO_COLUMNS}",
                (merchant_id, outcome.value, remaining_calls, delay_ms),
            ).fetchone()
        assert row is not None  # noqa: S101 -- INSERT ... RETURNING always returns the row  # nosec B101
        return _scenario(row)

    def list_scenarios(self) -> list[Scenario]:
        with self._database.connect() as connection:
            rows = connection.execute(
                f"SELECT {_SCENARIO_COLUMNS} FROM simulator.scenarios"  # noqa: S608 -- constant columns  # nosec B608
                " ORDER BY merchant_id"
            ).fetchall()
        return [_scenario(row) for row in rows]

    def delete_scenario(self, merchant_id: str) -> None:
        with self._database.connect() as connection:
            connection.execute(
                "DELETE FROM simulator.scenarios WHERE merchant_id = %s", (merchant_id,)
            )
