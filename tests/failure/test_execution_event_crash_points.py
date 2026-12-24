"""Execution worker crash points on the event path, against real Redpanda, PostgreSQL and the
merchant simulator process (task M6-05; ADR-143; DATA_MODEL §20.8; FAILURE_MATRIX F-19 (M6
part), F-106).

A crash is a ``BaseException`` raised at the crash point, which no code under test catches,
followed by dropping the broker client without a commit; a new consumer in the same group then
receives whatever the broker still holds as uncommitted (as in ``test_consumer_crash_points``).
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.consume_event import MessageSource, ReceivedMessage
from agentpay.application.dispatch_executions import DispatchOutcome
from agentpay.infrastructure.broker.consumer import BrokerConsumer
from tests.integration.broker_support import RedpandaInstance, start_redpanda
from tests.integration.consumer_support import (
    committed_offsets,
    new_consumer_name,
    produce_envelope,
)
from tests.integration.simulator_support import RunningSimulator
from tests.integration.test_execution_events import (
    EXECUTIONS,
    EventRig,
    build_rig,
    engine,
    inbox_rows,
    purchase,
    requested_for,
    simulator,
    step_until,
)
from tests.integration.test_execution_worker import (
    LEASE,
    Purchase,
    assert_m5_reconciled,
    simulator_record,
)

pytestmark = pytest.mark.integration

__all__ = ["engine", "purchase", "simulator"]


class SimulatedCrash(BaseException):
    """The process dies here."""


class CrashOnCommit:
    """The broker side, dying at the offset commit (after the inbox transaction committed)."""

    def __init__(self, inner: BrokerConsumer) -> None:
        self._inner = inner

    def poll(self, timeout_seconds: float) -> ReceivedMessage | None:
        return self._inner.poll(timeout_seconds)

    def commit(self, message: ReceivedMessage) -> None:
        raise SimulatedCrash


def _crash_on_commit(inner: BrokerConsumer) -> MessageSource:
    return CrashOnCommit(inner)


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        yield instance


def test_crash_after_event_claim_recovers_by_lease(
    engine: sa.Engine,
    purchase: Purchase,
    simulator: RunningSimulator,
    redpanda: RedpandaInstance,
    migrator: psycopg.Connection,
) -> None:
    """F-106: the inbox row and the lease commit, then the worker dies before the offset commit
    (so before the simulator call). The redelivery is a duplicate that claims nothing; after the
    lease expires the poll re-dispatches the same execution, marked uncertain, once."""
    name = new_consumer_name(redpanda)
    dying = build_rig(engine, purchase, simulator, name)
    events = dying.open_events(redpanda, engine, source=_crash_on_commit)
    committed_before = committed_offsets(redpanda, name, EXECUTIONS)
    envelope = requested_for(purchase)
    produce_envelope(redpanda.settings(), envelope)

    with pytest.raises(SimulatedCrash):
        step_until(dying.loop(), lambda: False, "the crash")
    events.broker.close()  # no commit: the process is gone
    dying.events = None
    dying.close()

    row = purchase.execution()
    assert (row["status"], row["attempt_count"]) == ("PENDING", 1)
    assert row["lease_expires_at"] == dying.clock.now() + timedelta(seconds=LEASE)
    assert inbox_rows(migrator, name) == [envelope.event_id]
    assert simulator_record(simulator, purchase) is None  # the call never happened
    assert committed_offsets(redpanda, name, EXECUTIONS) == committed_before

    restarted = build_rig(engine, purchase, simulator, name)
    try:
        restarted.clock.current = dying.clock.now()
        restarted.open_events(redpanda, engine)
        restarted.dispatcher.poll_enabled = False
        step_until(restarted.loop(), lambda: restarted.consumed("duplicate") == 1, "redelivery")
        assert restarted.dispatcher.event_outcomes == []
        assert purchase.execution() == row
        assert sum(committed_offsets(redpanda, name, EXECUTIONS).values()) == (
            sum(committed_before.values()) + 1
        )

        restarted.clock.advance(LEASE + 1)
        restarted.dispatcher.poll_enabled = True
        step_until(
            restarted.loop(), lambda: purchase.execution()["status"] != "PENDING", "the poll"
        )
    finally:
        restarted.close()

    assert DispatchOutcome.SETTLED in restarted.dispatcher.poll_outcomes
    settled = purchase.execution()
    assert (settled["status"], settled["attempt_count"]) == ("SUCCEEDED", 2)
    assert settled["outcome_uncertain"] is True
    assert settled["last_error_code"] == "LEASE_EXPIRED"
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    record = simulator_record(simulator, purchase)
    assert record is not None
    assert (record["effect_count"], record["request_count"]) == (1, 1)
    assert inbox_rows(migrator, name) == [envelope.event_id]
    assert_m5_reconciled(engine, purchase)


def test_event_after_settlement_claims_nothing(
    engine: sa.Engine,
    purchase: Purchase,
    simulator: RunningSimulator,
    redpanda: RedpandaInstance,
    migrator: psycopg.Connection,
) -> None:
    """F-19, M6 part: the offset of ``execution.requested`` is committed right after the inbox
    transaction, before the simulator call, so a crash after TX-B leaves nothing to redeliver.
    A redelivered copy (same ``event_id``) is a duplicate; a copy the inbox has not seen claims
    0 rows. Neither calls the simulator again."""
    name = new_consumer_name(redpanda)
    committed_at_call: list[int] = []
    rig: EventRig = build_rig(
        engine,
        purchase,
        simulator,
        name,
        before_call=lambda: committed_at_call.append(
            sum(committed_offsets(redpanda, name, EXECUTIONS).values())
        ),
    )
    try:
        rig.open_events(redpanda, engine)
        rig.dispatcher.poll_enabled = False
        committed_before = sum(committed_offsets(redpanda, name, EXECUTIONS).values())
        first = requested_for(purchase)
        produce_envelope(redpanda.settings(), first)
        step_until(rig.loop(), lambda: purchase.execution()["status"] != "PENDING", "settlement")
        assert rig.dispatcher.event_outcomes == [DispatchOutcome.SETTLED]
        # The offset was already committed when the simulator was called.
        assert committed_at_call == [committed_before + 1]
        settled = purchase.execution()

        # A crash after TX-B: whatever is delivered next finds a terminal execution.
        produce_envelope(redpanda.settings(), first)
        unseen = requested_for(purchase)
        produce_envelope(redpanda.settings(), unseen)
        step_until(rig.loop(), lambda: rig.consumed("processed") == 2, "both copies")
        assert rig.consumed("duplicate") == 1
    finally:
        rig.close()

    assert rig.dispatcher.event_outcomes == [DispatchOutcome.SETTLED]
    assert committed_at_call == [committed_before + 1]
    assert purchase.execution() == settled
    assert purchase.audit_actions() == ["execution.succeeded"]
    record = simulator_record(simulator, purchase)
    assert record is not None
    assert (record["effect_count"], record["request_count"]) == (1, 1)
    assert sorted(inbox_rows(migrator, name)) == sorted([first.event_id, unseen.event_id])
    assert rig.consumed("dead_lettered") == 0
    assert_m5_reconciled(engine, purchase)
