"""M6-02c: outbox persistence and the two §20.9 execution repository methods, against a real
PostgreSQL as ``agentpay_app`` (DATA_MODEL §20.3, §20.5, §20.9; ADR-138, ADR-140, ADR-144).

``record_event`` inside a unit of work commits exactly one row (``attempt_count = 0``,
``next_attempt_at = created_at``, the builder's payload) and rolls back with its transaction, on
every Unit of Work implementation (plain, observed, the janitor's store and the execution
worker's store). ``forbid_outbox_rewrite`` refuses a rewrite or delete of the unpublished row.
``get_for_operator`` reads by primary key in any tenant; ``resolve_reconciliation`` moves only a
``RECONCILIATION_REQUIRED`` row (``None``, 0 rows, otherwise).

The session database is shared and other modules reconcile across tenants (§17.9, §19.13), so
every committed seed is a consistent M5 state: an ``EXECUTING`` purchase with its ``CLAIMED``
grant, ``HELD`` reservation and counted bucket, its execution ``RECONCILIATION_REQUIRED`` (or
``PENDING`` and parked out of every dispatcher's reach). Resolutions are asserted inside their
unit of work and rolled back: settling the request, grant and hold beside them is M6-00b's use
case, and a resolved execution alone would be a discrepancy for every later reconciliation.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from prometheus_client import CollectorRegistry
from psycopg.types.json import Jsonb
from sqlalchemy.exc import IntegrityError

from agentpay.application.outbox import record_event
from agentpay.application.repositories import ExecutionRow, OutboxEventRow
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.domain.execution import AttemptErrorCode, ExecutionStatus, FailureCode
from agentpay.events import payloads
from agentpay.events.catalogue import AggregateType, EventType, Topic
from agentpay.events.payloads import EventDraft
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore
from agentpay.infrastructure.db.observed_unit_of_work import (
    ObservedSqlUnitOfWork,
    business_metric_catalogue,
)
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.observability.metrics import BusinessMetrics

from .conftest import PostgresInstance
from .test_execution_worker import AMOUNT, Purchase
from .test_m4_schema import _rejected

pytestmark = pytest.mark.integration

CORRELATION = "corr-outbox-repository"
SIM_REFERENCE = "sim_01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a40"
RECONCILED_ERROR = AttemptErrorCode.TIMEOUT
# Purchase claims its grant 10 s after it is created; the execution row starts there.
CLAIM_OFFSET = timedelta(seconds=10)
STUCK_OFFSET = timedelta(seconds=20)

UnitOfWorkOpener = Callable[[sa.Engine], AbstractContextManager[UnitOfWork]]


def _plain(engine: sa.Engine) -> AbstractContextManager[UnitOfWork]:
    return SqlUnitOfWork(engine)


def _observed(engine: sa.Engine) -> AbstractContextManager[UnitOfWork]:
    metrics = BusinessMetrics(CollectorRegistry(), business_metric_catalogue())
    return ObservedSqlUnitOfWork(engine, metrics, name_worker_spans=True)


def _janitor_store(engine: sa.Engine) -> AbstractContextManager[UnitOfWork]:
    return SqlPurchaseRequestExpiryStore(engine).transaction()


def _dispatch_store(engine: sa.Engine) -> AbstractContextManager[UnitOfWork]:
    return SqlExecutionDispatchStore(engine).transaction()


OPENERS: dict[str, UnitOfWorkOpener] = {
    "sql_unit_of_work": _plain,
    "observed_unit_of_work": _observed,
    "janitor_store": _janitor_store,
    "dispatch_store": _dispatch_store,
}


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


def _created() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _parked(migrator: psycopg.Connection) -> Purchase:
    """A committed ``PENDING`` execution no dispatcher of another module will reach for a
    century (the trigger allows moving the due time of a ``PENDING`` row)."""
    purchase = Purchase(migrator, _created())
    with migrator.transaction():
        migrator.execute(
            "UPDATE agentpay.execution_attempts SET next_attempt_at = now() + interval '100 years'"
            " WHERE id = %s",
            (purchase.execution_id,),
        )
    return purchase


def _stuck(migrator: psycopg.Connection) -> Purchase:
    """A committed ``RECONCILIATION_REQUIRED`` execution, dispatched once (as TX-B leaves it on
    an ambiguous answer at the bound): request ``EXECUTING``, grant ``CLAIMED``, hold ``HELD``."""
    purchase = Purchase(migrator, _created())
    with migrator.transaction():
        moved = migrator.execute(
            "UPDATE agentpay.execution_attempts SET attempt_count = 1,"
            " status = 'RECONCILIATION_REQUIRED', outcome_uncertain = true,"
            " last_error_code = %s, next_attempt_at = %s, updated_at = %s WHERE id = %s",
            (
                RECONCILED_ERROR.value,
                purchase.created + STUCK_OFFSET,
                purchase.created + STUCK_OFFSET,
                purchase.execution_id,
            ),
        ).rowcount
    assert moved == 1
    return purchase


@pytest.fixture
def stuck(migrator: psycopg.Connection) -> Purchase:
    return _stuck(migrator)


def _draft(purchase: Purchase) -> EventDraft:
    return payloads.execution_failed(
        tenant_id=purchase.tenant_id,
        purchase_request_id=purchase.request_id,
        agent_id=purchase.agent_id,
        execution_id=purchase.execution_id,
        grant_id=purchase.grant_id,
        attempt_count=1,
        failure_code=FailureCode.MERCHANT_DECLINED,
        reservation_id=purchase.reservation_id,
        settled_by="operator",
    )


def _audit(purchase: Purchase) -> AuditRecord:
    return AuditRecord(
        id=uuid.uuid4(),
        tenant_id=purchase.tenant_id,
        created_at=purchase.created,
        actor=Actor.system(),
        action=AuditAction.EXECUTION_RECONCILIATION_REQUIRED,
        resource_type=ResourceType.PURCHASE_REQUEST,
        resource_id=purchase.request_id,
        correlation_id=CORRELATION,
        metadata={},
    )


_OUTBOX_COLUMNS = ("event_id", "tenant_id", "aggregate_type", "aggregate_id", "event_type",
                   "schema_version", "topic", "correlation_id", "trace_context", "payload",
                   "created_at", "next_attempt_at", "attempt_count", "last_error_code",
                   "published_at")  # fmt: skip


def _stored(app: psycopg.Connection, event_id: uuid.UUID) -> dict[str, Any] | None:
    row = app.execute(
        # Only module constants are interpolated.
        f"SELECT {', '.join(_OUTBOX_COLUMNS)} FROM agentpay.outbox_events"  # noqa: S608
        " WHERE event_id = %s",
        (event_id,),
    ).fetchone()
    app.commit()
    return None if row is None else dict(zip(_OUTBOX_COLUMNS, row, strict=True))


def _audit_count(app: psycopg.Connection, audit_id: uuid.UUID) -> int:
    count = app.execute(
        "SELECT count(*) FROM agentpay.audit_events WHERE id = %s", (audit_id,)
    ).fetchone()
    app.commit()
    assert count is not None
    return int(count[0])


# ---- record_event commits and rolls back with its transaction (OB-1) -------------------------


@pytest.mark.parametrize("opener", OPENERS.values(), ids=OPENERS.keys())
def test_record_event_commits_one_unpublished_row_with_its_transaction(
    engine: sa.Engine, app: psycopg.Connection, stuck: Purchase, opener: UnitOfWorkOpener
) -> None:
    draft = _draft(stuck)
    event_id = uuid.uuid4()
    audit = _audit(stuck)
    now = stuck.created + timedelta(minutes=1)
    with opener(engine) as uow:
        uow.audit_events.add(audit)
        row = record_event(uow, draft, event_id=event_id, now=now, correlation_id=CORRELATION)
        uow.commit()

    stored = _stored(app, event_id)
    assert stored == {
        "event_id": event_id,
        "tenant_id": stuck.tenant_id,
        "aggregate_type": "purchase_request",
        "aggregate_id": stuck.request_id,
        "event_type": "execution.failed",
        "schema_version": 1,
        "topic": "agentpay.executions.v1",
        "correlation_id": CORRELATION,
        "trace_context": None,
        "payload": dict(draft.payload),
        "created_at": now,
        "next_attempt_at": now,
        "attempt_count": 0,
        "last_error_code": None,
        "published_at": None,
    }
    assert row.created_at == stored["created_at"] == stored["next_attempt_at"]
    assert _audit_count(app, audit.id) == 1


@pytest.mark.parametrize("opener", OPENERS.values(), ids=OPENERS.keys())
def test_record_event_rolls_back_with_its_transaction(
    engine: sa.Engine, app: psycopg.Connection, stuck: Purchase, opener: UnitOfWorkOpener
) -> None:
    now = stuck.created + timedelta(minutes=1)
    left = uuid.uuid4()
    with opener(engine) as uow:
        record_event(uow, _draft(stuck), event_id=left, now=now, correlation_id=CORRELATION)
        # leaving without commit() rolls back

    failed = uuid.uuid4()
    audit = _audit(stuck)
    with pytest.raises(RuntimeError), opener(engine) as uow:
        uow.audit_events.add(audit)
        record_event(uow, _draft(stuck), event_id=failed, now=now, correlation_id=CORRELATION)
        raise RuntimeError("the use case failed after its outbox insert")

    assert _stored(app, left) is None
    assert _stored(app, failed) is None
    assert _audit_count(app, audit.id) == 0


def test_a_refused_outbox_insert_rolls_back_the_whole_transaction(
    engine: sa.Engine, app: psycopg.Connection, stuck: Purchase
) -> None:
    # F-97: the insert itself fails (here: a payload the CHECK refuses, written past
    # record_event's checks); the audit row of the same transaction is gone too.
    audit = _audit(stuck)
    event_id = uuid.uuid4()
    with pytest.raises(IntegrityError) as caught, SqlUnitOfWork(engine) as uow:
        uow.audit_events.add(audit)
        uow.outbox_events.add(
            OutboxEventRow(
                event_id=event_id,
                tenant_id=stuck.tenant_id,
                aggregate_type=AggregateType.PURCHASE_REQUEST,
                aggregate_id=stuck.request_id,
                event_type=EventType.EXECUTION_FAILED,
                schema_version=1,
                topic=Topic.EXECUTIONS,
                correlation_id=CORRELATION,
                trace_context=None,
                payload={"note": "grt_" + "x" * 40},
                created_at=stuck.created,
                next_attempt_at=stuck.created,
                attempt_count=0,
            )
        )
        uow.commit()
    assert caught.value.orig.diag.constraint_name == "outbox_events_payload_valid"
    assert _stored(app, event_id) is None
    assert _audit_count(app, audit.id) == 0


def test_a_row_not_born_unclaimed_is_refused_by_the_trigger(
    engine: sa.Engine, app: psycopg.Connection, stuck: Purchase
) -> None:
    event_id = uuid.uuid4()
    now = stuck.created + timedelta(minutes=1)
    with pytest.raises(IntegrityError) as caught, SqlUnitOfWork(engine) as uow:
        row = record_event(
            uow, _draft(stuck), event_id=uuid.uuid4(), now=now, correlation_id=CORRELATION
        )
        uow.outbox_events.add(
            replace(row, event_id=event_id, next_attempt_at=now + timedelta(seconds=1))
        )
    assert caught.value.orig.diag.constraint_name == "outbox_events_created_unpublished"
    assert _stored(app, event_id) is None


def test_the_trigger_refuses_rewriting_or_deleting_an_unpublished_recorded_event(
    engine: sa.Engine,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
    stuck: Purchase,
) -> None:
    event_id = uuid.uuid4()
    draft = _draft(stuck)
    with SqlUnitOfWork(engine) as uow:
        record_event(uow, draft, event_id=event_id, now=stuck.created, correlation_id=CORRELATION)
        uow.commit()

    # The app role may DELETE and may UPDATE only the delivery columns (§20.10), so the trigger
    # is what refuses it here; the content columns are refused to it by privilege, so the
    # content rewrite is tried as the table owner, whom the trigger binds too.
    for connection, assignment, params in (
        (app, "attempt_count = attempt_count + 2", ()),
        (migrator, "payload = %s", (Jsonb({"agent_id": str(stuck.agent_id)}),)),
        (migrator, "correlation_id = 'corr-rewritten'", ()),
        (migrator, "trace_context = '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01'",
         ()),
        (migrator, "created_at = created_at + interval '1 second'", ()),
    ):  # fmt: skip
        # Only test-authored literals are interpolated; values travel as parameters.
        statement = f"UPDATE agentpay.outbox_events SET {assignment} WHERE event_id = %s"  # noqa: S608
        _rejected(connection, statement, (*params, event_id), "outbox_events_content_immutable")
    for connection in (app, migrator):
        _rejected(connection, "DELETE FROM agentpay.outbox_events WHERE event_id = %s",
                  (event_id,), "outbox_events_unpublished_kept")  # fmt: skip
    stored = _stored(app, event_id)
    assert stored is not None
    assert stored["payload"] == dict(draft.payload)
    assert stored["correlation_id"] == CORRELATION
    assert stored["attempt_count"] == 0
    assert stored["published_at"] is None


# ---- ExecutionAttemptRepository.get_for_operator (§20.9 step 1) -----------------------------


def _assert_binding(row: ExecutionRow | None, purchase: Purchase) -> None:
    assert row is not None
    assert row.id == purchase.execution_id
    assert row.tenant_id == purchase.tenant_id
    assert row.agent_id == purchase.agent_id
    assert row.purchase_request_id == purchase.request_id
    assert row.grant_id == purchase.grant_id
    assert (row.merchant_id, row.amount_minor, row.currency) == (
        purchase.merchant_id,
        AMOUNT,
        "INR",
    )


def test_get_for_operator_reads_by_primary_key_in_any_tenant(
    engine: sa.Engine, migrator: psycopg.Connection, stuck: Purchase
) -> None:
    # A second tenant's execution, so the read is shown not to need (or use) a tenant.
    other = _stuck(migrator)
    assert other.tenant_id != stuck.tenant_id
    with SqlUnitOfWork(engine) as uow:
        for purchase in (stuck, other):
            row = uow.execution_attempts.get_for_operator(purchase.execution_id)
            _assert_binding(row, purchase)
            assert row is not None
            assert row.status is ExecutionStatus.RECONCILIATION_REQUIRED
            assert row.attempt_count == 1
            assert row.outcome_uncertain is True
            assert row.last_error_code is RECONCILED_ERROR
        assert uow.execution_attempts.get_for_operator(uuid.uuid4()) is None


def test_get_for_operator_returns_a_pending_execution_too(
    engine: sa.Engine, migrator: psycopg.Connection
) -> None:
    # Step 1 decides on the status itself (PENDING: refused, still being dispatched).
    parked = _parked(migrator)
    with SqlUnitOfWork(engine) as uow:
        row = uow.execution_attempts.get_for_operator(parked.execution_id)
    _assert_binding(row, parked)
    assert row is not None
    assert row.status is ExecutionStatus.PENDING


def test_get_for_operator_takes_no_row_lock(
    engine: sa.Engine, app: psycopg.Connection, stuck: Purchase
) -> None:
    with app.transaction():
        app.execute(
            "SELECT 1 FROM agentpay.execution_attempts WHERE id = %s FOR UPDATE",
            (stuck.execution_id,),
        )
        with SqlUnitOfWork(engine) as uow:
            uow.set_lock_timeout(200)
            row = uow.execution_attempts.get_for_operator(stuck.execution_id)
        assert row is not None


# ---- ExecutionAttemptRepository.resolve_reconciliation (§20.9 step 6) -----------------------


def _resolve(
    uow: UnitOfWork, purchase: Purchase, to_status: ExecutionStatus, **overrides: Any
) -> Any:
    arguments: dict[str, Any] = {
        "now": purchase.created + timedelta(hours=1),
        "to_status": to_status,
        "failure_code": None,
        "simulator_reference": None,
        "result_recorded_at": None,
    }
    if to_status is ExecutionStatus.SUCCEEDED:
        arguments |= {
            "simulator_reference": SIM_REFERENCE,
            "result_recorded_at": purchase.created + timedelta(seconds=15),
        }
    elif to_status is ExecutionStatus.FAILED:
        arguments |= {"failure_code": FailureCode.MERCHANT_DECLINED}
    arguments |= overrides
    tenant_id = arguments.pop("tenant_id", purchase.tenant_id)
    return uow.execution_attempts.resolve_reconciliation(
        tenant_id, purchase.execution_id, **arguments
    )


def _row(uow: UnitOfWork, purchase: Purchase) -> ExecutionRow:
    row = uow.execution_attempts.get(purchase.tenant_id, purchase.execution_id, agent_id=None)
    assert row is not None
    return row


def _dispatch_state(row: ExecutionRow) -> tuple[Any, ...]:
    return (row.attempt_count, row.next_attempt_at, row.lease_expires_at,
            row.outcome_uncertain, row.last_error_code, row.created_at)  # fmt: skip


def test_resolve_reconciliation_moves_a_reconciliation_required_row_to_succeeded(
    engine: sa.Engine, stuck: Purchase
) -> None:
    resolved_at = stuck.created + timedelta(hours=1)
    with SqlUnitOfWork(engine) as uow:
        before = _row(uow, stuck)
        settled = _resolve(uow, stuck, ExecutionStatus.SUCCEEDED)
        after = _row(uow, stuck)
        # Rolled back: the request, grant and hold are settled beside it by M6-00b.
    assert settled is not None
    assert settled.id == stuck.execution_id
    assert settled.grant_id == stuck.grant_id
    assert settled.status is ExecutionStatus.SUCCEEDED
    assert settled.attempt_count == 1
    assert settled.last_error_code is RECONCILED_ERROR
    assert after.status is ExecutionStatus.SUCCEEDED
    assert after.failure_code is None
    assert after.simulator_reference == SIM_REFERENCE
    assert after.result_recorded_at == stuck.created + timedelta(seconds=15)
    assert after.completed_at == resolved_at
    assert after.updated_at == resolved_at
    # Only the §20.9 step 6 columns changed; the dispatch columns are as they were.
    assert _dispatch_state(after) == _dispatch_state(before)


def test_resolve_reconciliation_moves_a_reconciliation_required_row_to_declined(
    engine: sa.Engine, stuck: Purchase
) -> None:
    resolved_at = stuck.created + timedelta(hours=1)
    with SqlUnitOfWork(engine) as uow:
        before = _row(uow, stuck)
        settled = _resolve(uow, stuck, ExecutionStatus.FAILED)
        after = _row(uow, stuck)
    assert settled is not None
    assert settled.status is ExecutionStatus.FAILED
    assert after.status is ExecutionStatus.FAILED
    assert after.failure_code is FailureCode.MERCHANT_DECLINED
    assert (after.simulator_reference, after.result_recorded_at) == (None, None)
    assert (after.completed_at, after.updated_at) == (resolved_at, resolved_at)
    assert _dispatch_state(after) == _dispatch_state(before)


def test_resolve_reconciliation_keeps_a_later_updated_at(
    engine: sa.Engine, stuck: Purchase
) -> None:
    # After the execution's created_at (claim), before its stored updated_at.
    earlier = stuck.created + CLAIM_OFFSET + timedelta(seconds=1)
    with SqlUnitOfWork(engine) as uow:
        before = _row(uow, stuck)
        assert before.updated_at > earlier
        assert _resolve(uow, stuck, ExecutionStatus.FAILED, now=earlier) is not None
        after = _row(uow, stuck)
    assert after.completed_at == earlier
    assert after.updated_at == before.updated_at


@pytest.mark.parametrize("first", [ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED])
def test_resolve_reconciliation_matches_nothing_once_settled(
    engine: sa.Engine, stuck: Purchase, first: ExecutionStatus
) -> None:
    with SqlUnitOfWork(engine) as uow:
        assert _resolve(uow, stuck, first) is not None
        settled = _row(uow, stuck)
        for second in (ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED):
            assert _resolve(uow, stuck, second) is None
        assert _row(uow, stuck) == settled


def test_resolve_reconciliation_matches_nothing_while_pending(
    engine: sa.Engine, migrator: psycopg.Connection
) -> None:
    parked = _parked(migrator)
    with SqlUnitOfWork(engine) as uow:
        before = _row(uow, parked)
        for to_status in (ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED):
            assert _resolve(uow, parked, to_status) is None
        assert _row(uow, parked) == before
        uow.commit()


def test_resolve_reconciliation_is_scoped_to_the_given_tenant(
    engine: sa.Engine, migrator: psycopg.Connection, stuck: Purchase
) -> None:
    other = _stuck(migrator)
    with SqlUnitOfWork(engine) as uow:
        before = _row(uow, stuck)
        assert _resolve(uow, stuck, ExecutionStatus.SUCCEEDED, tenant_id=other.tenant_id) is None
        assert _row(uow, stuck) == before


@pytest.mark.parametrize(
    "to_status", [ExecutionStatus.PENDING, ExecutionStatus.RECONCILIATION_REQUIRED]
)
def test_resolve_reconciliation_refuses_a_target_that_is_not_an_outcome(
    engine: sa.Engine, stuck: Purchase, to_status: ExecutionStatus
) -> None:
    with SqlUnitOfWork(engine) as uow:
        before = _row(uow, stuck)
        with pytest.raises(ValueError, match="SUCCEEDED or FAILED"):
            _resolve(uow, stuck, to_status)
        assert _row(uow, stuck) == before


def test_resolve_reconciliation_cannot_release_on_an_unavailable_failure(
    engine: sa.Engine, stuck: Purchase
) -> None:
    # EX-4: the row is uncertain, so FAILED from here is MERCHANT_DECLINED only.
    with pytest.raises(IntegrityError) as caught, SqlUnitOfWork(engine) as uow:
        _resolve(uow, stuck, ExecutionStatus.FAILED, failure_code=FailureCode.MERCHANT_UNAVAILABLE)
    assert caught.value.orig.diag.constraint_name == "execution_attempts_unavailable_is_certain"
    with SqlUnitOfWork(engine) as uow:
        assert _row(uow, stuck).status is ExecutionStatus.RECONCILIATION_REQUIRED
