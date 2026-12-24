"""M6-02f: outbox writes of the M5 use cases (DATA_MODEL §20.5 rows 7-11; ADR-138; F-97 for
these rows), against real PostgreSQL as ``agentpay_app``.

Each committed transition writes exactly one ``outbox_events`` row of the stated type, aggregate
and payload, in the same transaction as its audit row (same ``created_at`` and correlation ID):
issue (``grant.issued``), the boundary refusals at issue and execute
(``purchase_request.denied``/``.cancelled`` with their ``issue_*``/``execute_*`` source), the
execute claim (``execution.requested``), revoke (``purchase_request.cancelled``,
``grant_revoke``) and the worker's TX-B (``execution.*``, ``settled_by: worker``). Re-issue,
replay, conflict, rejection, an idempotent repeat revoke, TX-R and a stale TX-B write none.

The session database is shared and other modules leave unpublished rows in it, so every
assertion reads only this test's tenant, and "what this call wrote" is the difference between
the tenant's rows before and after the call.
"""

from __future__ import annotations

import random
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg.rows import dict_row

from agentpay.application.dispatch_executions import (
    DispatchOutcome,
    DispatchPolicy,
    ExecutionDispatcher,
    ProbeResult,
)
from agentpay.application.errors import (
    ApprovalRequiredError,
    GrantNotRevocableError,
    IdempotencyKeyConflictError,
    InvalidGrantError,
    PurchaseRequestNotApprovedError,
    PurchaseRequestRevalidationDeniedError,
)
from agentpay.application.revoke_grant import RevokerContext
from agentpay.domain.execution import AttemptErrorCode
from agentpay.events.payloads import format_instant
from agentpay.execution.backoff import RetryPolicy
from agentpay.execution.outcome import Answer, SentExecution
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore

from .conftest import PostgresInstance
from .test_approve_deny import MERCHANT
from .test_boundary_revalidation import CALLED_AT, CHANGED_AT, Case
from .test_execute_grant import EXECUTED_AT, WRONG_TOKEN, ExecuteWorld
from .test_execution_worker import AMOUNT as WORKER_AMOUNT
from .test_execution_worker import Counter, FakeClock, Ids, Purchase, _park_other_executions
from .test_issue_grant import ISSUED_AT, SMALL

pytestmark = pytest.mark.integration

SIM_REFERENCE = "sim_01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a41"
WORKER_CORRELATION = "worker-outbox-m5"
_COLUMNS = ("event_id", "tenant_id", "aggregate_type", "aggregate_id", "event_type",
            "schema_version", "topic", "correlation_id", "payload", "created_at",
            "next_attempt_at", "attempt_count", "last_error_code", "published_at")  # fmt: skip


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def world(engine: sa.Engine, app: psycopg.Connection) -> ExecuteWorld:
    return ExecuteWorld(engine, app)


def _outbox(conn: psycopg.Connection, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    with conn.cursor(row_factory=dict_row) as cursor:
        rows = cursor.execute(
            # Only module constants are interpolated.
            f"SELECT {', '.join(_COLUMNS)} FROM agentpay.outbox_events"  # noqa: S608
            " WHERE tenant_id = %s ORDER BY created_at, event_id",
            (tenant_id,),
        ).fetchall()
    conn.commit()
    return rows


class Outbox:
    """The tenant's outbox rows written since the last ``mark``."""

    def __init__(self, conn: psycopg.Connection, tenant_id: uuid.UUID) -> None:
        self._conn = conn
        self._tenant_id = tenant_id
        self._seen: set[uuid.UUID] = set()
        self.mark()

    def mark(self) -> None:
        self._seen = {row["event_id"] for row in _outbox(self._conn, self._tenant_id)}

    def new(self) -> list[dict[str, Any]]:
        return [
            row for row in _outbox(self._conn, self._tenant_id) if row["event_id"] not in self._seen
        ]


def _assert_row(
    row: dict[str, Any],
    *,
    tenant_id: uuid.UUID,
    request_id: uuid.UUID,
    event_type: str,
    topic: str,
    now: datetime,
    correlation_id: str,
    payload: dict[str, Any],
) -> None:
    assert (row["tenant_id"], row["aggregate_type"], row["aggregate_id"]) == (
        tenant_id,
        "purchase_request",
        request_id,
    )
    assert (row["event_type"], row["schema_version"], row["topic"]) == (event_type, 1, topic)
    assert row["correlation_id"] == correlation_id
    assert row["created_at"] == row["next_attempt_at"] == now
    assert (row["attempt_count"], row["last_error_code"], row["published_at"]) == (0, None, None)
    assert row["payload"] == payload
    assert "grt_" not in str(row["payload"]) and "agp_" not in str(row["payload"])


def _audit_beside(world: ExecuteWorld, action: str, row: dict[str, Any]) -> None:
    """The event carries its audit row's instant and correlation ID (§20.1)."""
    audits = world.audit(action)
    assert audits, action
    assert (audits[-1]["created_at"], audits[-1]["correlation_id"]) == (
        row["created_at"],
        row["correlation_id"],
    )


# ---- issue (§20.5 row 7) and re-issue --------------------------------------------------------


def test_issue_writes_one_grant_issued_and_reissue_writes_none(world: ExecuteWorld) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    outbox = Outbox(world.conn, world.tenant_id)

    issued = world.issue(request_id)

    [row] = outbox.new()
    grant = world.grant(request_id)
    _assert_row(
        row,
        tenant_id=world.tenant_id,
        request_id=request_id,
        event_type="grant.issued",
        topic="agentpay.purchase-requests.v1",
        now=ISSUED_AT,
        correlation_id="cid-grant",
        payload={
            "agent_id": str(world.agent_id),
            "grant_id": str(issued.view.grant_id),
            "from_status": "APPROVED",
            "status": "AUTHORIZED",
            "expires_at": format_instant(grant["expires_at"]),
            "merchant_id": MERCHANT,
            "amount_minor": SMALL,
            "currency": "INR",
        },
    )
    token = issued.token.reveal()
    assert isinstance(token, str) and token[4:] not in str(row["payload"])
    _audit_beside(world, "grant.issued", row)

    outbox.mark()
    world.clock.current = ISSUED_AT + timedelta(seconds=5)
    again = world.issue(request_id)

    assert again.reissued is True
    assert outbox.new() == []


def test_an_issue_that_is_refused_writes_nothing(world: ExecuteWorld) -> None:
    request_id, grant_id, _ = world.authorized()
    world.revoke(grant_id)
    outbox = Outbox(world.conn, world.tenant_id)

    with pytest.raises(PurchaseRequestNotApprovedError):
        world.issue(request_id)

    assert outbox.new() == []


# ---- boundary refusals at issue, re-issue and execute (§20.5 row 8) --------------------------


@pytest.mark.parametrize("boundary", ["issue", "execute"])
def test_a_boundary_denial_writes_one_purchase_request_denied(
    world: ExecuteWorld, boundary: str
) -> None:
    case = Case(world, boundary, approval_backed=False)
    world.clock.current = CHANGED_AT
    version_id = world.policy(daily=SMALL - 1)  # B2
    world.clock.current = CALLED_AT
    outbox = Outbox(world.conn, world.tenant_id)

    with pytest.raises(PurchaseRequestRevalidationDeniedError):
        case.call()

    [row] = outbox.new()
    _assert_row(
        row,
        tenant_id=world.tenant_id,
        request_id=case.request_id,
        event_type="purchase_request.denied",
        topic="agentpay.purchase-requests.v1",
        now=CALLED_AT,
        correlation_id="cid-grant",
        payload={
            "agent_id": str(world.agent_id),
            "from_status": "APPROVED" if boundary == "issue" else "AUTHORIZED",
            "status": "DENIED",
            "source": f"{boundary}_revalidation",
            "approval_id": None,
            "reason_codes": ["DAILY_LIMIT_EXCEEDED"],
            "policy_version_id": str(version_id),
            "reservation_id": str(world.reservation(case.request_id)["id"]),
            "reservation_status": "RELEASED",
            "grant_id": None if case.grant_id is None else str(case.grant_id),
            "grant_status": None if case.grant_id is None else "REVOKED",
        },
    )
    _audit_beside(world, "purchase_request.revalidation_denied", row)


def test_a_reissue_boundary_denial_writes_one_purchase_request_denied(
    world: ExecuteWorld,
) -> None:
    """At re-issue the grant exists and is revoked: the event names it."""
    request_id, grant_id, _ = world.authorized()
    world.clock.current = CHANGED_AT
    version_id = world.policy(daily=SMALL - 1)
    world.clock.current = CALLED_AT
    outbox = Outbox(world.conn, world.tenant_id)

    with pytest.raises(PurchaseRequestRevalidationDeniedError):
        world.issue(request_id)

    [row] = outbox.new()
    assert row["event_type"] == "purchase_request.denied"
    assert row["payload"]["source"] == "issue_revalidation"
    assert row["payload"]["from_status"] == "AUTHORIZED"
    assert (row["payload"]["grant_id"], row["payload"]["grant_status"]) == (
        str(grant_id),
        "REVOKED",
    )
    assert row["payload"]["policy_version_id"] == str(version_id)


@pytest.mark.parametrize("boundary", ["issue", "execute"])
def test_a_boundary_cancellation_writes_one_purchase_request_cancelled(
    world: ExecuteWorld, boundary: str
) -> None:
    case = Case(world, boundary, approval_backed=False)
    world.clock.current = CHANGED_AT
    world.policy(threshold=SMALL - 1)  # B4
    world.clock.current = CALLED_AT
    outbox = Outbox(world.conn, world.tenant_id)

    with pytest.raises(ApprovalRequiredError):
        case.call()

    [row] = outbox.new()
    _assert_row(
        row,
        tenant_id=world.tenant_id,
        request_id=case.request_id,
        event_type="purchase_request.cancelled",
        topic="agentpay.purchase-requests.v1",
        now=CALLED_AT,
        correlation_id="cid-grant",
        payload={
            "agent_id": str(world.agent_id),
            "from_status": "APPROVED" if boundary == "issue" else "AUTHORIZED",
            "status": "CANCELLED",
            "source": f"{boundary}_approval_required",
            "revoked_by": None,
            "grant_id": None if case.grant_id is None else str(case.grant_id),
            "grant_status": None if case.grant_id is None else "REVOKED",
            "reservation_id": str(world.reservation(case.request_id)["id"]),
            "reservation_status": "RELEASED",
        },
    )
    _audit_beside(world, "purchase_request.cancelled", row)


# ---- execute claim (§20.5 row 9) -------------------------------------------------------------


def test_the_claim_writes_one_execution_requested_and_replay_conflict_rejection_none(
    world: ExecuteWorld,
) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    outbox = Outbox(world.conn, world.tenant_id)

    with pytest.raises(InvalidGrantError):
        world.execute(grant_id, WRONG_TOKEN)
    assert outbox.new() == []

    claim = world.execute(grant_id, token)

    [row] = outbox.new()
    _assert_row(
        row,
        tenant_id=world.tenant_id,
        request_id=request_id,
        event_type="execution.requested",
        topic="agentpay.executions.v1",
        now=EXECUTED_AT,
        correlation_id="cid-grant",
        payload={
            "agent_id": str(world.agent_id),
            "execution_id": str(claim.execution_id),
            "grant_id": str(grant_id),
            "merchant_id": MERCHANT,
            "amount_minor": SMALL,
            "currency": "INR",
        },
    )
    assert token[4:] not in str(row["payload"])
    _audit_beside(world, "execution.requested", row)

    outbox.mark()
    assert world.execute(grant_id, token).replayed is True
    with pytest.raises(IdempotencyKeyConflictError):
        world.execute(grant_id, token, amount_minor=SMALL + 1)
    assert outbox.new() == []


# ---- revoke (§20.5 row 10) -------------------------------------------------------------------


def _human(world: ExecuteWorld) -> RevokerContext:
    principal = HumanPrincipal(
        issuer="https://issuer.example.test",
        subject="revoker",
        human_principal_id=world.human_id,
        tenant_id=world.tenant_id,
        roles=frozenset({Role.APPROVER}),
        platform_admin=False,
    )
    return RevokerContext.of_human(principal, "cid-human-revoke")


@pytest.mark.parametrize("by", ["agent", "human"])
def test_revoke_writes_one_cancelled_and_a_repeat_writes_none(world: ExecuteWorld, by: str) -> None:
    request_id, grant_id, _ = world.authorized()
    world.clock.current = ISSUED_AT + timedelta(seconds=30)
    context = RevokerContext.of_agent(world.agent) if by == "agent" else _human(world)
    outbox = Outbox(world.conn, world.tenant_id)

    world.revoke(grant_id, context)

    [row] = outbox.new()
    _assert_row(
        row,
        tenant_id=world.tenant_id,
        request_id=request_id,
        event_type="purchase_request.cancelled",
        topic="agentpay.purchase-requests.v1",
        now=world.clock.current,
        correlation_id=context.correlation_id,
        payload={
            "agent_id": str(world.agent_id),
            "from_status": "AUTHORIZED",
            "status": "CANCELLED",
            "source": "grant_revoke",
            "revoked_by": by,
            "grant_id": str(grant_id),
            "grant_status": "REVOKED",
            "reservation_id": str(world.reservation(request_id)["id"]),
            "reservation_status": "RELEASED",
        },
    )
    # The principal kind only: no human or agent identity beyond the purchase's agent.
    assert str(world.human_id) not in str(row["payload"])
    _audit_beside(world, "grant.revoked", row)

    outbox.mark()
    world.revoke(grant_id, context)  # already REVOKED: nothing written
    assert outbox.new() == []


def test_revoking_a_claimed_grant_writes_nothing(world: ExecuteWorld) -> None:
    _, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    world.execute(grant_id, token)
    outbox = Outbox(world.conn, world.tenant_id)

    with pytest.raises(GrantNotRevocableError):
        world.revoke(grant_id)

    assert outbox.new() == []


# ---- worker TX-B (§20.5 row 11) --------------------------------------------------------------


class ScriptedSimulator:
    """Answers each dispatch from a script; never a network call."""

    def __init__(self, answers: list[Answer]) -> None:
        self.answers = answers
        self.calls: list[SentExecution] = []

    def execute(self, sent: SentExecution) -> Answer:
        self.calls.append(sent)
        return self.answers.pop(0)

    def probe(self) -> ProbeResult:
        return ProbeResult.ACCEPTED


def _dispatcher(
    engine: sa.Engine, purchase: Purchase, answers: list[Answer], *, max_attempts: int = 5
) -> tuple[ExecutionDispatcher, FakeClock]:
    clock = FakeClock(purchase.created + timedelta(minutes=1))
    dispatcher = ExecutionDispatcher(
        store=SqlExecutionDispatchStore(engine),
        simulator=ScriptedSimulator(answers),
        clock=clock,
        ids=Ids(),
        rng=random.Random(20261224),  # noqa: S311 - seeded jitter source, protects nothing
        policy=DispatchPolicy(
            max_attempts=max_attempts,
            lease_seconds=30,
            retry=RetryPolicy(base_seconds=1.0, max_seconds=60.0),
        ),
        reconciliation_counter=Counter(),
        new_correlation_id=lambda: WORKER_CORRELATION,
        sleep=lambda _: None,
    )
    return dispatcher, clock


@pytest.fixture
def purchase(migrator: psycopg.Connection) -> Purchase:
    _park_other_executions(migrator)
    return Purchase(migrator, datetime.now(UTC).replace(microsecond=0))


def _worker_audit(app: psycopg.Connection, purchase: Purchase) -> list[dict[str, Any]]:
    with app.cursor(row_factory=dict_row) as cursor:
        rows = cursor.execute(
            "SELECT action, created_at, correlation_id FROM agentpay.audit_events"
            " WHERE tenant_id = %s ORDER BY created_at, id",
            (purchase.tenant_id,),
        ).fetchall()
    app.commit()
    return rows


def _assert_settled_row(
    app: psycopg.Connection,
    purchase: Purchase,
    clock: FakeClock,
    event_type: str,
    payload: dict[str, Any],
) -> None:
    [row] = _outbox(app, purchase.tenant_id)
    _assert_row(
        row,
        tenant_id=purchase.tenant_id,
        request_id=purchase.request_id,
        event_type=event_type,
        topic="agentpay.executions.v1",
        now=clock.now(),
        correlation_id=WORKER_CORRELATION,
        payload=payload,
    )
    [audit] = _worker_audit(app, purchase)
    assert audit["action"] == event_type
    assert (audit["created_at"], audit["correlation_id"]) == (row["created_at"], WORKER_CORRELATION)


def test_tx_b_success_writes_execution_succeeded_by_the_worker(
    engine: sa.Engine, app: psycopg.Connection, purchase: Purchase
) -> None:
    dispatcher, clock = _dispatcher(
        engine, purchase, [Answer.succeeded(SIM_REFERENCE, purchase.created)]
    )

    assert dispatcher.dispatch_one() is DispatchOutcome.SETTLED

    _assert_settled_row(app, purchase, clock, "execution.succeeded", {
        "agent_id": str(purchase.agent_id),
        "execution_id": str(purchase.execution_id),
        "grant_id": str(purchase.grant_id),
        "attempt_count": 1,
        "simulator_reference": SIM_REFERENCE,
        "reservation_id": str(purchase.reservation_id),
        "reservation_status": "COMMITTED",
        "settled_by": "worker",
    })  # fmt: skip


def test_tx_b_decline_writes_execution_failed_and_tx_r_writes_none(
    engine: sa.Engine, app: psycopg.Connection, purchase: Purchase
) -> None:
    dispatcher, clock = _dispatcher(engine, purchase, [Answer.unavailable(), Answer.declined()])

    assert dispatcher.dispatch_one() is DispatchOutcome.RETRY_SCHEDULED
    assert _outbox(app, purchase.tenant_id) == []  # TX-A and TX-R write none
    clock.advance(3600)
    assert dispatcher.dispatch_one() is DispatchOutcome.SETTLED

    _assert_settled_row(app, purchase, clock, "execution.failed", {
        "agent_id": str(purchase.agent_id),
        "execution_id": str(purchase.execution_id),
        "grant_id": str(purchase.grant_id),
        "attempt_count": 2,
        "failure_code": "MERCHANT_DECLINED",
        "reservation_id": str(purchase.reservation_id),
        "reservation_status": "RELEASED",
        "settled_by": "worker",
    })  # fmt: skip


def test_tx_b_reconciliation_required_writes_its_event(
    engine: sa.Engine, app: psycopg.Connection, purchase: Purchase
) -> None:
    dispatcher, clock = _dispatcher(
        engine, purchase, [Answer.ambiguous(AttemptErrorCode.TIMEOUT)], max_attempts=1
    )

    assert dispatcher.dispatch_one() is DispatchOutcome.SETTLED

    assert purchase.status() == ("EXECUTING", "CLAIMED", "HELD")
    assert purchase.counters() == (WORKER_AMOUNT, 0)
    _assert_settled_row(app, purchase, clock, "execution.reconciliation_required", {
        "agent_id": str(purchase.agent_id),
        "execution_id": str(purchase.execution_id),
        "grant_id": str(purchase.grant_id),
        "attempt_count": 1,
        "last_error_code": "TIMEOUT",
    })  # fmt: skip


def test_a_settled_execution_is_not_settled_or_evented_again(
    engine: sa.Engine, app: psycopg.Connection, purchase: Purchase
) -> None:
    dispatcher, clock = _dispatcher(
        engine, purchase, [Answer.succeeded(SIM_REFERENCE, purchase.created)]
    )
    assert dispatcher.dispatch_one() is DispatchOutcome.SETTLED
    clock.advance(7200)

    assert dispatcher.dispatch_one() is None
    assert dispatcher.finalize_exhausted().settled == 0
    assert len(_outbox(app, purchase.tenant_id)) == 1
