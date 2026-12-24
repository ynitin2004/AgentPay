"""QA M4-08: plan §10 concurrency test 5 on real PostgreSQL (FAILURE_MATRIX C-5, F-62, F-66,
F-67; DATA_MODEL §18.7-§18.12; API_SPEC §16.3, §16.4, §16.7).

Every racer is a real thread with its own engine (its own connections) calling the real
``ApprovePurchaseRequest`` / ``DenyPurchaseRequest`` use cases or the real expiry janitor pass
(``expire_purchase_requests`` over ``SqlPurchaseRequestExpiryStore``, narrowed to the test's
tenant). Requests, reservations, buckets and policy versions are made by the real create and
policy use cases. A barrier starts every racer together; the janitor reads its whole candidate
list before the barrier, so every racer contends for the same rows. The callers walk the
requests in the same order, so two callers meet on each request.

After the threads join, everything is read back from PostgreSQL and checked request by request:

- at most one fresh ``200`` per request, and exactly as many approval rows; every other caller
  got ``409 purchase_request_not_pending`` with a status the request really had (the winner's,
  or ``EXPIRED``), or (same key only) a byte-identical replay;
- the reservation left ``HELD`` at most once: ``RELEASED`` (deny), ``EXPIRED`` (expiry) or still
  ``HELD`` (approve), with exactly one ``reservation.expired`` row when it expired;
- the audit rows are exactly the ones §18.11 prescribes for that outcome, no more;
- one human idempotency record per winning call, none for a loser or an inline expiry;
- the bucket's ``reserved_minor`` equals the sum of the holds still ``HELD``; nothing committed;
- janitor counts: ``expired`` equals the janitor-sourced expiry rows, ``failed`` is 0, and
  ``expired + skipped + busy`` equals the candidates it read;
- reconciliation (a)-(d) with the test's clock is empty.

``PurchaseRequestBusyError`` and ``IdempotencyInProgressError`` are legal under a lock wait over
2 s (F-61, F-62); with two callers per request and millisecond transactions neither should
happen, so either one fails the test rather than being silently accepted.
"""

from __future__ import annotations

import json
import random
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.approval_transaction import APPROVE_OPERATION, DENY_OPERATION
from agentpay.application.approve_purchase_request import ApprovePurchaseRequest
from agentpay.application.context import ApproverContext
from agentpay.application.deny_purchase_request import DenyPurchaseRequest
from agentpay.application.errors import PurchaseRequestNotPendingError
from agentpay.application.expire_purchase_requests import (
    ExpiryCandidate,
    ExpiryResult,
    expire_purchase_requests,
)
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from tests.integration.conftest import PostgresInstance, app
from tests.integration.test_approve_deny import AMOUNT, EARLIEST, NOW, TTL, World, _render
from tests.integration.test_reconciliation import assert_reconciled
from tests.integration.test_request_expiry import _insert

__all__ = ["app"]  # fixture, re-exported for this module

pytestmark = pytest.mark.integration

REQUESTS = 30
SEED = 20261218  # the callers' jitter; outcomes still depend on real timing
DEADLINE = NOW + timedelta(seconds=TTL)
DECIDED = NOW + timedelta(minutes=20)
JUST_BEFORE = DEADLINE - timedelta(microseconds=1)
DAILY = 10 * REQUESTS * AMOUNT  # every request fits B' however the race goes

Op = str  # "approve" | "deny"


class Clock:
    def __init__(self, now: datetime) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current


@dataclass(frozen=True)
class Outcome:
    """What one call returned: ``ok`` (fresh or replayed ``200``) or ``not_pending``."""

    kind: str
    status: str | None = None
    body: bytes | None = None
    replayed: bool = False


@dataclass
class Caller:
    op: Op
    human_id: uuid.UUID
    key_prefix: str
    clock: Clock
    outcomes: dict[uuid.UUID, Outcome] = field(default_factory=dict)

    def key(self, request_id: uuid.UUID) -> str:
        return f"{self.key_prefix}-{request_id.hex[:20]}"

    @property
    def operation(self) -> str:
        return APPROVE_OPERATION if self.op == "approve" else DENY_OPERATION


def _add_approver(world: World) -> uuid.UUID:
    human_id = uuid.uuid4()
    with world.conn.transaction():
        _insert(world.conn, "human_principals", {"id": human_id,
                                                 "issuer": "https://issuer.example.test",
                                                 "subject": f"racer-{human_id.hex[:12]}",
                                                 "created_at": EARLIEST,
                                                 "updated_at": EARLIEST})  # fmt: skip
        _insert(world.conn, "tenant_memberships", {"id": uuid.uuid4(),
                                                   "tenant_id": world.tenant_id,
                                                   "human_principal_id": human_id,
                                                   "tenant_admin": False, "approver": True,
                                                   "created_at": EARLIEST,
                                                   "updated_at": EARLIEST})  # fmt: skip
    return human_id


class ScopedStore:
    """The real store, offering only one tenant's candidates in keyset order; the first read
    waits on the start barrier, so the pass holds its whole candidate list before the race."""

    def __init__(
        self, engine: sa.Engine, tenant_id: uuid.UUID, barrier: threading.Barrier | None
    ) -> None:
        self._inner = SqlPurchaseRequestExpiryStore(engine)
        self._tenant_id = tenant_id
        self._barrier = barrier
        self.transaction = self._inner.transaction
        self.read: list[ExpiryCandidate] = []

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        found: list[ExpiryCandidate] = []
        cursor = after
        while True:
            page = self._inner.due_candidates(now, 500, cursor)
            found += [c for c in page if c.tenant_id == self._tenant_id]
            if len(page) < 500 or len(found) >= limit:
                break
            cursor = page[-1]
        mine = found[:limit]
        self.read += mine
        if after is None and self._barrier is not None:
            self._barrier.wait(timeout=60)
        return mine


@dataclass
class Race:
    world: World
    requests: list[uuid.UUID]
    postgres: PostgresInstance
    janitor_results: list[ExpiryResult] = field(default_factory=list)
    janitor_reads: list[int] = field(default_factory=list)

    def caller(self, op: Op, *, human: uuid.UUID | None = None, key: str | None = None,
               at: datetime = DECIDED) -> Caller:  # fmt: skip
        return Caller(op, human or _add_approver(self.world), key or uuid.uuid4().hex[:12],
                      Clock(at))  # fmt: skip

    def run(self, callers: list[Caller], *, janitor_at: datetime | None = None) -> None:
        """Without a janitor the callers move in lockstep: all wait on a per-request barrier,
        then each sleeps a seeded jitter of 0-4 ms, so every request is a fresh simultaneous
        start and either side can win it. With a janitor (which walks ``(expires_at, id)``
        ascending) the callers walk the requests in reverse, so the two sides meet in the
        middle: some requests are the callers' first, some the janitor's, some contended."""
        parties = len(callers) + (0 if janitor_at is None else 1)
        barrier = threading.Barrier(parties)
        lockstep = threading.Barrier(len(callers)) if janitor_at is None else None
        order = self.requests if janitor_at is None else list(reversed(self.requests))
        engines = [create_app_engine(self.postgres.settings()) for _ in range(parties)]
        errors: list[BaseException] = []

        def call(index: int, caller: Caller, engine: sa.Engine) -> Callable[[], None]:
            factory = sql_unit_of_work_factory(engine)
            ids = UuidV7Generator()
            use_case = (ApprovePurchaseRequest if caller.op == "approve" else DenyPurchaseRequest)(
                factory, caller.clock, ids, _render
            )
            context = ApproverContext(self.world.tenant_id, caller.human_id, f"race-{caller.op}")
            jitter = random.Random(f"{SEED}-{index}")  # noqa: S311 -- timing, not security

            def run() -> None:
                try:
                    barrier.wait(timeout=60)
                    for request_id in order:
                        if lockstep is not None:
                            lockstep.wait(timeout=60)
                            time.sleep(jitter.random() * 0.004)
                        try:
                            result = use_case(context, request_id, caller.key(request_id), None)
                        except PurchaseRequestNotPendingError as refused:
                            caller.outcomes[request_id] = Outcome(
                                "not_pending", status=refused.status.value
                            )
                        else:
                            caller.outcomes[request_id] = Outcome(
                                "ok", body=result.body, replayed=result.replayed
                            )
                except BaseException as error:  # reported below, never swallowed
                    errors.append(error)

            return run

        def janitor(engine: sa.Engine, now: datetime) -> Callable[[], None]:
            def run() -> None:
                try:
                    store = ScopedStore(engine, self.world.tenant_id, barrier)
                    self.janitor_results.append(
                        expire_purchase_requests(
                            store, Clock(now), UuidV7Generator(), correlation_id="race-janitor"
                        )
                    )
                    self.janitor_reads.append(len(store.read))
                except BaseException as error:  # reported below, never swallowed
                    errors.append(error)

            return run

        targets = [call(i, c, e) for i, (c, e) in enumerate(zip(callers, engines, strict=False))]
        if janitor_at is not None:
            targets.append(janitor(engines[-1], janitor_at))
        threads = [threading.Thread(target=t) for t in targets]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=180)
        finally:
            for engine in engines:
                engine.dispose()
        assert not any(t.is_alive() for t in threads), "a racer did not finish"
        assert errors == [], errors

    def follow_up_pass(self, now: datetime) -> None:
        """The janitor's next tick: what a busy candidate is retried by."""
        engine = create_app_engine(self.postgres.settings())
        try:
            store = ScopedStore(engine, self.world.tenant_id, None)
            self.janitor_results.append(
                expire_purchase_requests(
                    store, Clock(now), UuidV7Generator(), correlation_id="race-janitor"
                )
            )
            self.janitor_reads.append(len(store.read))
        finally:
            engine.dispose()


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def race(postgres: PostgresInstance, engine: sa.Engine, app: psycopg.Connection) -> Race:
    app.autocommit = True
    world = World(engine, app)
    world.policy(daily=DAILY)
    requests = [world.purchase() for _ in range(REQUESTS)]
    statuses = {world.request(r)["status"] for r in requests}
    assert statuses == {"PENDING_APPROVAL"}
    assert world.reserved() == REQUESTS * AMOUNT
    return Race(world, requests, postgres)


# ---- the verifier ------------------------------------------------------------------------


def _verify(
    race: Race, callers: list[Caller], *, now: datetime, inline_expiry: bool
) -> Counter[str]:
    """Checks every request; returns how the races went (for the coverage assertions)."""
    world = race.world
    t = world.tenant_id
    requests = {
        r["id"]: r
        for r in world.rows(
            "SELECT id, status, updated_at FROM agentpay.purchase_requests WHERE tenant_id = %s", t
        )
    }
    holds = {
        r["purchase_request_id"]: r
        for r in world.rows(
            "SELECT id, purchase_request_id, status, closed_at, amount_minor"
            " FROM agentpay.spending_reservations WHERE tenant_id = %s",
            t,
        )
    }
    approvals: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for row in world.rows("SELECT * FROM agentpay.approvals WHERE tenant_id = %s", t):
        approvals.setdefault(row["purchase_request_id"], []).append(row)
    records: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for row in world.rows(
        "SELECT human_principal_id, operation, idempotency_key, resource_id, response_status,"
        " response_body FROM agentpay.idempotency_records"
        " WHERE tenant_id = %s AND human_principal_id IS NOT NULL",
        t,
    ):
        records.setdefault(row["resource_id"], []).append(row)
    audit: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for row in world.rows(
        "SELECT action, resource_id, actor_type, actor_id, metadata FROM agentpay.audit_events"
        " WHERE tenant_id = %s"
        " AND action NOT IN ('policy.version_created', 'purchase_request.created')",
        t,
    ):
        audit.setdefault(row["resource_id"], []).append(row)
    approval_ids = {a["id"] for rows in approvals.values() for a in rows}
    assert set(records) <= approval_ids, "an idempotency record without its approval"  # fmt: skip

    seen: Counter[str] = Counter()
    janitor_expiries = 0
    for request_id in race.requests:
        outcomes = [(c, c.outcomes[request_id]) for c in callers]
        fresh = [(c, o) for c, o in outcomes if o.kind == "ok" and not o.replayed]
        replays = [(c, o) for c, o in outcomes if o.kind == "ok" and o.replayed]
        refused = [(c, o) for c, o in outcomes if o.kind == "not_pending"]
        assert len(fresh) <= 1, (request_id, outcomes)
        request = requests[request_id]
        hold = holds[request_id]
        rows = approvals.get(request_id, [])
        assert len(rows) == len(fresh), (request_id, rows, outcomes)

        winner: Caller | None = None
        if fresh:
            winner, won = fresh[0]
            [approval] = rows
            action = "APPROVE" if winner.op == "approve" else "DENY"
            outcome = "APPROVED" if winner.op == "approve" else "DENIED"
            assert (approval["action"], approval["outcome"]) == (action, outcome)
            assert approval["approver_id"] == winner.human_id
            assert approval["decided_at"] == winner.clock.current
            assert json.loads(won.body or b"")["status"] == outcome
            winner_records = records.get(approval["id"], [])
            assert len(winner_records) == 1, ("the winner's 200 was not stored once", request_id)
            [record] = winner_records
            assert (record["human_principal_id"], record["operation"]) == (
                winner.human_id, winner.operation)  # fmt: skip
            assert record["idempotency_key"] == winner.key(request_id)
            assert (record["response_status"], bytes(record["response_body"])) == (200, won.body)
            for _, replay in replays:  # F-62: the same key's second call replays the bytes
                assert replay.body == won.body
            seen[f"{winner.op}_won"] += 1
        else:
            assert replays == [], "a replay of a call that never succeeded"
        assert len(replays) + len(refused) + len(fresh) == len(callers)

        # The request's final state follows from the winner and the expiry.
        expired_rows = [a for a in audit.get(request_id, [])
                        if a["action"] == "purchase_request.expired"]  # fmt: skip
        if request["status"] == "EXPIRED":
            assert winner is None or winner.op == "approve", (request_id, request)
            [expiry] = expired_rows
            assert (expiry["actor_type"], expiry["actor_id"]) == ("system", None)
            source = expiry["metadata"]["source"]
            assert source in ({"janitor", "approval_call"} if inline_expiry else {"janitor"})
            assert expiry["metadata"]["from_status"] == ("APPROVED" if winner else
                                                         "PENDING_APPROVAL")  # fmt: skip
            janitor_expiries += source == "janitor"
            seen[f"expired_by_{source}_after_{winner.op if winner else 'nothing'}"] += 1
            assert (hold["status"], hold["closed_at"]) == ("EXPIRED", now)
        else:
            assert expired_rows == []
            assert winner is not None, (request_id, request, outcomes)
            assert request["status"] == ("APPROVED" if winner.op == "approve" else "DENIED")
            assert request["updated_at"] == winner.clock.current
            if winner.op == "deny":
                assert (hold["status"], hold["closed_at"]) == ("RELEASED", winner.clock.current)
            else:
                assert (hold["status"], hold["closed_at"]) == ("HELD", None)

        # Every refusal names a status the request really had when the loser locked it.
        possible = {request["status"]}
        if winner is not None and winner.op == "approve" and request["status"] == "EXPIRED":
            possible.add("APPROVED")
        for _, refusal in refused:
            assert refusal.status in possible, (request_id, refusal, possible)
            seen[f"refused_{refusal.status}"] += 1

        # Audit: exactly the §18.11 rows of what happened, nothing for a loser.
        actions = Counter(a["action"] for a in audit.get(request_id, []))
        expected = Counter[str]()
        if winner is not None:
            expected["approval.approved" if winner.op == "approve" else "approval.denied"] = 1
        if request["status"] == "EXPIRED":
            expected["purchase_request.expired"] = 1
        assert actions == expected, (request_id, actions, expected)
        hold_actions = Counter(a["action"] for a in audit.get(hold["id"], []))
        assert hold_actions == (Counter({"reservation.expired": 1}) if hold["status"] == "EXPIRED"
                                else Counter()), (request_id, hold_actions)  # fmt: skip

    # Records belong to winners only: one per fresh 200.
    assert sum(len(v) for v in records.values()) == sum(
        1 for r in race.requests for c in callers
        if c.outcomes[r].kind == "ok" and not c.outcomes[r].replayed
    )  # fmt: skip
    # Nothing else in the tenant's audit: no conflict, no revalidation denial.
    other = {a["action"] for rows in audit.values() for a in rows} - {
        "approval.approved",
        "approval.denied",
        "purchase_request.expired",
        "reservation.expired",
    }
    assert other == set(), other

    held = sum(h["amount_minor"] for h in holds.values() if h["status"] == "HELD")
    assert world.reserved() == held  # also asserts committed_minor == 0
    if race.janitor_results:
        assert sum(r.expired for r in race.janitor_results) == janitor_expiries
        for result, read in zip(race.janitor_results, race.janitor_reads, strict=True):
            assert result.failed == 0 and not result.stopped_early, result
            assert result.expired + result.skipped + result.busy == read, (result, read)
    assert_reconciled(world.engine, since=EARLIEST, tenant_id=world.tenant_id, now=now)
    return seen


# ---- C-5 / F-66: two humans, different keys ------------------------------------------------


@pytest.mark.parametrize(
    ("first", "second"), [("approve", "approve"), ("approve", "deny"), ("deny", "deny")]
)
def test_c5_two_approvers_on_every_request_exactly_one_transition_wins(
    race: Race, first: Op, second: Op
) -> None:
    callers = [race.caller(first), race.caller(second)]
    race.run(callers)

    seen = _verify(race, callers, now=DECIDED, inline_expiry=False)
    assert seen[f"{first}_won"] + (seen[f"{second}_won"] if second != first else 0) == REQUESTS
    refused = "APPROVED" if first == second == "approve" else "DENIED" if first == second else None
    if refused is not None:
        assert seen[f"refused_{refused}"] == REQUESTS
    else:
        assert seen["refused_APPROVED"] + seen["refused_DENIED"] == REQUESTS
        assert seen["approve_won"] and seen["deny_won"], ("one side never won", seen)
    print(f"M4-08 {first}/{second}: {dict(sorted(seen.items()))}")


# ---- F-62: one human, the same key, twice at once -------------------------------------------


@pytest.mark.parametrize("op", ["approve", "deny"])
def test_f62_the_same_key_twice_at_once_is_one_transition_and_a_byte_identical_replay(
    race: Race, op: Op
) -> None:
    human = _add_approver(race.world)
    callers = [race.caller(op, human=human, key="same"), race.caller(op, human=human, key="same")]
    race.run(callers)

    seen = _verify(race, callers, now=DECIDED, inline_expiry=False)
    assert seen[f"{op}_won"] == REQUESTS
    replays = sum(1 for c in callers for o in c.outcomes.values() if o.replayed)
    assert replays == REQUESTS  # never a 409 for the same key and body


# ---- F-67: approve / deny racing the janitor -----------------------------------------------


OPS = [("approve",), ("deny",), ("approve", "deny")]


@pytest.mark.parametrize("ops", OPS, ids=["approve", "deny", "approve+deny"])
def test_f67_at_the_deadline_every_call_is_refused_expired_and_each_hold_expires_once(
    race: Race, ops: tuple[Op, ...]
) -> None:
    callers = [race.caller(op, at=DEADLINE) for op in ops]
    race.run(callers, janitor_at=DEADLINE)
    race.follow_up_pass(DEADLINE)  # a busy candidate is expired by the call or the next tick

    seen = _verify(race, callers, now=DEADLINE, inline_expiry=True)
    assert seen["refused_EXPIRED"] == REQUESTS * len(ops)  # no call ever won past the deadline
    assert race.world.reserved() == 0
    assert race.janitor_results[-1].expired == 0  # nothing was left for the next tick
    # The race overlapped: some requests were expired by the call itself (A3), some by the pass.
    assert seen["expired_by_approval_call_after_nothing"], seen
    assert seen["expired_by_janitor_after_nothing"], seen
    print(f"M4-08 at deadline {ops}: {dict(sorted(seen.items()))} {race.janitor_results}")


@pytest.mark.parametrize("ops", OPS, ids=["approve", "deny", "approve+deny"])
def test_f67_a_microsecond_before_the_deadline_the_call_or_the_janitor_wins_never_both(
    race: Race, ops: tuple[Op, ...]
) -> None:
    callers = [race.caller(op, at=JUST_BEFORE) for op in ops]
    race.run(callers, janitor_at=DEADLINE)
    # An APPROVED request is still open: the next tick at the deadline expires it with its hold.
    race.follow_up_pass(DEADLINE)

    seen = _verify(race, callers, now=DEADLINE, inline_expiry=False)
    # Whatever the interleaving, every hold has left HELD exactly once.
    assert race.world.reserved() == 0
    # The race overlapped: the callers won some requests and the janitor reached others first.
    assert seen["approve_won"] + seen["deny_won"], seen
    assert seen["expired_by_janitor_after_nothing"], seen
    if ops == ("approve",):  # an APPROVED request still expires at its deadline (§18.4)
        assert seen["expired_by_janitor_after_approve"] == seen["approve_won"], seen
    print(f"M4-08 before deadline {ops}: {dict(sorted(seen.items()))} {race.janitor_results}")
