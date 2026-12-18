"""QA M4-09: Hypothesis state machine of purchase requests through approval, denial and expiry,
against real PostgreSQL (DATA_MODEL §18.4 transition table, §18.7 A2-A14, §18.8, §18.9, §18.10;
ADR-101, ADR-102, ADR-107, ADR-109; FAILURE_MATRIX F-65, F-68, F-71, F-76).

Lives in ``tests/concurrency`` because CI collects that directory (a ``tests/property`` directory
would never run there). Use-case level, single thread: the races are M4-08's
(``test_approval_races.py``); this machine explores orders.

Each example is one fresh tenant (``tests/integration/test_approve_deny.World``: an agent with a
credential, a human approver, an INR policy) and a random sequence of:

- create: the real ``CreatePurchaseRequest`` (TTL 3600 s) with amounts below, at and above the
  approval threshold and above the per-transaction maximum;
- approve / deny: the real use cases with a fresh key, on *any* request of the tenant, open or
  terminal, created denied or not;
- replay: a successful approve/deny again with its key (byte-identical within 24 h, F-65;
  ``409 purchase_request_not_pending`` after the record's 24 h);
- janitor tick: a real ``expire_purchase_requests`` pass narrowed to the tenant;
- clock advance (crossing deadlines, the UTC midnight and the 24 h replay window);
- policy change: a new version from the real ``CreatePolicyVersion`` with another daily limit or
  per-transaction maximum (raising or lowering);
- agent suspend / resume / revoke (as the admin endpoints write it: status, ``revoked_at``);
- reopen attempts as the table owner, outside every use case (F-76): a terminal request or a
  terminal reservation set back to an open state must be refused by the trigger.

A pure model predicts every outcome. After every step: every request, reservation and bucket
equals the model; every observed change since the previous step is in the §18.4 table (no
terminal row reopens, no reservation leaves ``HELD`` twice); approvals and audit rows per request
are exactly the model's; reconciliation (a)-(d) at the machine's clock is empty.

Reproducible: ``derandomize=True`` and ``database=None`` make Hypothesis generate the same
examples on every run; ``print_blob=True`` prints a reproduction blob for any failure.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from hypothesis import HealthCheck
from hypothesis import settings as hypothesis_settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)
from psycopg import errors

from agentpay.application.errors import AgentRevokedError, PurchaseRequestNotPendingError
from agentpay.application.expire_purchase_requests import expire_purchase_requests
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.ids import UuidV7Generator
from tests.integration.conftest import PostgresInstance, app
from tests.integration.test_approve_deny import EARLIEST, TTL, World
from tests.integration.test_reconciliation import assert_reconciled
from tests.integration.test_request_expiry import TenantStore

__all__ = ["app"]  # fixture, re-exported for this module

pytestmark = pytest.mark.integration

THRESHOLD = 2_500_000
MAXIMUMS = st.sampled_from([4_000_000, 8_000_000])
# Mostly generous, so most creations hold budget and approvals have something to act on; the
# tight cases come from change_then_approve and from holds piling up under 6 000 000.
DAILIES = st.sampled_from([6_000_000, 15_000_000, 40_000_000, 100_000_000])
AMOUNTS = st.sampled_from(
    [1_000_000, THRESHOLD, THRESHOLD + 1, 3_000_000, 4_000_000, 4_000_001, 8_000_000, 8_000_001]
)
STEPS = st.sampled_from([1, 600, 1_800, TTL - 1, TTL, 4 * 3_600, 12 * 3_600, 24 * 3_600])
# 23:00 UTC: a few advances cross midnight, so holds live in two daily buckets.
START = datetime(2026, 12, 18, 23, 0, tzinfo=UTC)
RECORD_LIFETIME = timedelta(hours=24)
CHANGES = ("suspend", "maximum_below", "daily_below", "daily_exact")

PROPERTY_SETTINGS = hypothesis_settings(
    max_examples=100,
    stateful_step_count=50,
    derandomize=True,
    database=None,
    deadline=None,
    print_blob=True,
    # Every step is several real database round trips; slowness is expected.
    suppress_health_check=[HealthCheck.too_slow],
)

OPEN = frozenset({"PENDING_APPROVAL", "APPROVED"})
TERMINAL = frozenset({"DENIED", "EXPIRED"})
REQUEST_MOVES = frozenset(
    {
        ("PENDING_APPROVAL", "APPROVED"),
        ("PENDING_APPROVAL", "DENIED"),
        ("PENDING_APPROVAL", "EXPIRED"),
        ("APPROVED", "EXPIRED"),
    }
)
HOLD_MOVES = frozenset({("HELD", "RELEASED"), ("HELD", "EXPIRED")})  # COMMITTED is M5's


@dataclass
class ModelRequest:
    amount: int
    status: str
    expires_at: datetime | None
    period: date
    hold: str | None  # None: created denied, no reservation
    approval: tuple[str, str] | None = None  # (action, outcome)
    audit: Counter[str] = field(default_factory=Counter)
    hold_audit: Counter[str] = field(default_factory=Counter)


@dataclass(frozen=True)
class Call:
    op: str
    key: str
    request_id: uuid.UUID
    body: bytes
    at: datetime


class ApprovalMachine(RuleBasedStateMachine):
    db: psycopg.Connection
    migrator: psycopg.Connection
    engine: sa.Engine
    seen: Counter[str]
    """What the run exercised, across all examples; the test fails if a path never ran."""

    def __init__(self) -> None:
        super().__init__()
        self.world = World(self.engine, self.db)
        self.tenant_id = self.world.tenant_id
        self.world.clock.current = START
        self.store = TenantStore(SqlPurchaseRequestExpiryStore(self.engine), {self.tenant_id})
        self.maximum = 8_000_000
        self.daily = 15_000_000  # World's first version
        self.agent = "ACTIVE"
        self.requests: dict[uuid.UUID, ModelRequest] = {}
        self.order: list[uuid.UUID] = []
        self.reserved: dict[date, int] = {}
        self.calls: list[Call] = []
        self.changes = 0
        self.previous: tuple[dict[Any, str], dict[Any, str]] = ({}, {})

    # ---- helpers ---------------------------------------------------------------------------

    @property
    def now(self) -> datetime:
        return self.world.clock.current

    def _pick(self, data: st.DataObject) -> uuid.UUID:
        """Half the time a pending request (so transitions happen often); otherwise any."""
        pending = [r for r in self.order if self.requests[r].status == "PENDING_APPROVAL"]
        if pending and data.draw(st.booleans()):
            return data.draw(st.sampled_from(pending))
        return data.draw(st.sampled_from(self.order))

    def _close_hold(self, request: ModelRequest, to: str) -> None:
        assert request.hold == "HELD"
        request.hold = to
        self.reserved[request.period] -= request.amount
        if to == "EXPIRED":
            request.hold_audit["reservation.expired"] += 1

    def _expire(self, request: ModelRequest, source: str) -> None:
        self.seen[f"expired_{request.status}_by_{source}"] += 1
        request.status = "EXPIRED"
        request.audit["purchase_request.expired"] += 1
        if request.hold == "HELD":
            self._close_hold(request, "EXPIRED")

    # ---- rules ----------------------------------------------------------------------------

    @initialize()
    def configure(self) -> None:
        self.previous = self._snapshot()

    @precondition(lambda self: self.agent != "REVOKED")
    @rule(amount=AMOUNTS)
    def create(self, amount: int) -> None:
        request_id = self.world.purchase(amount)
        status = self.world.request(request_id)["status"]
        period = self.now.date()
        expires_at = self.now + timedelta(seconds=TTL)
        if self.agent == "SUSPENDED" or amount > self.maximum:
            expected, hold = "DENIED", None
            self.seen["created_denied_by_policy"] += 1
        elif self.reserved.get(period, 0) + amount > self.daily:
            expected, hold = "DENIED", None
            self.seen["created_denied_by_budget"] += 1
        else:
            expected = "PENDING_APPROVAL" if amount > THRESHOLD else "APPROVED"
            hold = "HELD"
            self.reserved[period] = self.reserved.get(period, 0) + amount
            self.seen[f"created_{expected}"] += 1
            if period != START.date():
                self.seen["second_utc_day"] += 1
        assert status == expected, (status, expected, amount, self.agent)
        self.requests[request_id] = ModelRequest(
            amount, expected, None if hold is None else expires_at, period, hold
        )
        self.order.append(request_id)

    def _act(self, op: str, request_id: uuid.UUID, key: str) -> None:
        model = self.requests[request_id]
        use_case = self.world.approve_use_case if op == "approve" else self.world.deny_use_case
        try:
            result = use_case(self.world.approver, request_id, key, None)
        except PurchaseRequestNotPendingError as refused:
            outcome: tuple[str, str] = ("not_pending", refused.status.value)
        else:
            assert not result.replayed
            outcome = ("ok", json.loads(result.body)["status"])
            self.calls.append(Call(op, key, request_id, result.body, self.now))

        if model.status != "PENDING_APPROVAL":
            # A2: whatever it is now, including APPROVED past its deadline (the janitor's job).
            assert outcome == ("not_pending", model.status), (outcome, model)
            self.seen[f"{op}_refused_{model.status}"] += 1
            return
        assert model.expires_at is not None
        if self.now >= model.expires_at:
            # A3: the call expires it itself and is refused (F-68).
            assert outcome == ("not_pending", "EXPIRED"), (outcome, model)
            self._expire(model, "call")
            return
        if op == "deny":
            assert outcome == ("ok", "DENIED"), outcome
            model.status, model.approval = "DENIED", ("DENY", "DENIED")
            model.audit["approval.denied"] += 1
            self._close_hold(model, "RELEASED")
            self.seen["denied"] += 1
            return
        hard = self.agent != "ACTIVE" or model.amount > self.maximum
        fits = self.reserved[model.period] <= self.daily  # B': the hold is already counted
        if hard or not fits:
            assert outcome == ("ok", "DENIED"), (outcome, model, self.agent, self.daily)
            model.status, model.approval = "DENIED", ("APPROVE", "DENIED")
            model.audit["approval.revalidation_denied"] += 1
            self._close_hold(model, "RELEASED")
            self.seen[f"revalidation_denied_{'hard' if hard else 'budget'}"] += 1
        else:
            assert outcome == ("ok", "APPROVED"), (outcome, model, self.agent, self.daily)
            model.status, model.approval = "APPROVED", ("APPROVE", "APPROVED")
            model.audit["approval.approved"] += 1
            self.seen["approved"] += 1
            if self.reserved[model.period] == self.daily:
                self.seen["approved_at_budget_boundary"] += 1

    @precondition(lambda self: bool(self.order))
    @rule(data=st.data())
    def approve(self, data: st.DataObject) -> None:
        self._act("approve", self._pick(data), f"approve-{uuid.uuid4().hex[:20]}")

    @precondition(lambda self: bool(self.order))
    @rule(data=st.data())
    def deny(self, data: st.DataObject) -> None:
        self._act("deny", self._pick(data), f"deny-{uuid.uuid4().hex[:20]}")

    @precondition(lambda self: bool(self.calls))
    @rule(data=st.data())
    def replay(self, data: st.DataObject) -> None:
        # Half the time, when there is one, a call whose request has expired since (F-65).
        since_expired = [c for c in self.calls if self.requests[c.request_id].status == "EXPIRED"]
        pool = since_expired if since_expired and data.draw(st.booleans()) else self.calls
        call = data.draw(st.sampled_from(pool))
        model = self.requests[call.request_id]
        use_case = self.world.approve_use_case if call.op == "approve" else self.world.deny_use_case
        if self.now >= call.at + RECORD_LIFETIME:
            # F-65: past 24 h the key is absent; the request is no longer pending, so the
            # fresh call is refused with its current status and never decides twice.
            with pytest.raises(PurchaseRequestNotPendingError) as refused:
                use_case(self.world.approver, call.request_id, call.key, None)
            assert refused.value.status.value == model.status
            self.seen["replay_after_24h_refused"] += 1
            return
        result = use_case(self.world.approver, call.request_id, call.key, None)
        assert (result.replayed, result.body) == (True, call.body)
        self.seen["replay" if model.status != "EXPIRED" else "replay_after_expiry"] += 1

    @rule()
    def janitor(self) -> None:
        result = expire_purchase_requests(
            self.store, self.world.clock, UuidV7Generator(), correlation_id="qa-m4-09"
        )
        due = [
            m
            for m in self.requests.values()
            if m.status in OPEN and m.expires_at is not None and m.expires_at <= self.now
        ]
        assert (result.expired, result.skipped, result.busy, result.failed) == (len(due), 0, 0, 0)
        for model in due:
            self._expire(model, "janitor")

    @rule(seconds=STEPS)
    def advance(self, seconds: int) -> None:
        self.world.clock.current += timedelta(seconds=seconds)

    @rule(
        data=st.data(),
        kind=st.sampled_from(["policy", "suspend", "resume", "revoke", "reopen_as_owner"]),
    )
    def disturb(self, data: st.DataObject, kind: str) -> None:
        """Policy changes, agent status changes and owner-level reopen attempts, folded into one
        rule so that, among uniformly chosen rules, they do not crowd out create, approve, deny,
        replay, janitor and clock moves."""
        if kind == "policy":
            self.change_policy(data.draw(DAILIES), data.draw(MAXIMUMS))
        elif kind == "suspend" and self.agent == "ACTIVE":
            self.suspend()
        elif kind == "resume" and self.agent == "SUSPENDED":
            self.resume()
        elif kind == "revoke" and self.agent != "REVOKED" and len(self.order) >= 4:
            self._set_agent("REVOKED")
            self.seen["agent_revoked"] += 1
        elif kind == "reopen_as_owner":
            self.reopen_as_owner(data, data.draw(st.sampled_from(["PENDING_APPROVAL", "APPROVED"])))

    def change_policy(self, daily: int, maximum: int) -> None:
        if (daily, maximum) == (self.daily, self.maximum):
            return  # an identical document makes no new version
        if self.agent == "REVOKED":
            # A revoked agent's policy is frozen (M2); nothing is written.
            with pytest.raises(AgentRevokedError):
                self.world.policy(maximum=maximum, threshold=THRESHOLD, daily=daily)
            self.seen["policy_refused_revoked"] += 1
            return
        if daily < self.daily or maximum < self.maximum:
            self.seen["policy_lowered"] += 1
        self.world.policy(maximum=maximum, threshold=THRESHOLD, daily=daily)
        self.daily, self.maximum = daily, maximum

    def _actionable(self) -> list[uuid.UUID]:
        return [
            r
            for r in self.order
            if self.requests[r].status == "PENDING_APPROVAL"
            and self.now < (self.requests[r].expires_at or self.now)
        ]

    @precondition(lambda self: self.agent != "REVOKED" and bool(self._actionable()))
    @rule(data=st.data())
    def change_then_approve(self, data: st.DataObject) -> None:
        """One change while a request is pending, then its approval (A6, A10, A12 and the B'
        boundary, F-13, F-71): random rule orders alone rarely line these up. The agent and
        the maximum are first put back where they allow the request, so the change under test
        is the only reason for the outcome. The change kind is a function of the example's own
        state (never of other examples, which would make generation inconsistent), so the kinds
        spread across examples instead of following Hypothesis's preference among draws."""
        change = CHANGES[(len(self.order) + self.changes) % len(CHANGES)]
        self.changes += 1
        request_id = data.draw(st.sampled_from(self._actionable()))
        model = self.requests[request_id]
        if self.agent == "SUSPENDED":
            self.resume()
        if self.maximum < model.amount:
            self.change_policy(self.daily, 8_000_000)
        if change == "suspend":
            self.suspend()
        elif change == "maximum_below":  # still >= the threshold: pending amounts exceed it
            self.change_policy(self.daily, model.amount - 1)
        else:
            # The hold is already inside reserved, so B' fits exactly at "daily_exact".
            daily = self.reserved[model.period] - (1 if change == "daily_below" else 0)
            if daily != self.daily:
                self.change_policy(daily, self.maximum)
        self._act("approve", request_id, f"approve-{uuid.uuid4().hex[:20]}")

    def _set_agent(self, status: str) -> None:
        revoked_at = self.now if status == "REVOKED" else None
        self.db.execute(
            "UPDATE agentpay.agents SET status = %s, revoked_at = %s, updated_at = %s"
            " WHERE id = %s",
            (status, revoked_at, self.now, self.world.agent_id),
        )
        self.agent = status

    def suspend(self) -> None:
        self._set_agent("SUSPENDED")
        self.seen["agent_suspended"] += 1

    def resume(self) -> None:
        self._set_agent("ACTIVE")

    def reopen_as_owner(self, data: st.DataObject, to: str) -> None:
        # F-76: outside every use case, as the table owner; the trigger must refuse it.
        closed = [r for r in self.order if self.requests[r].status in TERMINAL]
        held_closed = [r for r in self.order if self.requests[r].hold in {"RELEASED", "EXPIRED"}]
        if not closed and not held_closed:
            return
        if closed and (not held_closed or data.draw(st.booleans())):
            request_id = data.draw(st.sampled_from(closed))
            with pytest.raises(errors.CheckViolation) as refused:
                self.migrator.execute(
                    "UPDATE agentpay.purchase_requests SET status = %s WHERE id = %s",
                    (to, request_id),
                )
            assert refused.value.diag.constraint_name == "purchase_requests_terminal"
            self.seen["reopen_request_refused"] += 1
        else:
            request_id = data.draw(st.sampled_from(held_closed))
            with pytest.raises(errors.CheckViolation) as refused:
                self.migrator.execute(
                    "UPDATE agentpay.spending_reservations SET status = 'HELD', closed_at = NULL"
                    " WHERE purchase_request_id = %s",
                    (request_id,),
                )
            assert refused.value.diag.constraint_name == "spending_reservations_terminal"
            self.seen["reopen_hold_refused"] += 1

    # ---- invariants -----------------------------------------------------------------------

    def _snapshot(self) -> tuple[dict[Any, str], dict[Any, str]]:
        requests: dict[Any, str] = dict(
            self.db.execute(
                "SELECT id, status FROM agentpay.purchase_requests WHERE tenant_id = %s",
                (self.tenant_id,),
            ).fetchall()
        )
        holds: dict[Any, str] = dict(
            self.db.execute(
                "SELECT purchase_request_id, status FROM agentpay.spending_reservations"
                " WHERE tenant_id = %s",
                (self.tenant_id,),
            ).fetchall()
        )
        return requests, holds

    def _only_table_transitions(self, requests: dict[Any, str], holds: dict[Any, str]) -> None:
        old_requests, old_holds = self.previous
        for request_id, status in requests.items():
            before = old_requests.get(request_id)
            if before is None:
                assert status in {"PENDING_APPROVAL", "APPROVED", "DENIED"}  # born states
            elif before != status:
                assert (before, status) in REQUEST_MOVES, (request_id, before, status)
        assert set(old_requests) <= set(requests)
        for request_id, status in holds.items():
            before = old_holds.get(request_id)
            if before is None:
                assert status == "HELD"  # ADR-097: born HELD
            elif before != status:
                assert (before, status) in HOLD_MOVES, (request_id, before, status)
        self.previous = (requests, holds)

    @invariant()
    def database_equals_model(self) -> None:
        """One snapshot per step: first every change since the last step must be a §18.4 move,
        then every row must equal the model."""
        requests, holds = self._snapshot()
        self._only_table_transitions(requests, holds)
        assert requests == {r: m.status for r, m in self.requests.items()}
        assert holds == {r: m.hold for r, m in self.requests.items() if m.hold is not None}
        buckets = {
            period: (reserved, committed)
            for period, reserved, committed in self.db.execute(
                "SELECT budget_period, reserved_minor, committed_minor FROM agentpay.budget_buckets"
                " WHERE tenant_id = %s",
                (self.tenant_id,),
            ).fetchall()
        }
        for period in set(buckets) | set(self.reserved):
            assert buckets.get(period, (0, 0)) == (self.reserved.get(period, 0), 0), period
        approvals = {
            row[0]: (row[1], row[2])
            for row in self.db.execute(
                "SELECT purchase_request_id, action, outcome FROM agentpay.approvals"
                " WHERE tenant_id = %s",
                (self.tenant_id,),
            ).fetchall()
        }
        assert approvals == {r: m.approval for r, m in self.requests.items() if m.approval}
        audit: dict[uuid.UUID, Counter[str]] = {}
        for resource_id, action in self.db.execute(
            "SELECT resource_id, action FROM agentpay.audit_events WHERE tenant_id = %s"
            " AND action NOT IN ('policy.version_created', 'purchase_request.created')",
            (self.tenant_id,),
        ).fetchall():
            audit.setdefault(resource_id, Counter())[action] += 1
        hold_ids: dict[uuid.UUID, uuid.UUID] = dict(
            self.db.execute(
                "SELECT purchase_request_id, id FROM agentpay.spending_reservations"
                " WHERE tenant_id = %s",
                (self.tenant_id,),
            ).fetchall()
        )
        expected: dict[uuid.UUID, Counter[str]] = {}
        for request_id, model in self.requests.items():
            if model.audit:
                expected[request_id] = model.audit
            if model.hold_audit:
                expected[hold_ids[request_id]] = model.hold_audit
        assert audit == expected

    @invariant()
    def reconciled(self) -> None:
        assert_reconciled(self.engine, since=EARLIEST, tenant_id=self.tenant_id, now=self.now)

    def teardown(self) -> None:
        # Leave nothing open for other files' janitor passes: expire everything still open.
        self.world.clock.current = self.now + timedelta(days=2)
        result = expire_purchase_requests(
            self.store, self.world.clock, UuidV7Generator(), correlation_id="qa-m4-09"
        )
        assert result.failed == 0


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


def test_m4_09_no_terminal_request_or_hold_reopens_and_the_database_equals_the_model(
    engine: sa.Engine, app: psycopg.Connection, migrator: psycopg.Connection
) -> None:
    app.autocommit = True
    ApprovalMachine.db = app
    ApprovalMachine.migrator = migrator
    ApprovalMachine.engine = engine
    ApprovalMachine.seen = Counter()
    run_state_machine_as_test(ApprovalMachine, settings=PROPERTY_SETTINGS)

    # A run that never reached a path proved nothing about it.
    required = {
        "created_PENDING_APPROVAL", "created_APPROVED", "created_denied_by_policy",
        "created_denied_by_budget", "second_utc_day", "approved", "denied",
        "approved_at_budget_boundary",
        "revalidation_denied_hard", "revalidation_denied_budget",
        "approve_refused_APPROVED", "approve_refused_DENIED", "approve_refused_EXPIRED",
        "deny_refused_APPROVED", "deny_refused_DENIED", "deny_refused_EXPIRED",
        "expired_PENDING_APPROVAL_by_call", "expired_PENDING_APPROVAL_by_janitor",
        "expired_APPROVED_by_janitor", "replay", "replay_after_expiry",
        "replay_after_24h_refused", "policy_lowered", "agent_suspended", "agent_revoked",
        "reopen_request_refused", "reopen_hold_refused",
    }  # fmt: skip
    missing = {name for name in required if ApprovalMachine.seen[name] == 0}
    assert not missing, (missing, ApprovalMachine.seen)
    print(f"M4-09 coverage: {dict(sorted(ApprovalMachine.seen.items()))}")
