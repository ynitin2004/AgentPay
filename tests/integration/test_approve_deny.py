"""Approve and deny against real PostgreSQL as ``agentpay_app``, at use-case level (task M4-04b;
DATA_MODEL §18.7 A2-A15, §18.8, §18.11-§18.13; API_SPEC §16.3, §16.4, §16.7; F-61, F-65, F-68,
F-74, F-75).

Purchases and policy versions are made by the real use cases, so every request has a real
snapshot, reservation and bucket. Every outcome is read back from the database: the request,
its reservation, the bucket counters, the approval row, the human idempotency record and the
audit rows; reconciliation (a)-(d) runs with the test's clock after each test that leaves a
consistent database. A7 (no policy) cannot be reached here: policies are never deleted and the
application role has no ``DELETE`` on them; its row is covered by tests/unit/test_approve_deny.py.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg.rows import dict_row

from agentpay.application.approval_transaction import APPROVE_OPERATION, DENY_OPERATION
from agentpay.application.approve_purchase_request import ApprovePurchaseRequest
from agentpay.application.context import AdminContext, AgentContext, ApproverContext
from agentpay.application.create_policy_version import (
    CreatePolicyVersion,
    PolicyDraft,
    PolicyLimitInput,
)
from agentpay.application.create_purchase_request import CreatePurchaseRequest, PurchaseDraft
from agentpay.application.deny_purchase_request import DenyPurchaseRequest
from agentpay.application.errors import (
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvariantViolationError,
    PurchaseRequestBusyError,
    PurchaseRequestNotFoundError,
    PurchaseRequestNotPendingError,
)
from agentpay.application.purchase_views import PurchaseRequestView
from agentpay.audit.records import Actor
from agentpay.domain.purchase import PurchaseStatus
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator

from .conftest import PostgresInstance
from .test_reconciliation import assert_reconciled
from .test_request_expiry import _insert

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
LATER = NOW + timedelta(minutes=5)
DECIDED = NOW + timedelta(minutes=20)
DEADLINE = NOW + timedelta(hours=1)
EARLIEST = NOW - timedelta(days=1)
TTL = 3600
AMOUNT = 3_000_000
DAILY = 15_000_000
MERCHANT = "merchant-flipkart-demo"
OTHER_MERCHANT = "merchant-amazon-demo"
KEY = "approve-key-1"


class Clock:
    def __init__(self) -> None:
        self.current = NOW

    def now(self) -> datetime:
        return self.current


def _render(view: PurchaseRequestView) -> bytes:
    approval = view.approval
    return json.dumps(
        {
            "request_id": str(view.request_id),
            "status": view.status.value,
            "updated_at": view.updated_at.isoformat(),
            "reservation": None if view.reservation is None else view.reservation.status.value,
            "approval": None
            if approval is None
            else {
                "approval_id": str(approval.approval_id),
                "action": approval.action.value,
                "outcome": approval.outcome.value,
                "note": approval.note,
                "revalidation": None
                if approval.revalidation is None
                else {
                    "decision": approval.revalidation.decision.value,
                    "reason_codes": [c.value for c in approval.revalidation.reason_codes],
                    "policy_version": approval.revalidation.policy_version,
                },
            },
        },
        sort_keys=True,
    ).encode()


class World:
    """One tenant: an agent with a current credential, a human who is tenant admin and
    approver, an INR policy, and the use cases wired to PostgreSQL."""

    def __init__(self, engine: sa.Engine, app: psycopg.Connection) -> None:
        self.engine = engine
        self.conn = app
        self.clock = Clock()
        self.tenant_id, self.agent_id, self.credential_id, self.human_id = (
            uuid.uuid4() for _ in range(4)
        )
        with app.transaction():
            _insert(app, "tenants", {"id": self.tenant_id,
                                     "name": f"approve-{self.tenant_id.hex[:12]}",
                                     "status": "ACTIVE", "created_at": EARLIEST})  # fmt: skip
            _insert(app, "agents", {"id": self.agent_id, "tenant_id": self.tenant_id,
                                    "name": f"approve-{self.agent_id.hex[:12]}",
                                    "status": "ACTIVE", "created_at": EARLIEST,
                                    "updated_at": EARLIEST, "revoked_at": None})  # fmt: skip
            _insert(app, "agent_credentials", {"id": self.credential_id,
                                               "tenant_id": self.tenant_id,
                                               "agent_id": self.agent_id,
                                               "credential_hash": uuid.uuid4().bytes * 2,
                                               "hash_key_id": "k1",
                                               "scopes": ["purchase:create"],
                                               "created_at": EARLIEST,
                                               "expires_at": EARLIEST + timedelta(days=30),
                                               })  # fmt: skip
            _insert(app, "human_principals", {"id": self.human_id,
                                              "issuer": "https://issuer.example.test",
                                              "subject": f"approver-{self.human_id.hex[:12]}",
                                              "created_at": EARLIEST,
                                              "updated_at": EARLIEST})  # fmt: skip
            _insert(app, "tenant_memberships", {"id": uuid.uuid4(), "tenant_id": self.tenant_id,
                                                "human_principal_id": self.human_id,
                                                "tenant_admin": True, "approver": True,
                                                "created_at": EARLIEST,
                                                "updated_at": EARLIEST})  # fmt: skip
        factory = sql_unit_of_work_factory(engine)
        ids = UuidV7Generator()
        self.approver = ApproverContext(self.tenant_id, self.human_id, "cid-approve")
        self.approve_use_case = ApprovePurchaseRequest(factory, self.clock, ids, _render)
        self.deny_use_case = DenyPurchaseRequest(factory, self.clock, ids, _render)
        self._create = CreatePurchaseRequest(
            factory, self.clock, ids, _render, reservation_ttl_seconds=TTL
        )
        self._policy = CreatePolicyVersion(factory, self.clock, ids)
        self.version = 0
        self.policy()

    def policy(
        self,
        *,
        maximum: int = 8_000_000,
        threshold: int = 2_500_000,
        daily: int = DAILY,
        currency: str = "INR",
        allowed: tuple[str, ...] = (MERCHANT, OTHER_MERCHANT),
        blocked: tuple[str, ...] = (),
        valid_until: datetime | None = None,
    ) -> uuid.UUID:
        result = self._policy(
            AdminContext(self.tenant_id, Actor.human(self.human_id), "cid-policy"),
            self.agent_id,
            PolicyDraft(
                limits=(PolicyLimitInput(currency, maximum, threshold, daily),),
                allowed_merchants=allowed,
                blocked_merchants=blocked,
                valid_until=valid_until,
            ),
            base_version=self.version or None,
        )
        self.version += 1
        return result.view.policy_version_id

    def purchase(self, amount: int = AMOUNT) -> uuid.UUID:
        created = self._create(
            AgentContext(self.tenant_id, self.agent_id, self.credential_id, "cid-create"),
            f"create-{uuid.uuid4().hex[:16]}",
            PurchaseDraft(
                merchant_id=MERCHANT,
                amount_minor=amount,
                currency="INR",
                purpose="Replacement laptop",
            ),
        )
        return created.request_id

    def approve(self, request_id: uuid.UUID, key: str = KEY, note: str | None = None) -> Any:
        self.clock.current = max(self.clock.current, DECIDED)
        return self.approve_use_case(self.approver, request_id, key, note)

    def deny(self, request_id: uuid.UUID, key: str = KEY, note: str | None = None) -> Any:
        self.clock.current = max(self.clock.current, DECIDED)
        return self.deny_use_case(self.approver, request_id, key, note)

    def set_agent(self, status: str) -> None:
        revoked = DECIDED - timedelta(minutes=1) if status == "REVOKED" else None
        self.conn.execute(
            "UPDATE agentpay.agents SET status = %s, revoked_at = %s, updated_at = %s"
            " WHERE id = %s",
            (status, revoked, DECIDED - timedelta(minutes=1), self.agent_id),
        )

    def one(self, query: str, *params: object) -> dict[str, Any]:
        rows = self.rows(query, *params)
        assert len(rows) == 1, rows
        return rows[0]

    def rows(self, query: str, *params: object) -> list[dict[str, Any]]:
        with self.conn.cursor(row_factory=dict_row) as cursor:
            return cursor.execute(query, params).fetchall()  # type: ignore[arg-type]

    def request(self, request_id: uuid.UUID) -> dict[str, Any]:
        return self.one(
            "SELECT status, updated_at, expires_at FROM agentpay.purchase_requests WHERE id = %s",
            request_id,
        )

    def reservation(self, request_id: uuid.UUID) -> dict[str, Any]:
        return self.one(
            "SELECT id, status, closed_at, expires_at FROM agentpay.spending_reservations"
            " WHERE purchase_request_id = %s",
            request_id,
        )

    def reserved(self) -> int:
        row = self.one(
            "SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets"
            " WHERE tenant_id = %s",
            self.tenant_id,
        )
        assert row["committed_minor"] == 0
        return int(row["reserved_minor"])

    def approvals(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT * FROM agentpay.approvals WHERE tenant_id = %s ORDER BY decided_at, id",
            self.tenant_id,
        )

    def records(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT * FROM agentpay.idempotency_records"
            " WHERE tenant_id = %s AND human_principal_id IS NOT NULL ORDER BY created_at, id",
            self.tenant_id,
        )

    def audit(self, action: str) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT * FROM agentpay.audit_events WHERE tenant_id = %s AND action = %s"
            " ORDER BY created_at, id",
            self.tenant_id,
            action,
        )

    def snapshot(self) -> tuple[Any, ...]:
        t = self.tenant_id
        return (
            self.rows("SELECT id, status, updated_at FROM agentpay.purchase_requests"
                      " WHERE tenant_id = %s ORDER BY id", t),
            self.rows("SELECT id, status, closed_at FROM agentpay.spending_reservations"
                      " WHERE tenant_id = %s ORDER BY id", t),
            self.rows("SELECT reserved_minor, committed_minor, updated_at"
                      " FROM agentpay.budget_buckets WHERE tenant_id = %s ORDER BY id", t),
            self.rows("SELECT id FROM agentpay.approvals WHERE tenant_id = %s", t),
            self.rows("SELECT id FROM agentpay.idempotency_records"
                      " WHERE tenant_id = %s ORDER BY id", t),
            self.rows("SELECT id FROM agentpay.audit_events WHERE tenant_id = %s ORDER BY id", t),
        )  # fmt: skip

    def reconciled(self) -> None:
        assert_reconciled(
            self.engine, since=EARLIEST, tenant_id=self.tenant_id, now=self.clock.current
        )


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def world(engine: sa.Engine, app: psycopg.Connection) -> World:
    app.autocommit = True
    return World(engine, app)


def _assert_denied_and_released(
    world: World, request_id: uuid.UUID, before: int, codes: list[str]
) -> None:
    assert world.request(request_id)["status"] == "DENIED"
    hold = world.reservation(request_id)
    assert (hold["status"], hold["closed_at"]) == ("RELEASED", DECIDED)
    assert world.reserved() == before - AMOUNT
    [approval] = world.approvals()
    assert (approval["action"], approval["outcome"]) == ("APPROVE", "DENIED")
    assert approval["revalidation_decision"] == "DENY"
    assert approval["revalidation_reason_codes"] == codes
    [audit] = world.audit("approval.revalidation_denied")
    assert audit["metadata"]["revalidation_reason_codes"] == codes
    assert audit["metadata"]["reservation_status"] == "RELEASED"
    assert world.audit("approval.approved") == []
    world.reconciled()


# ---- A13, A14 --------------------------------------------------------------------------------


def test_a13_approve_commits_request_approval_audit_and_stored_response_together(
    world: World,
) -> None:
    request_id = world.purchase()
    version_id = world.one(
        "SELECT policy_version_id FROM agentpay.purchase_requests WHERE id = %s", request_id
    )["policy_version_id"]
    before = world.reserved()

    result = world.approve(request_id, note="Budgeted replacement, ticket 4411")

    assert result.replayed is False
    assert world.request(request_id) == {
        "status": "APPROVED", "updated_at": DECIDED, "expires_at": DEADLINE}  # fmt: skip
    hold = world.reservation(request_id)
    assert (hold["status"], hold["closed_at"], hold["expires_at"]) == ("HELD", None, DEADLINE)
    assert world.reserved() == before
    [approval] = world.approvals()
    assert {k: v for k, v in approval.items() if k != "id"} == {
        "tenant_id": world.tenant_id,
        "agent_id": world.agent_id,
        "purchase_request_id": request_id,
        "approver_id": world.human_id,
        "action": "APPROVE",
        "outcome": "APPROVED",
        "note": "Budgeted replacement, ticket 4411",
        "revalidation_decision": "REQUIRE_HUMAN_APPROVAL",
        "revalidation_reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        "revalidation_policy_version_id": version_id,
        "decided_at": DECIDED,
    }
    [audit] = world.audit("approval.approved")
    assert (audit["actor_type"], audit["actor_id"]) == ("human", world.human_id)
    assert (audit["resource_type"], audit["resource_id"]) == ("purchase_request", request_id)
    assert (audit["created_at"], audit["correlation_id"]) == (DECIDED, "cid-approve")
    assert audit["metadata"] == {
        "approval_id": str(approval["id"]),
        "action": "APPROVE",
        "outcome": "APPROVED",
        "reservation_id": str(hold["id"]),
        "reservation_status": "HELD",
        "revalidation_decision": "REQUIRE_HUMAN_APPROVAL",
        "revalidation_reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        "revalidation_policy_version_id": str(version_id),
    }
    assert "4411" not in json.dumps(audit["metadata"])
    [record] = world.records()
    assert (record["agent_id"], record["human_principal_id"]) == (None, world.human_id)
    assert (record["operation"], record["idempotency_key"]) == (APPROVE_OPERATION, KEY)
    assert record["resource_id"] == approval["id"]
    assert (record["response_status"], bytes(record["response_body"])) == (200, result.body)
    assert record["expires_at"] == DECIDED + timedelta(hours=24)
    assert json.loads(result.body)["approval"]["revalidation"]["policy_version"] == 1
    world.reconciled()


def test_a14_threshold_raised_to_the_amount_approves_as_authorize(world: World) -> None:
    request_id = world.purchase()
    world.clock.current = LATER
    version_id = world.policy(threshold=AMOUNT)
    world.approve(request_id)
    [approval] = world.approvals()
    assert (approval["outcome"], approval["revalidation_decision"]) == ("APPROVED", "AUTHORIZE")
    assert approval["revalidation_reason_codes"] == ["WITHIN_POLICY"]
    assert approval["revalidation_policy_version_id"] == version_id
    assert world.reservation(request_id)["status"] == "HELD"
    world.reconciled()


# ---- A5-A12 ----------------------------------------------------------------------------------


@pytest.mark.parametrize(("status", "code"), [("REVOKED", "AGENT_REVOKED"),
                                              ("SUSPENDED", "AGENT_SUSPENDED")])  # fmt: skip
def test_a5_a6_agent_revoked_or_suspended_while_pending(
    world: World, status: str, code: str
) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.set_agent(status)
    world.approve(request_id)
    _assert_denied_and_released(world, request_id, before, [code])


def test_a8_policy_expired_while_pending(world: World) -> None:
    world.clock.current = LATER
    world.policy(valid_until=NOW + timedelta(minutes=10))
    request_id = world.purchase()  # at LATER, under the still-valid version
    before = world.reserved()
    world.approve(request_id)
    _assert_denied_and_released(world, request_id, before, ["POLICY_EXPIRED"])


@pytest.mark.parametrize(
    ("change", "codes"),
    [
        ({"currency": "USD", "maximum": 400_000, "threshold": 400_000, "daily": 500_000},
         ["CURRENCY_NOT_ALLOWED"]),
        ({"allowed": (OTHER_MERCHANT,), "blocked": (MERCHANT,)}, ["MERCHANT_BLOCKED"]),
        ({"allowed": (OTHER_MERCHANT,)}, ["MERCHANT_NOT_ALLOWED"]),
        ({"maximum": AMOUNT - 1, "threshold": 1_000_000}, ["AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
        ({"maximum": AMOUNT - 1, "threshold": 1_000_000, "daily": 1},
         ["AMOUNT_EXCEEDS_TRANSACTION_MAX"]),
        ({"daily": AMOUNT - 1}, ["DAILY_LIMIT_EXCEEDED"]),
    ],
    ids=["a9-currency", "a10-blocked", "a10-not-allowed", "a11-maximum",
         "hard-code-hides-b-prime", "a12-daily-limit"],
)  # fmt: skip
def test_a9_to_a12_current_version_changed_while_pending(
    world: World, change: dict[str, Any], codes: list[str]
) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.clock.current = LATER
    version_id = world.policy(**change)
    world.approve(request_id)
    _assert_denied_and_released(world, request_id, before, codes)
    assert world.approvals()[0]["revalidation_policy_version_id"] == version_id


def test_a12_b_prime_admits_a_limit_equal_to_committed_plus_reserved(world: World) -> None:
    request_id = world.purchase()
    world.clock.current = LATER
    world.policy(daily=AMOUNT)
    world.approve(request_id)
    assert world.request(request_id)["status"] == "APPROVED"
    assert world.reserved() == AMOUNT
    world.reconciled()


# ---- A2, A3, A1 ------------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a2_not_pending_is_refused_with_the_current_status_and_nothing_written(
    world: World, action: str
) -> None:
    denied = world.purchase(amount=9_000_000)
    authorized = world.purchase(amount=1_000_000)
    decided = world.purchase()
    world.approve(decided, key="first")
    before = world.snapshot()
    call = world.approve if action == "approve" else world.deny
    for request_id, status in ((denied, PurchaseStatus.DENIED),
                               (authorized, PurchaseStatus.APPROVED),
                               (decided, PurchaseStatus.APPROVED)):  # fmt: skip
        with pytest.raises(PurchaseRequestNotPendingError) as raised:
            call(request_id)
        assert raised.value.status is status
    assert world.snapshot() == before
    world.reconciled()


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a3_past_deadline_commits_the_expiry_and_leaves_the_key_unused(
    world: World, action: str
) -> None:
    # F-68.
    request_id = world.purchase()
    before = world.reserved()
    world.clock.current = DEADLINE
    call = world.approve_use_case if action == "approve" else world.deny_use_case
    with pytest.raises(PurchaseRequestNotPendingError) as raised:
        call(world.approver, request_id, KEY, None)
    assert raised.value.status is PurchaseStatus.EXPIRED

    assert world.request(request_id) == {
        "status": "EXPIRED", "updated_at": DEADLINE, "expires_at": DEADLINE}  # fmt: skip
    hold = world.reservation(request_id)
    assert (hold["status"], hold["closed_at"]) == ("EXPIRED", DEADLINE)
    assert world.reserved() == before - AMOUNT
    assert world.approvals() == [] and world.records() == []
    [expired] = world.audit("purchase_request.expired")
    assert (expired["actor_type"], expired["actor_id"]) == ("system", None)
    assert expired["metadata"]["source"] == "approval_call"
    assert expired["metadata"]["reservation_status"] == "EXPIRED"
    assert len(world.audit("reservation.expired")) == 1

    with pytest.raises(PurchaseRequestNotPendingError) as again:
        call(world.approver, request_id, KEY, None)
    assert again.value.status is PurchaseStatus.EXPIRED
    assert len(world.audit("purchase_request.expired")) == 1
    assert world.records() == []
    world.reconciled()


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a1_unknown_or_other_tenants_request_is_not_found(
    world: World, engine: sa.Engine, app: psycopg.Connection, action: str
) -> None:
    foreign = World(engine, app).purchase()
    before = world.snapshot()
    call = world.approve if action == "approve" else world.deny
    for request_id in (uuid.uuid4(), foreign):
        with pytest.raises(PurchaseRequestNotFoundError):
            call(request_id)
    assert world.snapshot() == before


# ---- A4 --------------------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a4_pending_request_without_a_held_reservation_is_an_invariant_violation(
    world: World, postgres: PostgresInstance, action: str
) -> None:
    # F-75: corrupted as the migrator (no application path reaches it).
    request_id = world.purchase()
    with postgres.connect_migrator() as migrator:
        migrator.execute(
            "UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
            " WHERE purchase_request_id = %s",
            (NOW, request_id),
        )
        # Release the bucket counter too, as a real release would: only the request/reservation
        # pair is corrupt, so later tests that reconcile every bucket do not see this one.
        migrator.execute(
            "UPDATE agentpay.budget_buckets b"
            " SET reserved_minor = b.reserved_minor - r.amount_minor"
            " FROM agentpay.spending_reservations r WHERE r.purchase_request_id = %s"
            " AND b.tenant_id = r.tenant_id AND b.agent_id = r.agent_id"
            " AND b.budget_period = r.budget_period AND b.currency = r.currency",
            (request_id,),
        )
    before = world.snapshot()
    call = world.approve if action == "approve" else world.deny
    with pytest.raises(InvariantViolationError):
        call(request_id)
    assert world.snapshot() == before


# ---- A15: busy (F-61) ------------------------------------------------------------------------

_LOCKS = {
    "agent": "SELECT 1 FROM agentpay.agents WHERE id = %(agent)s FOR UPDATE",
    "request": "SELECT 1 FROM agentpay.purchase_requests WHERE id = %(request)s FOR UPDATE",
    "reservation": "SELECT 1 FROM agentpay.spending_reservations"
    " WHERE purchase_request_id = %(request)s FOR UPDATE",
    "bucket": "SELECT 1 FROM agentpay.budget_buckets WHERE agent_id = %(agent)s FOR UPDATE",
}


@pytest.mark.parametrize(
    ("action", "lock"),
    [("approve", "agent"), ("approve", "request"), ("approve", "reservation"),
     ("approve", "bucket"), ("deny", "request"), ("deny", "reservation"), ("deny", "bucket")],
)  # fmt: skip
def test_a15_a_lock_held_elsewhere_is_busy_with_nothing_changed_and_the_key_unused(
    world: World, postgres: PostgresInstance, action: str, lock: str
) -> None:
    request_id = world.purchase()
    before = world.snapshot()
    call = world.approve if action == "approve" else world.deny
    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(_LOCKS[lock], {"agent": world.agent_id, "request": request_id})
        with pytest.raises(PurchaseRequestBusyError):
            call(request_id)
        holder.rollback()
    assert world.snapshot() == before
    call(request_id)  # the same key, now free: the first use
    assert world.request(request_id)["status"] == ("APPROVED" if action == "approve" else "DENIED")
    world.reconciled()


def test_deny_does_not_wait_for_the_agent_row(world: World, postgres: PostgresInstance) -> None:
    request_id = world.purchase()
    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(_LOCKS["agent"], {"agent": world.agent_id})
        world.deny(request_id)
        holder.rollback()
    assert world.request(request_id)["status"] == "DENIED"
    world.reconciled()


def test_a_concurrent_uncommitted_claim_is_in_progress(
    world: World, postgres: PostgresInstance
) -> None:
    request_id = world.purchase()
    world.clock.current = DECIDED
    before = world.snapshot()
    with postgres.connect_app() as holder:
        holder.autocommit = False
        _insert(holder, "idempotency_records", {
            "id": uuid.uuid4(), "tenant_id": world.tenant_id, "agent_id": None,
            "human_principal_id": world.human_id, "operation": APPROVE_OPERATION,
            "idempotency_key": KEY, "request_hash": b"\x01" * 32, "resource_id": uuid.uuid4(),
            "created_at": DECIDED, "expires_at": DECIDED + timedelta(hours=24)})  # fmt: skip
        with pytest.raises(IdempotencyInProgressError):
            world.approve(request_id)
        holder.rollback()
    assert world.snapshot() == before


# ---- deny ------------------------------------------------------------------------------------


def test_deny_releases_exactly_once_and_records_deny(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.set_agent("SUSPENDED")  # deny never re-evaluates

    result = world.deny(request_id, note="Not needed")

    assert world.request(request_id)["status"] == "DENIED"
    hold = world.reservation(request_id)
    assert (hold["status"], hold["closed_at"]) == ("RELEASED", DECIDED)
    assert world.reserved() == before - AMOUNT
    [approval] = world.approvals()
    assert (approval["action"], approval["outcome"], approval["note"]) == (
        "DENY", "DENIED", "Not needed")  # fmt: skip
    assert (
        approval["revalidation_decision"],
        approval["revalidation_reason_codes"],
        approval["revalidation_policy_version_id"],
    ) == (None, None, None)
    [audit] = world.audit("approval.denied")
    assert audit["metadata"] == {
        "approval_id": str(approval["id"]),
        "action": "DENY",
        "outcome": "DENIED",
        "reservation_id": str(hold["id"]),
        "reservation_status": "RELEASED",
    }
    [record] = world.records()
    assert record["operation"] == DENY_OPERATION
    assert bytes(record["response_body"]) == result.body

    with pytest.raises(PurchaseRequestNotPendingError):
        world.deny(request_id, key="deny-again")
    with pytest.raises(PurchaseRequestNotPendingError):
        world.approve(request_id, key="approve-after")
    assert world.reserved() == before - AMOUNT
    assert len(world.approvals()) == 1
    world.reconciled()


# ---- replay and conflict (F-65, F-74) --------------------------------------------------------


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_replay_is_byte_identical_with_no_new_row_even_after_expiry(
    world: World, action: str
) -> None:
    request_id = world.purchase()
    call = world.approve if action == "approve" else world.deny
    first = call(request_id, note="ok")
    before = world.snapshot()

    again = call(request_id, note="ok")
    world.clock.current = DEADLINE + timedelta(minutes=1)
    late = call(request_id, note="ok")

    assert (again.replayed, late.replayed) == (True, True)
    assert again.body == first.body == late.body
    assert world.snapshot() == before


def test_same_key_for_another_note_or_request_is_a_conflict_audited_once_each(
    world: World,
) -> None:
    first = world.purchase()
    second = world.purchase()
    world.approve(first, note="ok")
    before = world.snapshot()
    for request_id, note in ((first, "another note"), (second, "ok")):
        with pytest.raises(IdempotencyKeyConflictError):
            world.approve(request_id, note=note)
    conflicts = world.audit("approval.idempotency_conflict")
    assert len(conflicts) == 2
    for row in conflicts:
        assert (row["actor_type"], row["actor_id"]) == ("human", world.human_id)
        assert (row["resource_type"], row["resource_id"]) == ("purchase_request", first)
        assert row["metadata"] == {
            "operation": APPROVE_OPERATION,
            "idempotency_key_sha256": hashlib.sha256(KEY.encode()).hexdigest(),
        }
    after = world.snapshot()
    assert after[:5] == before[:5]  # only the two audit rows were added
    assert world.request(second)["status"] == "PENDING_APPROVAL"
    world.reconciled()


def test_the_same_key_for_deny_is_its_own_scope(world: World) -> None:
    first = world.purchase()
    second = world.purchase()
    world.approve(first)
    world.deny(second)
    assert [world.request(r)["status"] for r in (first, second)] == ["APPROVED", "DENIED"]
    assert len(world.records()) == 2
    world.reconciled()
