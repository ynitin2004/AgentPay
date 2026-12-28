"""Outbox writes of the M2-M4 use cases against real PostgreSQL as ``agentpay_app`` (task
M6-02e; DATA_MODEL §20.4, §20.5 rows 1-6; ADR-138, ADR-140; F-97 for these rows).

Each committed transition writes exactly one ``outbox_events`` row of the stated type, aggregate
and payload, in its own transaction (same ``created_at`` as its audit row, the use case's
correlation ID, a UUIDv7 ``event_id``). A replay, a conflict, an identical-document ``PUT``, a
rejection, or a transaction that rolls back writes none. Every outbox read is scoped to the
test's tenant: other modules leave unpublished rows in the shared database. Reconciliation
(a)-(e) runs after each test that leaves a consistent ledger.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg.rows import dict_row

from agentpay.application.context import AdminContext, AgentContext
from agentpay.application.create_policy_version import (
    PolicyDraft,
    PolicyLimitInput,
)
from agentpay.application.create_purchase_request import PurchaseCreation, PurchaseDraft
from agentpay.application.errors import (
    IdempotencyKeyConflictError,
    InvalidPolicyError,
    PolicyVersionConflictError,
    PurchaseRequestNotPendingError,
)
from agentpay.application.expire_purchase_request import ExpirySource, expire_purchase_request
from agentpay.application.expire_purchase_requests import expire_purchase_requests
from agentpay.audit.records import Actor
from agentpay.domain.purchase import PurchaseStatus
from agentpay.events.payloads import format_instant
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.infrastructure.ids import UuidV7Generator

from .conftest import PostgresInstance
from .test_approve_deny import AMOUNT, DECIDED, MERCHANT, NOW, OTHER_MERCHANT, World
from .test_request_expiry import NOW as EXPIRY_NOW
from .test_request_expiry import (
    FixedClock,
    Tenant,
    TenantStore,
    _authorize,
    _make_tenant,
    reconciled,
)

pytestmark = pytest.mark.integration

DEADLINE = NOW + timedelta(hours=1)  # World's TTL
SMALL = 1_000_000  # below the 2_500_000 threshold: AUTHORIZE


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def world(engine: sa.Engine, app: psycopg.Connection) -> World:
    app.autocommit = True
    return World(engine, app)


def outbox(conn: psycopg.Connection, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    with conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            "SELECT * FROM agentpay.outbox_events WHERE tenant_id = %s"
            " ORDER BY created_at, event_id",
            (tenant_id,),
        ).fetchall()


def events(world: World, event_type: str | None = None) -> list[dict[str, Any]]:
    rows = outbox(world.conn, world.tenant_id)
    return rows if event_type is None else [r for r in rows if r["event_type"] == event_type]


def assert_fresh_row(
    row: dict[str, Any],
    *,
    tenant_id: uuid.UUID,
    event_type: str,
    aggregate_type: str,
    aggregate_id: uuid.UUID,
    topic: str,
    correlation_id: str,
    at: Any,
) -> None:
    """The members every business-transaction insert sets the same way (§20.5)."""
    assert row["event_id"].version == 7
    assert row["tenant_id"] == tenant_id
    assert (row["event_type"], row["schema_version"], row["topic"]) == (event_type, 1, topic)
    assert (row["aggregate_type"], row["aggregate_id"]) == (aggregate_type, aggregate_id)
    assert row["correlation_id"] == correlation_id
    assert row["trace_context"] is None  # tracing is off in tests
    assert row["created_at"] == row["next_attempt_at"] == at
    assert row["attempt_count"] == 0
    assert (row["published_at"], row["last_error_code"]) == (None, None)


def _create(
    world: World,
    key: str,
    *,
    amount: int = AMOUNT,
    currency: str = "INR",
    merchant: str = MERCHANT,
    purpose: str = "Replacement laptop",
) -> PurchaseCreation:
    return world._create(
        AgentContext(world.tenant_id, world.agent_id, world.credential_id, "cid-create"),
        key,
        PurchaseDraft(
            merchant_id=merchant, amount_minor=amount, currency=currency, purpose=purpose
        ),
    )


def _policy_draft() -> PolicyDraft:
    """World.policy()'s default document."""
    return PolicyDraft(
        limits=(PolicyLimitInput("INR", 8_000_000, 2_500_000, 15_000_000),),
        allowed_merchants=(MERCHANT, OTHER_MERCHANT),
    )


def _admin(world: World) -> AdminContext:
    return AdminContext(world.tenant_id, Actor.human(world.human_id), "cid-policy")


# ---- row 1: PUT policy -------------------------------------------------------------------------


def test_a_new_policy_version_writes_one_event_and_identical_conflict_or_invalid_none(
    world: World,
) -> None:
    [first] = events(world)  # World's set-up PUT
    policy = world.one(
        "SELECT id FROM agentpay.spending_policies WHERE tenant_id = %s", world.tenant_id
    )
    version = world.one(
        "SELECT id, effective_at FROM agentpay.policy_versions WHERE tenant_id = %s",
        world.tenant_id,
    )
    assert_fresh_row(
        first,
        tenant_id=world.tenant_id,
        event_type="policy.version_created",
        aggregate_type="spending_policy",
        aggregate_id=policy["id"],
        topic="agentpay.policies.v1",
        correlation_id="cid-policy",
        at=NOW,
    )
    assert first["payload"] == {
        "agent_id": str(world.agent_id),
        "policy_id": str(policy["id"]),
        "policy_version_id": str(version["id"]),
        "version": 1,
        "effective_at": format_instant(version["effective_at"]),
    }
    [audit] = world.audit("policy.version_created")
    assert audit["created_at"] == first["created_at"]

    # Identical document: 200, nothing written, whatever base_version says.
    same = world._policy(_admin(world), world.agent_id, _policy_draft(), base_version=7)
    assert same.created is False
    # A different document against a stale base_version: 409.
    with pytest.raises(PolicyVersionConflictError):
        world._policy(
            _admin(world),
            world.agent_id,
            PolicyDraft(limits=_policy_draft().limits, allowed_merchants=(MERCHANT,)),
            base_version=7,
        )
    # An invalid document: 422 before any read.
    with pytest.raises(InvalidPolicyError):
        world._policy(
            _admin(world),
            world.agent_id,
            PolicyDraft(limits=(), allowed_merchants=(MERCHANT,)),
            base_version=1,
        )
    assert events(world) == [first]

    world.clock.current = NOW + timedelta(minutes=1)
    second_id = world.policy(allowed=(MERCHANT,))
    [_, second] = events(world)
    assert second["aggregate_id"] == policy["id"]
    assert second["created_at"] == world.clock.current
    assert second["payload"]["policy_version_id"] == str(second_id)
    assert second["payload"]["version"] == 2
    assert second["event_id"] != first["event_id"]
    world.reconciled()


# ---- row 2: create purchase --------------------------------------------------------------------


def _created_payload(world: World, request_id: uuid.UUID) -> dict[str, Any]:
    row = world.one(
        "SELECT * FROM agentpay.purchase_requests WHERE id = %s AND tenant_id = %s",
        request_id,
        world.tenant_id,
    )
    holds = world.rows(
        "SELECT id, budget_period FROM agentpay.spending_reservations"
        " WHERE purchase_request_id = %s",
        request_id,
    )
    return {
        "agent_id": str(world.agent_id),
        "merchant_id": row["merchant_id"],
        "amount_minor": row["amount_minor"],
        "currency": row["currency"],
        "decision": row["decision"],
        "reason_codes": list(row["reason_codes"]),
        "policy_version_id": (
            None if row["policy_version_id"] is None else str(row["policy_version_id"])
        ),
        "status": row["status"],
        "expires_at": None if row["expires_at"] is None else format_instant(row["expires_at"]),
        "reservation": (
            None
            if not holds
            else {
                "reservation_id": str(holds[0]["id"]),
                "status": "HELD",
                "budget_period": holds[0]["budget_period"].isoformat(),
            }
        ),
    }


@pytest.mark.parametrize(
    ("amount", "currency", "merchant", "status", "held"),
    [
        (SMALL, "INR", MERCHANT, "APPROVED", True),
        (AMOUNT, "INR", MERCHANT, "PENDING_APPROVAL", True),
        (9_000_000, "INR", MERCHANT, "DENIED", False),  # above the per-transaction maximum
        (SMALL, "INR", "merchant-unknown-demo", "DENIED", False),
        (SMALL, "EUR", MERCHANT, "DENIED", False),  # a currency no budget supports
    ],
)
def test_each_created_purchase_writes_one_event_with_its_decision(
    world: World, amount: int, currency: str, merchant: str, status: str, held: bool
) -> None:
    created = _create(world, "create-one", amount=amount, currency=currency, merchant=merchant)

    [row] = events(world, "purchase_request.created")
    assert_fresh_row(
        row,
        tenant_id=world.tenant_id,
        event_type="purchase_request.created",
        aggregate_type="purchase_request",
        aggregate_id=created.request_id,
        topic="agentpay.purchase-requests.v1",
        correlation_id="cid-create",
        at=NOW,
    )
    expected = _created_payload(world, created.request_id)
    assert row["payload"] == expected
    assert expected["status"] == status
    assert (expected["reservation"] is not None) is held
    assert (expected["expires_at"] is None) is (status == "DENIED")
    if currency == "EUR":
        assert (expected["currency"], expected["reason_codes"]) == (
            "EUR",
            ["CURRENCY_NOT_SUPPORTED"],
        )
    [audit] = world.audit("purchase_request.created")
    assert audit["created_at"] == row["created_at"]
    world.reconciled()


def test_a_budget_denial_writes_one_created_event_without_a_reservation(world: World) -> None:
    world.policy(daily=SMALL)
    first = _create(world, "create-fits", amount=SMALL)
    over = _create(world, "create-over", amount=SMALL)

    rows = events(world, "purchase_request.created")
    assert [r["aggregate_id"] for r in rows] == [first.request_id, over.request_id]
    assert rows[1]["payload"] == _created_payload(world, over.request_id)
    assert rows[1]["payload"]["reason_codes"] == ["DAILY_LIMIT_EXCEEDED"]
    assert rows[1]["payload"]["reservation"] is None
    world.reconciled()


def test_a_replay_or_a_conflicting_reuse_of_the_key_writes_no_event(world: World) -> None:
    created = _create(world, "create-replay")
    [row] = events(world, "purchase_request.created")

    replay = _create(world, "create-replay")
    assert replay.replayed and replay.request_id == created.request_id
    with pytest.raises(IdempotencyKeyConflictError):
        _create(world, "create-replay", purpose="Another laptop")

    assert events(world, "purchase_request.created") == [row]
    world.reconciled()


# ---- rows 3-5: approve and deny ----------------------------------------------------------------


def _approval_id(world: World) -> str:
    [approval] = world.approvals()
    return str(approval["id"])


def test_an_approve_writes_one_approved_event_and_replay_conflict_or_repeat_none(
    world: World,
) -> None:
    request_id = world.purchase()
    version_id = world.one(
        "SELECT id FROM agentpay.policy_versions WHERE tenant_id = %s", world.tenant_id
    )["id"]

    world.approve(request_id)

    [row] = events(world, "purchase_request.approved")
    assert_fresh_row(
        row,
        tenant_id=world.tenant_id,
        event_type="purchase_request.approved",
        aggregate_type="purchase_request",
        aggregate_id=request_id,
        topic="agentpay.purchase-requests.v1",
        correlation_id="cid-approve",
        at=DECIDED,
    )
    [approval] = world.approvals()
    assert approval["revalidation_policy_version_id"] == version_id
    assert row["payload"] == {
        "agent_id": str(world.agent_id),
        "approval_id": str(approval["id"]),
        "from_status": "PENDING_APPROVAL",
        "status": "APPROVED",
        "revalidation_decision": approval["revalidation_decision"],
        "revalidation_policy_version_id": str(version_id),
    }
    [audit] = world.audit("approval.approved")
    assert audit["created_at"] == row["created_at"]
    before = events(world)

    assert world.approve(request_id).replayed  # same key, same body
    with pytest.raises(IdempotencyKeyConflictError):
        world.approve(request_id, note="another note")
    with pytest.raises(PurchaseRequestNotPendingError):
        world.approve(request_id, key="approve-key-2")
    with pytest.raises(PurchaseRequestNotPendingError):
        world.deny(request_id, key="deny-key-2")

    assert events(world) == before
    world.reconciled()


def test_an_approve_whose_revalidation_denies_writes_one_denied_event(world: World) -> None:
    request_id = world.purchase()
    hold = world.reservation(request_id)
    world.clock.current = NOW + timedelta(minutes=10)
    version_id = world.policy(allowed=(OTHER_MERCHANT,))

    world.approve(request_id)

    [row] = events(world, "purchase_request.denied")
    assert row["aggregate_id"] == request_id
    assert row["created_at"] == DECIDED
    assert row["payload"] == {
        "agent_id": str(world.agent_id),
        "from_status": "PENDING_APPROVAL",
        "status": "DENIED",
        "source": "approval_revalidation",
        "approval_id": _approval_id(world),
        "reason_codes": ["MERCHANT_NOT_ALLOWED"],
        "policy_version_id": str(version_id),
        "reservation_id": str(hold["id"]),
        "reservation_status": "RELEASED",
        "grant_id": None,
        "grant_status": None,
    }
    assert events(world, "purchase_request.approved") == []
    world.reconciled()


def test_a_deny_writes_one_denied_event_and_its_replay_none(world: World) -> None:
    request_id = world.purchase()
    hold = world.reservation(request_id)

    world.deny(request_id)

    [row] = events(world, "purchase_request.denied")
    assert_fresh_row(
        row,
        tenant_id=world.tenant_id,
        event_type="purchase_request.denied",
        aggregate_type="purchase_request",
        aggregate_id=request_id,
        topic="agentpay.purchase-requests.v1",
        correlation_id="cid-approve",
        at=DECIDED,
    )
    assert row["payload"] == {
        "agent_id": str(world.agent_id),
        "from_status": "PENDING_APPROVAL",
        "status": "DENIED",
        "source": "approval_deny",
        "approval_id": _approval_id(world),
        "reason_codes": [],
        "policy_version_id": None,
        "reservation_id": str(hold["id"]),
        "reservation_status": "RELEASED",
        "grant_id": None,
        "grant_status": None,
    }
    [audit] = world.audit("approval.denied")
    assert audit["created_at"] == row["created_at"]
    before = events(world)

    assert world.deny(request_id).replayed
    with pytest.raises(IdempotencyKeyConflictError):
        world.deny(request_id, note="changed my mind")

    assert events(world) == before
    world.reconciled()


# ---- row 6: the shared expiry operation, all four sources --------------------------------------


def _expired_payload(
    agent_id: uuid.UUID,
    from_status: str,
    source: str,
    reservation_id: uuid.UUID | None,
    reservation_status: str | None,
    grant_id: uuid.UUID | None,
) -> dict[str, Any]:
    return {
        "agent_id": str(agent_id),
        "from_status": from_status,
        "status": "EXPIRED",
        "source": source,
        "reservation_id": None if reservation_id is None else str(reservation_id),
        "reservation_status": reservation_status,
        "grant_id": None if grant_id is None else str(grant_id),
        "grant_status": None if grant_id is None else "EXPIRED",
    }


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_an_approval_call_past_the_deadline_writes_one_expired_event(
    world: World, action: str
) -> None:
    request_id = world.purchase()
    hold = world.reservation(request_id)
    world.clock.current = DEADLINE

    with pytest.raises(PurchaseRequestNotPendingError):
        getattr(world, action)(request_id)

    [row] = events(world, "purchase_request.expired")
    assert_fresh_row(
        row,
        tenant_id=world.tenant_id,
        event_type="purchase_request.expired",
        aggregate_type="purchase_request",
        aggregate_id=request_id,
        topic="agentpay.purchase-requests.v1",
        correlation_id="cid-approve",
        at=DEADLINE,
    )
    assert row["payload"] == _expired_payload(
        world.agent_id, "PENDING_APPROVAL", "approval_call", hold["id"], "EXPIRED", None
    )
    assert events(world, "purchase_request.approved") == []
    assert events(world, "purchase_request.denied") == []
    world.reconciled()


def test_the_janitor_writes_one_expired_event_per_expiry_and_a_second_pass_none(
    world: World, engine: sa.Engine
) -> None:
    first, second = world.purchase(), world.purchase()
    store = TenantStore(SqlPurchaseRequestExpiryStore(engine), {world.tenant_id})

    def run() -> int:
        return expire_purchase_requests(
            store, FixedClock(DEADLINE), UuidV7Generator(), correlation_id="expiry-pass"
        ).expired

    assert run() == 2
    assert run() == 0

    rows = events(world, "purchase_request.expired")
    assert sorted(r["aggregate_id"] for r in rows) == sorted([first, second])
    for row in rows:
        assert row["correlation_id"] == "expiry-pass"
        assert row["created_at"] == DEADLINE
        hold = world.reservation(row["aggregate_id"])
        assert row["payload"] == _expired_payload(
            world.agent_id, "PENDING_APPROVAL", "janitor", hold["id"], "EXPIRED", None
        )
    world.clock.current = DEADLINE
    world.reconciled()


@pytest.fixture
def tenant(app: psycopg.Connection) -> Tenant:
    app.autocommit = True
    return _make_tenant(app)


def _expire_in_caller(
    engine: sa.Engine,
    tenant: Tenant,
    request_id: uuid.UUID,
    from_status: PurchaseStatus,
    source: ExpirySource,
    *,
    commit: bool = True,
) -> None:
    with SqlUnitOfWork(engine) as uow:
        locked = uow.purchase_requests.lock(tenant.tenant_id, request_id, skip_locked=False)
        assert locked is not None and locked.status is from_status
        expire_purchase_request(
            uow,
            tenant.tenant_id,
            request_id,
            from_status,
            EXPIRY_NOW,
            source,
            ids=UuidV7Generator(),
            correlation_id="cid-expiry-caller",
        )
        if commit:
            uow.commit()


@pytest.mark.parametrize("source", list(ExpirySource))
def test_the_operation_writes_one_expired_event_with_its_grant_for_every_source(
    engine: sa.Engine, tenant: Tenant, source: ExpirySource
) -> None:
    tenant.bucket(reserved=400)
    purchase = tenant.purchase(400, status="APPROVED", expires_at=EXPIRY_NOW)
    grant_id = _authorize(tenant, purchase, deadline=EXPIRY_NOW)

    _expire_in_caller(engine, tenant, purchase.request_id, PurchaseStatus.AUTHORIZED, source)

    [row] = outbox(tenant.conn, tenant.tenant_id)
    assert_fresh_row(
        row,
        tenant_id=tenant.tenant_id,
        event_type="purchase_request.expired",
        aggregate_type="purchase_request",
        aggregate_id=purchase.request_id,
        topic="agentpay.purchase-requests.v1",
        correlation_id="cid-expiry-caller",
        at=EXPIRY_NOW,
    )
    assert row["payload"] == _expired_payload(
        tenant.agent_id, "AUTHORIZED", source.value, purchase.reservation_id, "EXPIRED", grant_id
    )
    reconciled(engine, tenant)


class _UncommittedUnitOfWork(SqlUnitOfWork):
    """A unit of work whose test seeds and reads rows on its own connection, so everything it
    sees is rolled back on exit (``commit`` is never called)."""

    def execute(self, statement: str, **params: Any) -> sa.CursorResult[Any]:
        return self._require_connection().execute(sa.text(statement), params)


def test_an_m2_era_request_expires_with_null_reservation_members(
    engine: sa.Engine, tenant: Tenant
) -> None:
    # An M2-era open request has no reservation by design, which reconciliation (b) reports in
    # every module that checks the shared database unscoped. So it is seeded, expired and read
    # inside one transaction that is rolled back: the database never holds it.
    request_id = uuid.uuid4()
    with _UncommittedUnitOfWork(engine) as uow:
        uow.execute(
            "INSERT INTO agentpay.purchase_requests (id, tenant_id, agent_id, merchant_id,"
            " amount_minor, currency, purpose, description, status, decision, reason_codes,"
            " policy_version_id, policy_snapshot, request_hash, created_at, updated_at,"
            " expires_at) VALUES (:id, :tenant_id, :agent_id, 'acme', 300, 'INR',"
            " 'Buy a cloud credit pack', NULL, 'PENDING_APPROVAL', 'REQUIRE_HUMAN_APPROVAL',"
            " ARRAY['AMOUNT_ABOVE_APPROVAL_THRESHOLD'], :version_id,"
            " CAST('{\"limits\": []}' AS jsonb), :request_hash, :created_at, :created_at,"
            " :expires_at)",
            id=request_id,
            tenant_id=tenant.tenant_id,
            agent_id=tenant.agent_id,
            version_id=tenant.version_id,
            request_hash=b"\x03" * 32,
            created_at=EXPIRY_NOW - timedelta(hours=2),
            expires_at=EXPIRY_NOW - timedelta(hours=1),
        )
        locked = uow.purchase_requests.lock(tenant.tenant_id, request_id, skip_locked=False)
        assert locked is not None and locked.status is PurchaseStatus.PENDING_APPROVAL
        expiry = expire_purchase_request(
            uow,
            tenant.tenant_id,
            request_id,
            PurchaseStatus.PENDING_APPROVAL,
            EXPIRY_NOW,
            ExpirySource.JANITOR,
            ids=UuidV7Generator(),
            correlation_id="cid-expiry-caller",
        )
        assert expiry.reservation is None
        [payload] = uow.execute(
            "SELECT payload FROM agentpay.outbox_events WHERE tenant_id = :tenant_id",
            tenant_id=tenant.tenant_id,
        ).scalars()

    assert payload == _expired_payload(
        tenant.agent_id, "PENDING_APPROVAL", "janitor", None, None, None
    )
    # Rolled back: neither the request nor its event is left behind.
    assert outbox(tenant.conn, tenant.tenant_id) == []
    assert tenant.conn.execute(
        "SELECT count(*) FROM agentpay.purchase_requests WHERE tenant_id = %s",
        (tenant.tenant_id,),
    ).fetchone() == (0,)


def test_an_expiry_the_caller_rolls_back_leaves_no_event(engine: sa.Engine, tenant: Tenant) -> None:
    tenant.bucket(reserved=500)
    purchase = tenant.purchase(500)

    _expire_in_caller(
        engine,
        tenant,
        purchase.request_id,
        PurchaseStatus.PENDING_APPROVAL,
        ExpirySource.APPROVAL_CALL,
        commit=False,
    )

    assert outbox(tenant.conn, tenant.tenant_id) == []
    assert tenant.request(purchase)[0] == "PENDING_APPROVAL"
    reconciled(engine, tenant)
