"""Grant issue and re-issue against real PostgreSQL as ``agentpay_app``, at use-case level (task
M5-05a, M5-00b; DATA_MODEL §19.6, §19.7, §19.9.1; API_SPEC §17.2, §17.3, §17.3.1, §17.7;
ADR-113, ADR-114, ADR-117, ADR-118, ADR-123; F-77, F-78, F-82 at issue).

Purchases, approvals and policy versions are made by the real use cases (the M4 ``World``), so
every request has a real snapshot, reservation and bucket. Outcomes are read back from the
database: the request, its reservation, the bucket counters, the grant row and the audit rows.

Reconciliation: (a) and (b) after every test; (c) and (d) as written for M4 flag a legitimate
``AUTHORIZED`` request with its ``HELD`` hold, and an ``APPROVED`` approval under a request that
moved on in M5, until M5-12's (c')/(d') replace them, so ``reconciled`` runs them only where the
M4 reading is still right (no request left ``AUTHORIZED``; no approval-backed request moved on).
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from datetime import timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.context import AgentContext
from agentpay.application.errors import (
    ApprovalRequiredError,
    CredentialNoLongerValidError,
    GrantNotUsableError,
    InvariantViolationError,
    PurchaseRequestBusyError,
    PurchaseRequestNotApprovedError,
    PurchaseRequestNotFoundError,
    PurchaseRequestRevalidationDeniedError,
)
from agentpay.application.issue_grant import GrantIssue, IssueGrant
from agentpay.application.revoke_grant import RevokeGrant, RevokerContext
from agentpay.domain.purchase import PurchaseStatus, ReasonCode
from agentpay.domain.secret import Secret
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reconciliation import (
    approval_discrepancies,
    bucket_discrepancies,
    decision_discrepancies,
    request_reservation_discrepancies,
)
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork, sql_unit_of_work_factory
from agentpay.infrastructure.grant_keyring import GrantKeyring
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator

from .conftest import PostgresInstance
from .test_approve_deny import (
    AMOUNT,
    DEADLINE,
    DECIDED,
    EARLIEST,
    MERCHANT,
    NOW,
    OTHER_MERCHANT,
    World,
)
from .test_request_expiry import TenantStore, _insert, run_pass

pytestmark = pytest.mark.integration

GRANT_TTL = 300
KEY_ID = "local"
KEY = b"agentpay-local-only"
SMALL = 2_000_000
"""Under the 2,500,000 approval threshold: created ``AUTHORIZE``, so ``APPROVED`` at once."""
ISSUED_AT = NOW + timedelta(minutes=1)
TOKEN = re.compile(r"grt_[A-Za-z0-9_-]{43}", re.ASCII)


class GrantWorld(World):
    """The M4 world plus the grant use cases wired to the same database and clock."""

    def __init__(self, engine: sa.Engine, app: psycopg.Connection) -> None:
        super().__init__(engine, app)
        self.keyring = GrantKeyring(KEY_ID, Secret(KEY), {})
        self.ids = UuidV7Generator()
        self.factory: Callable[[], Any] = sql_unit_of_work_factory(engine)
        self.agent = AgentContext(self.tenant_id, self.agent_id, self.credential_id, "cid-grant")

    def issue_use_case(self, factory: Callable[[], Any] | None = None) -> IssueGrant:
        return IssueGrant(
            factory or self.factory,
            self.clock,
            self.ids,
            TokenSecretGenerator(),
            self.keyring,
            grant_ttl_seconds=GRANT_TTL,
        )

    def issue(self, request_id: uuid.UUID, context: AgentContext | None = None) -> GrantIssue:
        return self.issue_use_case()(context or self.agent, request_id)

    def revoke(self, grant_id: uuid.UUID, context: RevokerContext | None = None) -> Any:
        use_case = RevokeGrant(self.factory, self.clock, self.ids)
        return use_case(context or RevokerContext.of_agent(self.agent), grant_id)

    def approved(self, amount: int = SMALL) -> uuid.UUID:
        """An ``AUTHORIZE`` request (``APPROVED`` since creation)."""
        request_id = self.purchase(amount)
        assert self.request(request_id)["status"] == "APPROVED"
        return request_id

    def grants(self, request_id: uuid.UUID) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT * FROM agentpay.authorization_grants WHERE purchase_request_id = %s",
            request_id,
        )

    def grant(self, request_id: uuid.UUID) -> dict[str, Any]:
        rows = self.grants(request_id)
        assert len(rows) == 1, rows
        return rows[0]

    def audit(self, *actions: str) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT action, actor_type, actor_id, resource_type, resource_id, created_at,"
            " correlation_id, metadata FROM agentpay.audit_events"
            " WHERE tenant_id = %s AND action = ANY(%s) ORDER BY created_at, id",
            self.tenant_id,
            list(actions),
        )

    def all_audit_text(self) -> str:
        rows = self.rows(
            "SELECT action, metadata::text AS metadata FROM agentpay.audit_events"
            " WHERE tenant_id = %s",
            self.tenant_id,
        )
        return "\n".join(f"{row['action']} {row['metadata']}" for row in rows)

    def reconciled(self, *, request_level: bool = True, approvals: bool = True) -> None:
        with self.engine.connect() as connection:
            assert bucket_discrepancies(connection, tenant_id=self.tenant_id) == []
            assert (
                decision_discrepancies(connection, since=EARLIEST, tenant_id=self.tenant_id) == []
            )
            if request_level:
                assert (
                    request_reservation_discrepancies(
                        connection, now=self.clock.current, tenant_id=self.tenant_id
                    )
                    == []
                )
            if approvals:
                assert approval_discrepancies(connection, tenant_id=self.tenant_id) == []


def expected_hash(grant_id: uuid.UUID, token: str) -> bytes:
    message = b"agentpay.authorization-grant.v1\x00" + str(grant_id).encode() + b"\x00"
    return hmac.new(KEY, message + token[4:].encode(), hashlib.sha256).digest()


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def world(engine: sa.Engine, app: psycopg.Connection) -> GrantWorld:
    return GrantWorld(engine, app)


class RowLock:
    """Holds ``FOR UPDATE`` on one purchase request from another session, as a concurrent
    transaction would, and waits until some other backend queues behind it."""

    def __init__(self, postgres: PostgresInstance, request_id: uuid.UUID) -> None:
        self._postgres = postgres
        self._request_id = request_id

    def __enter__(self) -> RowLock:
        self._conn = self._postgres.connect_app()
        self._conn.autocommit = False
        self._conn.execute(
            "SELECT 1 FROM agentpay.purchase_requests WHERE id = %s FOR UPDATE",
            (self._request_id,),
        )
        return self

    def wait_for_waiter(self) -> None:
        with self._postgres.connect_superuser() as admin:
            deadline = time.monotonic() + 10
            while True:
                row = admin.execute(
                    "SELECT count(*) FROM pg_stat_activity"
                    " WHERE wait_event_type = 'Lock' AND datname = current_database()"
                ).fetchone()
                if row is not None and row[0] >= 1:
                    return
                assert time.monotonic() < deadline, "nothing queued behind the row lock"
                time.sleep(0.02)

    def __exit__(self, *exc: object) -> None:
        self._conn.rollback()
        self._conn.close()


def in_thread(call: Callable[[], Any]) -> tuple[threading.Thread, dict[str, Any]]:
    outcome: dict[str, Any] = {}

    def run() -> None:
        try:
            outcome["result"] = call()
        except BaseException as error:
            outcome["error"] = error

    thread = threading.Thread(target=run)
    thread.start()
    return thread, outcome


# ---- M5-00b (F-78): the deadline is judged after the request lock ---------------------------


def test_approved_past_the_deadline_gets_no_grant(
    world: GrantWorld, postgres: PostgresInstance
) -> None:
    """M4 review L-2: an approve whose transaction commits after ``expires_at`` (its instant was
    taken before ``BEGIN``), then issue: ``409 purchase_request_not_approved`` with
    ``request_status: EXPIRED``, no grant row, the hold expired exactly once."""
    request_id = world.purchase(AMOUNT)  # REQUIRE_HUMAN_APPROVAL: PENDING_APPROVAL, HELD
    assert world.reserved() == AMOUNT
    world.clock.current = DECIDED
    with RowLock(postgres, request_id) as lock:
        thread, outcome = in_thread(lambda: world.approve(request_id))
        lock.wait_for_waiter()  # approve took its instant (DECIDED) and waits on the row
        world.clock.current = DEADLINE
    thread.join(timeout=30)
    assert "error" not in outcome, outcome
    assert world.request(request_id)["status"] == "APPROVED"  # committed after the deadline
    reservation = world.reservation(request_id)
    assert reservation["status"] == "HELD"

    with pytest.raises(PurchaseRequestNotApprovedError) as refused:
        world.issue(request_id)

    assert refused.value.request_status is PurchaseStatus.EXPIRED
    assert refused.value.code == "purchase_request_not_approved"
    assert world.grants(request_id) == []
    assert world.request(request_id)["status"] == "EXPIRED"
    assert world.reservation(request_id)["status"] == "EXPIRED"
    assert world.reserved() == 0
    # Both rows share one created_at, and UUIDv7s of one millisecond are unordered (ids.py),
    # so the pair is compared as a set, then the request's row is picked by action.
    expired = world.audit("purchase_request.expired", "reservation.expired")
    assert sorted(row["action"] for row in expired) == [
        "purchase_request.expired",
        "reservation.expired",
    ]
    expired.sort(key=lambda row: row["action"] != "purchase_request.expired")
    assert expired[0]["actor_type"] == "system"
    assert expired[0]["metadata"]["source"] == "issue_call"
    assert expired[0]["metadata"]["from_status"] == "APPROVED"
    assert expired[0]["metadata"]["grant_id"] is None
    assert world.audit("grant.issued", "grant.expired") == []

    # A retry finds the terminal request and writes nothing more.
    with pytest.raises(PurchaseRequestNotApprovedError) as again:
        world.issue(request_id)
    assert again.value.request_status is PurchaseStatus.EXPIRED
    assert len(world.audit("purchase_request.expired", "reservation.expired")) == 2
    assert world.reserved() == 0
    world.reconciled(approvals=False)  # an APPROVED approval under an EXPIRED request is fine


def test_an_issue_that_waited_on_the_lock_past_the_deadline_expires_the_request(
    world: GrantWorld, postgres: PostgresInstance
) -> None:
    """ADR-123: ``now`` is read after the request lock, so a lock wait that crosses the
    deadline yields the expiry, never a grant."""
    request_id = world.approved()
    world.clock.current = DEADLINE - timedelta(seconds=1)
    with RowLock(postgres, request_id) as lock:
        thread, outcome = in_thread(lambda: world.issue(request_id))
        lock.wait_for_waiter()
        world.clock.current = DEADLINE
    thread.join(timeout=30)

    error = outcome.get("error")
    assert isinstance(error, PurchaseRequestNotApprovedError), outcome
    assert error.request_status is PurchaseStatus.EXPIRED
    assert world.grants(request_id) == []
    assert world.reservation(request_id)["status"] == "EXPIRED"
    assert world.reserved() == 0
    world.reconciled()


def test_an_issue_exactly_one_microsecond_before_the_deadline_issues(world: GrantWorld) -> None:
    request_id = world.approved()
    world.clock.current = DEADLINE - timedelta(microseconds=1)

    issued = world.issue(request_id)

    assert issued.view.expires_at == DEADLINE  # min(now + TTL, request deadline)
    assert world.request(request_id)["status"] == "AUTHORIZED"
    world.reconciled(request_level=False)


# ---- issue -----------------------------------------------------------------------------------


def test_issue_stores_only_the_keyed_hash_and_shows_the_token_once(world: GrantWorld) -> None:
    request_id = world.approved()
    reservation_id = world.reservation(request_id)["id"]
    world.clock.current = ISSUED_AT

    issued = world.issue(request_id)

    token = issued.token.reveal()
    assert isinstance(token, str) and TOKEN.fullmatch(token)
    assert issued.reissued is False
    view = issued.view
    row = world.grant(request_id)
    assert row["id"] == view.grant_id
    assert row["grant_hash"] == expected_hash(view.grant_id, token)
    assert row["hash_key_id"] == KEY_ID
    assert (row["tenant_id"], row["agent_id"]) == (world.tenant_id, world.agent_id)
    assert (row["merchant_id"], row["amount_minor"], row["currency"]) == (MERCHANT, SMALL, "INR")
    assert row["status"] == "ISSUED"
    assert row["expires_at"] == ISSUED_AT + timedelta(seconds=GRANT_TTL)
    assert row["created_at"] == row["updated_at"] == ISSUED_AT
    assert row["claimed_at"] is None and row["closed_at"] is None
    # The view is the Grant representation's content (API_SPEC §17.3).
    assert (view.request_id, view.agent_id, view.status.value) == (
        request_id,
        world.agent_id,
        "ISSUED",
    )
    assert (view.expires_at, view.created_at) == (row["expires_at"], ISSUED_AT)
    assert (view.merchant_id, view.amount_minor, view.currency) == (MERCHANT, SMALL, "INR")
    request = world.request(request_id)
    assert (request["status"], request["updated_at"]) == ("AUTHORIZED", ISSUED_AT)
    assert world.reservation(request_id)["status"] == "HELD"
    assert world.reserved() == SMALL
    [audit] = world.audit("grant.issued")
    assert (audit["actor_type"], audit["actor_id"]) == ("agent", world.agent_id)
    assert (audit["resource_type"], audit["resource_id"]) == ("purchase_request", request_id)
    assert audit["created_at"] == ISSUED_AT
    assert audit["metadata"] == {
        "grant_id": str(view.grant_id),
        "expires_at": "2026-12-18T09:06:00.000000Z",
        "reservation_id": str(reservation_id),
        "revalidation_decision": "AUTHORIZE",
        "revalidation_reason_codes": ["WITHIN_POLICY"],
        "revalidation_policy_version_id": audit["metadata"]["revalidation_policy_version_id"],
    }
    assert audit["metadata"]["revalidation_policy_version_id"] is not None
    # Never the token, its secret part or the hash anywhere in the audit.
    text = world.all_audit_text()
    assert token not in text and token[4:] not in text and row["grant_hash"].hex() not in text
    world.reconciled(request_level=False)


def test_the_grant_never_outlives_the_request_deadline(world: GrantWorld) -> None:
    request_id = world.approved()
    world.clock.current = DEADLINE - timedelta(seconds=60)

    issued = world.issue(request_id)

    assert issued.view.expires_at == DEADLINE
    assert world.grant(request_id)["expires_at"] == DEADLINE


def test_an_approval_backed_request_gets_its_grant(world: GrantWorld) -> None:
    """B3: ``REQUIRE_HUMAN_APPROVAL`` now, and the request has an ``APPROVED`` approval."""
    request_id = world.purchase(AMOUNT)
    world.approve(request_id)
    world.clock.current = DECIDED + timedelta(minutes=1)

    issued = world.issue(request_id)

    assert world.grant(request_id)["status"] == "ISSUED"
    [audit] = world.audit("grant.issued")
    assert audit["metadata"]["revalidation_decision"] == "REQUIRE_HUMAN_APPROVAL"
    assert audit["metadata"]["revalidation_reason_codes"] == ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]
    assert issued.view.status.value == "ISSUED"
    world.reconciled(request_level=False, approvals=False)


# ---- re-issue (API_SPEC §17.3.1) ------------------------------------------------------------


def test_reissue_keeps_the_grant_and_its_expiry_and_kills_the_old_token(
    world: GrantWorld,
) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    first = world.issue(request_id)
    first_row = world.grant(request_id)
    world.clock.current = ISSUED_AT + timedelta(minutes=2)

    second = world.issue(request_id)

    assert second.reissued is True
    assert second.view.grant_id == first.view.grant_id
    assert second.view.expires_at == first.view.expires_at
    assert second.view.created_at == ISSUED_AT
    old_token, new_token = first.token.reveal(), second.token.reveal()
    assert isinstance(new_token, str) and TOKEN.fullmatch(new_token)
    assert isinstance(old_token, str) and new_token != old_token
    row = world.grant(request_id)
    assert row["grant_hash"] == expected_hash(row["id"], new_token)
    assert row["grant_hash"] != first_row["grant_hash"]
    assert row["grant_hash"] != expected_hash(row["id"], old_token)  # the old token is dead
    assert (row["status"], row["expires_at"], row["created_at"]) == (
        "ISSUED",
        first_row["expires_at"],
        ISSUED_AT,
    )
    assert row["updated_at"] == ISSUED_AT + timedelta(minutes=2)
    [reissued] = world.audit("grant.reissued")
    assert reissued["metadata"]["grant_id"] == str(row["id"])
    assert len(world.audit("grant.issued")) == 1
    assert world.reserved() == SMALL
    world.reconciled(request_level=False)


def test_reissue_of_a_grant_past_its_own_expiry_is_grant_not_usable(world: GrantWorld) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    world.issue(request_id)
    before = world.grant(request_id)
    world.clock.current = before["expires_at"]  # the grant's own expiry, before the deadline

    with pytest.raises(GrantNotUsableError) as refused:
        world.issue(request_id)

    assert refused.value.grant_status.value == "EXPIRED"
    assert world.grant(request_id) == before
    assert world.request(request_id)["status"] == "AUTHORIZED"
    assert world.audit("grant.reissued") == []


def test_issue_after_revoke_is_not_approved(world: GrantWorld) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    issued = world.issue(request_id)
    world.revoke(issued.view.grant_id)

    with pytest.raises(PurchaseRequestNotApprovedError) as refused:
        world.issue(request_id)

    assert refused.value.request_status is PurchaseStatus.CANCELLED
    assert world.grant(request_id)["status"] == "REVOKED"


def test_issue_on_a_claimed_grant_is_not_approved(
    world: GrantWorld, postgres: PostgresInstance
) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    world.issue(request_id)
    claimed_at = ISSUED_AT + timedelta(seconds=5)
    world.conn.execute(
        "UPDATE agentpay.authorization_grants SET status = 'CLAIMED', claimed_at = %s,"
        " updated_at = %s WHERE purchase_request_id = %s",
        (claimed_at, claimed_at, request_id),
    )
    world.conn.execute(
        "UPDATE agentpay.purchase_requests SET status = 'EXECUTING', updated_at = %s WHERE id = %s",
        (claimed_at, request_id),
    )
    # A claim always inserts its execution (§19.9.2 step 10); without one the committed rows
    # break reconciliation (e) for every later all-tenant check in the session database. Due
    # in a century, so no worker sharing the database ever dispatches it.
    world.conn.execute(
        "INSERT INTO agentpay.execution_attempts (id, tenant_id, agent_id, purchase_request_id,"
        " grant_id, merchant_id, amount_minor, currency, status, attempt_count, next_attempt_at,"
        " outcome_uncertain, created_at, updated_at)"
        " SELECT gen_random_uuid(), tenant_id, agent_id, purchase_request_id, id, merchant_id,"
        " amount_minor, currency, 'PENDING', 0, %s, false, %s, %s"
        " FROM agentpay.authorization_grants WHERE purchase_request_id = %s",
        (claimed_at + timedelta(days=36_500), claimed_at, claimed_at, request_id),
    )
    before = world.grant(request_id)

    with pytest.raises(PurchaseRequestNotApprovedError) as refused:
        world.issue(request_id)

    assert refused.value.request_status is PurchaseStatus.EXECUTING
    assert world.grant(request_id) == before


# ---- refusals that change nothing ------------------------------------------------------------


@pytest.mark.parametrize("state", ["PENDING_APPROVAL", "DENIED", "EXPIRED"])
def test_a_request_that_is_not_approved_gets_no_grant(world: GrantWorld, state: str) -> None:
    request_id = world.purchase(AMOUNT)
    if state == "DENIED":
        world.deny(request_id)
    elif state == "EXPIRED":
        world.clock.current = DEADLINE
        with pytest.raises(PurchaseRequestNotApprovedError) as pending:
            world.issue(request_id)  # a past-deadline PENDING_APPROVAL is only "not approved"
        assert pending.value.request_status is PurchaseStatus.PENDING_APPROVAL
        assert world.request(request_id)["status"] == "PENDING_APPROVAL"
        store = TenantStore(SqlPurchaseRequestExpiryStore(world.engine), {world.tenant_id})
        assert run_pass(store, DEADLINE).expired == 1
    before = (world.request(request_id), world.reservation(request_id), world.reserved())
    audit_count = len(world.all_audit_text().splitlines())

    with pytest.raises(PurchaseRequestNotApprovedError) as refused:
        world.issue(request_id)

    assert refused.value.request_status.value == state
    assert world.grants(request_id) == []
    assert (world.request(request_id), world.reservation(request_id), world.reserved()) == before
    assert len(world.all_audit_text().splitlines()) == audit_count


def test_another_agents_request_another_tenants_and_an_unknown_id_are_not_found(
    world: GrantWorld, engine: sa.Engine, app: psycopg.Connection
) -> None:
    request_id = world.approved()
    other = GrantWorld(engine, app)
    other_agent_id, other_credential_id = uuid.uuid4(), uuid.uuid4()
    with app.transaction():
        _insert(app, "agents", {"id": other_agent_id, "tenant_id": world.tenant_id,
                                "name": f"other-{other_agent_id.hex[:12]}", "status": "ACTIVE",
                                "created_at": EARLIEST, "updated_at": EARLIEST,
                                "revoked_at": None})  # fmt: skip
        _insert(app, "agent_credentials", {"id": other_credential_id,
                                           "tenant_id": world.tenant_id,
                                           "agent_id": other_agent_id,
                                           "credential_hash": uuid.uuid4().bytes * 2,
                                           "hash_key_id": "k1", "scopes": ["purchase:create"],
                                           "created_at": EARLIEST,
                                           "expires_at": NOW + timedelta(days=30)})  # fmt: skip
    sibling = AgentContext(world.tenant_id, other_agent_id, other_credential_id, "cid-sibling")
    world.clock.current = other.clock.current = ISSUED_AT

    for context, target in (
        (sibling, request_id),  # same tenant, another agent's request
        (other.agent, request_id),  # another tenant
        (world.agent, uuid.uuid4()),  # unknown
    ):
        with pytest.raises(PurchaseRequestNotFoundError):
            world.issue_use_case()(context, target)

    assert world.grants(request_id) == []
    assert world.request(request_id)["status"] == "APPROVED"


def test_a_revoked_credential_is_refused_and_recorded_and_changes_nothing(
    world: GrantWorld,
) -> None:
    request_id = world.approved()
    world.conn.execute(
        "UPDATE agentpay.agent_credentials SET revoked_at = %s,"
        " revocation_reason = 'AGENT_REVOKED' WHERE id = %s",
        (NOW + timedelta(seconds=30), world.credential_id),
    )
    world.clock.current = ISSUED_AT

    with pytest.raises(CredentialNoLongerValidError) as refused:
        world.issue(request_id)

    assert refused.value.reason.value == "agent_revoked"
    assert world.grants(request_id) == []
    assert world.request(request_id)["status"] == "APPROVED"
    [rejected] = world.audit("auth.rejected")
    assert rejected["metadata"] == {"reason": "agent_revoked"}
    assert rejected["resource_id"] == world.credential_id


def test_a_hold_that_is_not_held_is_an_invariant_violation_and_nothing_changes(
    world: GrantWorld,
) -> None:
    request_id = world.approved()
    world.conn.execute(
        "UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
        " WHERE purchase_request_id = %s",
        (NOW + timedelta(seconds=10), request_id),
    )
    # Release the counter with the hold, as a real release does: otherwise the committed
    # corruption leaves a bucket discrepancy (a) in the shared session database that every
    # later all-tenant reconciliation (test_reservation_janitor_qa's drain) reports.
    world.conn.execute(
        "UPDATE agentpay.budget_buckets b SET reserved_minor = b.reserved_minor - r.amount_minor"
        "  FROM agentpay.spending_reservations r WHERE r.purchase_request_id = %s"
        "   AND b.tenant_id = r.tenant_id AND b.agent_id = r.agent_id"
        "   AND b.currency = r.currency AND b.budget_period = r.budget_period",
        (request_id,),
    )
    world.clock.current = ISSUED_AT

    with pytest.raises(InvariantViolationError):
        world.issue(request_id)

    assert world.grants(request_id) == []
    assert world.request(request_id)["status"] == "APPROVED"


def test_a_lock_wait_over_the_timeout_is_busy_and_nothing_changes(
    world: GrantWorld, postgres: PostgresInstance
) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    with RowLock(postgres, request_id), pytest.raises(PurchaseRequestBusyError):
        world.issue(request_id)
    assert world.grants(request_id) == []
    assert world.request(request_id)["status"] == "APPROVED"


# ---- F-77: the backend is lost before COMMIT -------------------------------------------------


class _AfterGrantInsert:
    def __init__(self, inner: Any, kill: Callable[[], None]) -> None:
        self._inner = inner
        self._kill = kill

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._inner, name)
        if name != "add":
            return attribute

        def add(*args: Any, **kwargs: Any) -> Any:
            result = attribute(*args, **kwargs)
            self._kill()
            return result

        return add


class KilledAfterGrantInsert(SqlUnitOfWork):
    def __init__(self, engine: sa.Engine, postgres: PostgresInstance) -> None:
        super().__init__(engine)
        self._postgres = postgres

    def _terminate(self) -> None:
        assert self._connection is not None
        pid = self._connection.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
        with self._postgres.connect_superuser() as admin:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))

    @property
    def authorization_grants(self) -> Any:
        return _AfterGrantInsert(super().authorization_grants, self._terminate)


def test_backend_lost_before_commit_issues_nothing(
    world: GrantWorld, engine: sa.Engine, postgres: PostgresInstance
) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    faulty = world.issue_use_case(lambda: KilledAfterGrantInsert(engine, postgres))

    with pytest.raises(sa.exc.DBAPIError):
        faulty(world.agent, request_id)

    assert world.grants(request_id) == []
    assert world.request(request_id)["status"] == "APPROVED"
    assert world.reservation(request_id)["status"] == "HELD"
    assert world.audit("grant.issued") == []
    engine.dispose()  # drop the pooled connection whose backend was terminated

    issued = world.issue(request_id)  # the caller simply calls issue again

    assert issued.reissued is False
    assert world.grant(request_id)["status"] == "ISSUED"


# ---- boundary re-evaluation at issue and re-issue (DATA_MODEL §19.7; F-82) ------------------


def _assert_released(world: GrantWorld, request_id: uuid.UUID, status: str) -> None:
    assert world.request(request_id)["status"] == status
    reservation = world.reservation(request_id)
    assert (reservation["status"], reservation["closed_at"]) == ("RELEASED", world.clock.current)
    assert world.reserved() == 0


@pytest.mark.parametrize("reissue", [False, True], ids=["issue", "reissue"])
def test_b1_a_hard_code_now_denies_releases_and_revokes(world: GrantWorld, reissue: bool) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    grant_id = world.issue(request_id).view.grant_id if reissue else None
    world.policy(allowed=(OTHER_MERCHANT,), blocked=(MERCHANT,))
    world.clock.current = ISSUED_AT + timedelta(minutes=1)

    with pytest.raises(PurchaseRequestRevalidationDeniedError) as refused:
        world.issue(request_id)

    assert refused.value.reason_codes == (ReasonCode.MERCHANT_BLOCKED,)
    assert refused.value.request_status is PurchaseStatus.DENIED
    _assert_released(world, request_id, "DENIED")
    if reissue:
        row = world.grant(request_id)
        assert (row["status"], row["closed_at"]) == ("REVOKED", world.clock.current)
    else:
        assert world.grants(request_id) == []
    [audit] = world.audit("purchase_request.revalidation_denied")
    assert (audit["actor_type"], audit["actor_id"]) == ("agent", world.agent_id)
    assert audit["metadata"] == {
        "boundary": "issue",
        "grant_id": None if grant_id is None else str(grant_id),
        "reservation_id": str(world.reservation(request_id)["id"]),
        "policy_version_id": audit["metadata"]["policy_version_id"],
        "decision": "DENY",
        "reason_codes": ["MERCHANT_BLOCKED"],
    }
    assert world.audit("grant.reissued") == []
    world.reconciled()

    with pytest.raises(PurchaseRequestNotApprovedError):  # the 409 was not stored
        world.issue(request_id)


def test_b1_a_suspended_agent_is_denied_at_issue(world: GrantWorld) -> None:
    request_id = world.approved()
    world.conn.execute(
        "UPDATE agentpay.agents SET status = 'SUSPENDED', updated_at = %s WHERE id = %s",
        (NOW + timedelta(seconds=30), world.agent_id),
    )
    world.clock.current = ISSUED_AT

    with pytest.raises(PurchaseRequestRevalidationDeniedError) as refused:
        world.issue(request_id)

    assert refused.value.reason_codes == (ReasonCode.AGENT_SUSPENDED,)
    _assert_released(world, request_id, "DENIED")
    world.reconciled()


@pytest.mark.parametrize("reissue", [False, True], ids=["issue", "reissue"])
def test_b2_a_lowered_daily_limit_denies_with_daily_limit_exceeded_alone(
    world: GrantWorld, reissue: bool
) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    if reissue:
        world.issue(request_id)
    world.policy(daily=SMALL - 1)
    world.clock.current = ISSUED_AT + timedelta(minutes=1)

    with pytest.raises(PurchaseRequestRevalidationDeniedError) as refused:
        world.issue(request_id)

    assert refused.value.reason_codes == (ReasonCode.DAILY_LIMIT_EXCEEDED,)
    _assert_released(world, request_id, "DENIED")
    if reissue:
        assert world.grant(request_id)["status"] == "REVOKED"
    world.reconciled()


@pytest.mark.parametrize("reissue", [False, True], ids=["issue", "reissue"])
def test_b4_an_approval_now_required_and_absent_cancels_releases_and_revokes(
    world: GrantWorld, reissue: bool
) -> None:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    grant_id = world.issue(request_id).view.grant_id if reissue else None
    world.policy(threshold=SMALL - 1)
    world.clock.current = ISSUED_AT + timedelta(minutes=1)

    with pytest.raises(ApprovalRequiredError) as refused:
        world.issue(request_id)

    assert refused.value.request_status is PurchaseStatus.CANCELLED
    assert refused.value.code == "approval_required"
    _assert_released(world, request_id, "CANCELLED")
    if reissue:
        assert world.grant(request_id)["status"] == "REVOKED"
    else:
        assert world.grants(request_id) == []
    [audit] = world.audit("purchase_request.cancelled")
    assert audit["metadata"] == {
        "boundary": "issue",
        "reason": "approval_required",
        "grant_id": None if grant_id is None else str(grant_id),
        "reservation_id": str(world.reservation(request_id)["id"]),
    }
    world.reconciled()


def test_the_creation_time_decision_is_never_rewritten(world: GrantWorld) -> None:
    request_id = world.approved()
    world.policy(allowed=(OTHER_MERCHANT,), blocked=(MERCHANT,))
    world.clock.current = ISSUED_AT
    with pytest.raises(PurchaseRequestRevalidationDeniedError):
        world.issue(request_id)
    row = world.one(
        "SELECT decision, reason_codes FROM agentpay.purchase_requests WHERE id = %s", request_id
    )
    assert (row["decision"], row["reason_codes"]) == ("AUTHORIZE", ["WITHIN_POLICY"])
