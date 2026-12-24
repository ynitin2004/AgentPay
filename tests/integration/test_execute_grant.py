"""Execute claim against real PostgreSQL as ``agentpay_app``, at use-case level (task M5-05b;
DATA_MODEL §19.3, §19.6, §19.9.2, §19.9.4; API_SPEC §17.4, §17.5, §17.8, §17.11; ADR-118,
ADR-123, ADR-126; F-17, F-81 at use-case level, F-92, C-4 sequential).

One test per §19.9.2 outcome: the claim; replay byte-identical with no new audit; conflict with
its audit; another agent's, another tenant's and an unknown grant ``404``; wrong token ``403``
(audited, key not consumed); binding ``409`` (audited, field names only); unusable ``409``;
non-``HELD`` hold ``500``; unloaded grant key ``500``. Outcomes are read back from the database.

Reconciliation: (a) and (b) after every test; (c) and (d) where their M4 reading is still right
(``GrantWorld.reconciled``), until M5-12's (c')/(d')/(e) replace them.
"""

from __future__ import annotations

import hashlib
import json
import socket
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.context import AdminContext, AgentContext
from agentpay.application.errors import (
    CredentialNoLongerValidError,
    ExecutionNotFoundError,
    GrantBindingMismatchError,
    GrantKeyUnavailableError,
    GrantNotFoundError,
    GrantNotUsableError,
    IdempotencyKeyConflictError,
    InvalidGrantError,
    InvariantViolationError,
    PurchaseRequestBusyError,
)
from agentpay.application.execute_grant import ExecuteGrant, ExecutionClaim, ExecutionDraft
from agentpay.application.get_execution import ExecutionView, GetExecution
from agentpay.application.get_purchase_request import GetPurchaseRequest
from agentpay.application.list_purchase_requests import ListPurchaseRequests
from agentpay.audit.records import Actor
from agentpay.domain.grant import GrantStatus
from agentpay.domain.secret import Secret
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.grant_keyring import GrantKeyring

from .conftest import PostgresInstance
from .test_approve_deny import EARLIEST, MERCHANT, NOW, OTHER_MERCHANT
from .test_issue_grant import ISSUED_AT, KEY, KEY_ID, SMALL, GrantWorld, RowLock
from .test_request_expiry import _insert

pytestmark = pytest.mark.integration

EXECUTED_AT = ISSUED_AT + timedelta(seconds=10)
EXEC_KEY = "exec-key-1"
WRONG_TOKEN = "grt_" + "Z" * 43


def render_execution(view: ExecutionView) -> bytes:
    """A deterministic stand-in for the API's transport schema (M5-09)."""
    return json.dumps(
        {
            "execution_id": str(view.execution_id),
            "request_id": str(view.request_id),
            "grant_id": str(view.grant_id),
            "agent_id": str(view.agent_id),
            "merchant_id": view.merchant_id,
            "amount_minor": view.amount_minor,
            "currency": view.currency,
            "status": view.status.value,
            "attempt_count": view.attempt_count,
            "result": None,
            "failure_code": None if view.failure_code is None else view.failure_code.value,
            "created_at": view.created_at.isoformat(),
            "updated_at": view.updated_at.isoformat(),
            "completed_at": None,
        },
        sort_keys=True,
    ).encode()


class ExecuteWorld(GrantWorld):
    """The grant world plus execute and the M5 reads on the same database and clock."""

    def __init__(self, engine: sa.Engine, app: psycopg.Connection) -> None:
        super().__init__(engine, app)
        self.authorized_token: dict[uuid.UUID, str] = {}

    def execute_use_case(self, keyring: GrantKeyring | None = None) -> ExecuteGrant:
        return ExecuteGrant(
            self.factory, self.clock, self.ids, keyring or self.keyring, render_execution
        )

    def authorized(self, amount: int = SMALL) -> tuple[uuid.UUID, uuid.UUID, str]:
        """An ``AUTHORIZED`` request: ``(request_id, grant_id, token)``."""
        request_id = self.approved(amount)
        self.clock.current = max(self.clock.current, ISSUED_AT)
        issued = self.issue(request_id)
        token = issued.token.reveal()
        assert isinstance(token, str)
        return request_id, issued.view.grant_id, token

    def execute(
        self,
        grant_id: uuid.UUID,
        token: str,
        key: str = EXEC_KEY,
        *,
        merchant_id: str = MERCHANT,
        amount_minor: int = SMALL,
        currency: str = "INR",
        context: AgentContext | None = None,
        keyring: GrantKeyring | None = None,
    ) -> ExecutionClaim:
        return self.execute_use_case(keyring)(
            context or self.agent,
            grant_id,
            key,
            ExecutionDraft(
                grant_token=Secret(token),
                merchant_id=merchant_id,
                amount_minor=amount_minor,
                currency=currency,
            ),
        )

    def executions(self, request_id: uuid.UUID) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT * FROM agentpay.execution_attempts WHERE purchase_request_id = %s", request_id
        )

    def execute_records(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT * FROM agentpay.idempotency_records"
            " WHERE tenant_id = %s AND operation = 'execution.create' ORDER BY created_at, id",
            self.tenant_id,
        )

    def state(self, request_id: uuid.UUID) -> tuple[Any, ...]:
        return (
            self.request(request_id),
            self.reservation(request_id),
            self.grant(request_id),
            self.executions(request_id),
            self.execute_records(),
            self.reserved(),
        )

    def audit_count(self) -> int:
        return len(self.all_audit_text().splitlines())


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def world(engine: sa.Engine, app: psycopg.Connection) -> ExecuteWorld:
    return ExecuteWorld(engine, app)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any Python-level socket connect fails the test. The database driver (libpq) connects in
    C, outside these functions, so only a network call made by the use case would trip it."""

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("the execute claim made a network call (ADR-031)")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


# ---- the claim -------------------------------------------------------------------------------


def test_a_claim_inserts_exactly_one_pending_execution_and_makes_no_network_call(
    world: ExecuteWorld, no_network: None
) -> None:
    request_id, grant_id, token = world.authorized()
    grant_before = world.grant(request_id)
    world.clock.current = EXECUTED_AT

    claim = world.execute(grant_id, token)

    assert claim.replayed is False
    [execution] = world.executions(request_id)
    assert execution["id"] == claim.execution_id
    assert (execution["tenant_id"], execution["agent_id"], execution["grant_id"]) == (
        world.tenant_id,
        world.agent_id,
        grant_id,
    )
    assert (execution["merchant_id"], execution["amount_minor"], execution["currency"]) == (
        MERCHANT,
        SMALL,
        "INR",
    )
    assert execution["status"] == "PENDING"
    assert execution["attempt_count"] == 0
    assert execution["next_attempt_at"] == EXECUTED_AT
    assert execution["lease_expires_at"] is None
    assert execution["outcome_uncertain"] is False
    assert execution["last_error_code"] is None and execution["failure_code"] is None
    assert execution["simulator_reference"] is None and execution["result_recorded_at"] is None
    assert execution["created_at"] == execution["updated_at"] == EXECUTED_AT
    assert execution["completed_at"] is None
    grant = world.grant(request_id)
    assert (grant["status"], grant["claimed_at"], grant["updated_at"]) == (
        "CLAIMED",
        EXECUTED_AT,
        EXECUTED_AT,
    )
    assert grant["closed_at"] is None
    assert (grant["grant_hash"], grant["expires_at"]) == (
        grant_before["grant_hash"],
        grant_before["expires_at"],
    )
    request = world.request(request_id)
    assert (request["status"], request["updated_at"]) == ("EXECUTING", EXECUTED_AT)
    assert world.reservation(request_id)["status"] == "HELD"
    assert world.reserved() == SMALL  # the hold stays; only settlement moves it
    [record] = world.execute_records()
    assert (record["agent_id"], record["resource_id"], record["response_status"]) == (
        world.agent_id,
        request_id,
        202,
    )
    assert bytes(record["response_body"]) == claim.body
    assert record["expires_at"] == record["created_at"] + timedelta(hours=24)
    body = json.loads(claim.body)
    assert body["execution_id"] == str(claim.execution_id)
    assert (body["status"], body["attempt_count"], body["result"]) == ("PENDING", 0, None)
    [audit] = world.audit("execution.requested")
    assert (audit["actor_type"], audit["actor_id"], audit["resource_id"]) == (
        "agent",
        world.agent_id,
        request_id,
    )
    assert audit["metadata"] == {
        "execution_id": str(claim.execution_id),
        "grant_id": str(grant_id),
        "revalidation_decision": "AUTHORIZE",
        "revalidation_reason_codes": ["WITHIN_POLICY"],
        "revalidation_policy_version_id": audit["metadata"]["revalidation_policy_version_id"],
    }
    text = world.all_audit_text()
    assert token not in text and token[4:] not in text and EXEC_KEY not in text
    world.reconciled(request_level=False)


def test_the_currency_may_be_sent_in_any_case(world: ExecuteWorld) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    world.execute(grant_id, token, currency="inr")
    assert world.grant(request_id)["status"] == "CLAIMED"


# ---- replay and conflict (API_SPEC §17.8) -----------------------------------------------------


def test_a_replay_is_byte_identical_with_the_same_execution_and_no_new_audit(
    world: ExecuteWorld,
) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    first = world.execute(grant_id, token)
    audit_count = world.audit_count()
    state = world.state(request_id)
    # Whatever happened since: here the grant's own expiry has passed (F-17).
    world.clock.current = world.grant(request_id)["expires_at"] + timedelta(minutes=1)

    again = world.execute(grant_id, token)

    assert again.replayed is True
    assert (again.execution_id, again.body) == (first.execution_id, first.body)
    assert world.state(request_id) == state
    assert world.audit_count() == audit_count


def test_a_replay_does_not_re_verify_the_token(world: ExecuteWorld) -> None:
    """API_SPEC §17.8: the token is not in the hash, so the replay creates nothing and reveals
    only the execution ID the agent can already read."""
    _, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    first = world.execute(grant_id, token)
    again = world.execute(grant_id, WRONG_TOKEN)
    assert (again.replayed, again.execution_id) == (True, first.execution_id)
    assert world.audit("grant.rejected") == []


def test_the_same_key_with_another_binding_is_a_conflict_audited_in_its_own_transaction(
    world: ExecuteWorld,
) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    world.execute(grant_id, token)
    state = world.state(request_id)

    with pytest.raises(IdempotencyKeyConflictError):
        world.execute(grant_id, token, amount_minor=SMALL + 1)

    assert world.state(request_id) == state
    [audit] = world.audit("execution.idempotency_conflict")
    assert (audit["actor_type"], audit["resource_id"]) == ("agent", request_id)
    assert audit["metadata"] == {
        "operation": "execution.create",
        "idempotency_key_sha256": hashlib.sha256(EXEC_KEY.encode()).hexdigest(),
    }


def test_the_same_key_for_another_grant_is_a_conflict(world: ExecuteWorld) -> None:
    first_request, first_grant, first_token = world.authorized()
    second_request, second_grant, second_token = world.authorized()
    world.clock.current = EXECUTED_AT
    world.execute(first_grant, first_token)

    with pytest.raises(IdempotencyKeyConflictError):
        world.execute(second_grant, second_token)

    assert world.grant(second_request)["status"] == "ISSUED"
    assert world.executions(second_request) == []
    [audit] = world.audit("execution.idempotency_conflict")
    assert audit["resource_id"] == first_request  # the purchase the key already executed


def test_a_used_key_with_an_unknown_grant_is_a_conflict_and_a_fresh_key_is_not_found(
    world: ExecuteWorld,
) -> None:
    _, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    world.execute(grant_id, token)

    with pytest.raises(IdempotencyKeyConflictError):
        world.execute(uuid.uuid4(), token)
    with pytest.raises(GrantNotFoundError):
        world.execute(uuid.uuid4(), token, key="exec-key-unused")
    assert len(world.execute_records()) == 1


def test_the_purchase_and_execute_keys_are_separate_scopes(world: ExecuteWorld) -> None:
    """The same string used to create a purchase is a different key for execute (§17.8)."""
    request_id, grant_id, token = world.authorized()
    purchase_key = world.one(
        "SELECT idempotency_key FROM agentpay.idempotency_records"
        " WHERE resource_id = %s AND operation = 'purchase_request.create'",
        request_id,
    )["idempotency_key"]
    world.clock.current = EXECUTED_AT
    claim = world.execute(grant_id, token, key=purchase_key)
    assert claim.replayed is False


def test_an_expired_key_is_taken_over_once(world: ExecuteWorld, postgres: PostgresInstance) -> None:
    """A stored record past its 24 h retention is absent, whether or not the janitor ran
    (API_SPEC §5.2); the grant used under it stays used."""
    first_request, first_grant, first_token = world.authorized()
    world.clock.current = EXECUTED_AT
    world.execute(first_grant, first_token)
    with postgres.connect_superuser() as admin:  # the app role may not move these columns
        admin.execute(
            "UPDATE agentpay.idempotency_records SET created_at = created_at - interval"
            " '25 hours', expires_at = expires_at - interval '25 hours'"
            " WHERE operation = 'execution.create' AND tenant_id = %s",
            (world.tenant_id,),
        )
    second_request, second_grant, second_token = world.authorized()
    world.clock.current = EXECUTED_AT + timedelta(seconds=30)

    claim = world.execute(second_grant, second_token)

    assert claim.replayed is False
    [record] = world.execute_records()
    assert record["resource_id"] == second_request
    assert world.grant(first_request)["status"] == "CLAIMED"


# ---- refusals ----------------------------------------------------------------------------------


def _other_agent(world: ExecuteWorld, app: psycopg.Connection) -> AgentContext:
    agent_id, credential_id = uuid.uuid4(), uuid.uuid4()
    with app.transaction():
        _insert(app, "agents", {"id": agent_id, "tenant_id": world.tenant_id,
                                "name": f"other-{agent_id.hex[:12]}", "status": "ACTIVE",
                                "created_at": EARLIEST, "updated_at": EARLIEST,
                                "revoked_at": None})  # fmt: skip
        _insert(app, "agent_credentials", {"id": credential_id, "tenant_id": world.tenant_id,
                                           "agent_id": agent_id,
                                           "credential_hash": uuid.uuid4().bytes * 2,
                                           "hash_key_id": "k1",
                                           "scopes": ["purchase:create"],
                                           "created_at": EARLIEST,
                                           "expires_at": NOW + timedelta(days=30)})  # fmt: skip
    return AgentContext(world.tenant_id, agent_id, credential_id, "cid-sibling")


def test_another_agents_or_tenants_grant_and_an_unknown_id_are_not_found(
    world: ExecuteWorld, engine: sa.Engine, app: psycopg.Connection
) -> None:
    request_id, grant_id, token = world.authorized()
    sibling = _other_agent(world, app)
    other = ExecuteWorld(engine, app)
    world.clock.current = other.clock.current = EXECUTED_AT
    state = world.state(request_id)
    audit_count = world.audit_count()

    for context, target in (
        (sibling, grant_id),
        (other.agent, grant_id),
        (world.agent, uuid.uuid4()),
    ):
        with pytest.raises(GrantNotFoundError):
            world.execute(target, token, context=context)

    assert world.state(request_id) == state
    assert world.audit_count() == audit_count  # R17 is the API's record, not the use case's


def test_a_wrong_token_is_403_audited_and_the_key_stays_free(world: ExecuteWorld) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    state = world.state(request_id)

    with pytest.raises(InvalidGrantError) as refused:
        world.execute(grant_id, WRONG_TOKEN)

    assert refused.value.code == "invalid_grant"
    assert world.state(request_id) == state
    [audit] = world.audit("grant.rejected")
    assert (audit["actor_type"], audit["actor_id"], audit["resource_id"]) == (
        "agent",
        world.agent_id,
        request_id,
    )
    assert audit["metadata"] == {"grant_id": str(grant_id), "reason": "token_mismatch"}
    assert WRONG_TOKEN[4:] not in world.all_audit_text()

    claim = world.execute(grant_id, token)  # the same key, now with the right token
    assert claim.replayed is False
    assert world.grant(request_id)["status"] == "CLAIMED"


def test_a_token_from_a_reissue_replaces_the_old_one(world: ExecuteWorld) -> None:
    request_id, grant_id, old_token = world.authorized()
    world.clock.current = ISSUED_AT + timedelta(seconds=5)
    new_token = world.issue(request_id).token.reveal()
    assert isinstance(new_token, str)
    world.clock.current = EXECUTED_AT

    with pytest.raises(InvalidGrantError):
        world.execute(grant_id, old_token)
    world.execute(grant_id, new_token)
    assert world.grant(request_id)["status"] == "CLAIMED"


@pytest.mark.parametrize(
    ("overrides", "fields"),
    [
        ({"merchant_id": OTHER_MERCHANT}, ["merchant_id"]),
        ({"amount_minor": SMALL - 1}, ["amount_minor"]),
        ({"currency": "USD"}, ["currency"]),
        (
            {"merchant_id": OTHER_MERCHANT, "amount_minor": SMALL + 1, "currency": "USD"},
            ["merchant_id", "amount_minor", "currency"],
        ),
    ],
)
def test_a_binding_mismatch_is_409_audited_with_field_names_only(
    world: ExecuteWorld, overrides: dict[str, Any], fields: list[str]
) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    state = world.state(request_id)

    with pytest.raises(GrantBindingMismatchError) as refused:
        world.execute(grant_id, token, **overrides)

    assert list(refused.value.fields) == fields
    assert world.state(request_id) == state
    [audit] = world.audit("grant.rejected")
    assert audit["metadata"] == {
        "grant_id": str(grant_id),
        "reason": "binding_mismatch",
        "fields": fields,
    }
    text = world.all_audit_text().split("grant.rejected", 1)[1]
    assert OTHER_MERCHANT not in text and str(SMALL - 1) not in text and "USD" not in text

    world.execute(grant_id, token)  # key not consumed
    assert world.grant(request_id)["status"] == "CLAIMED"


def test_the_token_is_checked_before_the_binding(world: ExecuteWorld) -> None:
    _, grant_id, _ = world.authorized()
    world.clock.current = EXECUTED_AT
    with pytest.raises(InvalidGrantError):
        world.execute(grant_id, WRONG_TOKEN, merchant_id=OTHER_MERCHANT)
    [audit] = world.audit("grant.rejected")
    assert audit["metadata"]["reason"] == "token_mismatch"


def test_a_revoked_grant_is_not_usable(world: ExecuteWorld) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = ISSUED_AT + timedelta(seconds=5)
    world.revoke(grant_id)
    world.clock.current = EXECUTED_AT
    state = world.state(request_id)

    with pytest.raises(GrantNotUsableError) as refused:
        world.execute(grant_id, token)

    assert refused.value.grant_status is GrantStatus.REVOKED
    assert world.state(request_id) == state


def test_a_grant_at_its_own_expiry_is_reported_expired_and_not_claimed(
    world: ExecuteWorld,
) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = world.grant(request_id)["expires_at"]  # before the request deadline
    state = world.state(request_id)

    with pytest.raises(GrantNotUsableError) as refused:
        world.execute(grant_id, token)

    assert refused.value.grant_status is GrantStatus.EXPIRED
    assert world.state(request_id) == state
    assert world.grant(request_id)["status"] == "ISSUED"  # stored; derived EXPIRED


def test_a_grant_one_microsecond_before_its_expiry_is_claimed(world: ExecuteWorld) -> None:
    request_id, grant_id, token = world.authorized()
    expires_at = world.grant(request_id)["expires_at"]
    world.clock.current = expires_at - timedelta(microseconds=1)
    world.execute(grant_id, token)
    assert world.grant(request_id)["claimed_at"] == expires_at - timedelta(microseconds=1)


def test_a_second_key_for_a_claimed_grant_is_not_usable(world: ExecuteWorld) -> None:
    """A17, C-4 (sequential form; the concurrent form is M5-07): one claim, one execution."""
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    first = world.execute(grant_id, token)

    with pytest.raises(GrantNotUsableError) as refused:
        world.execute(grant_id, token, key="exec-key-2")

    assert refused.value.grant_status is GrantStatus.CLAIMED
    assert [row["id"] for row in world.executions(request_id)] == [first.execution_id]
    assert len(world.execute_records()) == 1  # the second key was not consumed


def test_a_hold_that_is_not_held_is_500_and_nothing_changes(world: ExecuteWorld) -> None:
    request_id, grant_id, token = world.authorized()
    world.conn.execute(
        "UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
        " WHERE purchase_request_id = %s",
        (ISSUED_AT + timedelta(seconds=1), request_id),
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
    world.clock.current = EXECUTED_AT
    before = (world.request(request_id), world.grant(request_id), world.execute_records())

    with pytest.raises(InvariantViolationError):
        world.execute(grant_id, token)

    assert (world.request(request_id), world.grant(request_id), world.execute_records()) == before
    assert world.executions(request_id) == []


def test_unloaded_grant_key_is_500(world: ExecuteWorld, caplog: pytest.LogCaptureFixture) -> None:
    """F-92: the grant was hashed with a key this process has not loaded; fail closed."""
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    state = world.state(request_id)
    rotated = GrantKeyring("next", Secret(KEY + b"-next"), {})

    with caplog.at_level("ERROR"), pytest.raises(GrantKeyUnavailableError) as refused:
        world.execute(grant_id, token, keyring=rotated)

    assert refused.value.code == "internal_error"
    assert world.state(request_id) == state
    assert world.audit("grant.rejected") == []
    [logged] = [r for r in caplog.records if r.getMessage() == "grant.key_unavailable"]
    assert getattr(logged, "grant_id", None) == str(grant_id)
    assert token not in caplog.text and token[4:] not in caplog.text

    # A previous key still verifies (ADR-060 rotation): the old key moved to "previous".
    with_previous = GrantKeyring("next", Secret(KEY + b"-next"), {KEY_ID: Secret(KEY)})
    world.execute(grant_id, token, keyring=with_previous)
    assert world.grant(request_id)["status"] == "CLAIMED"


def test_a_revoked_credential_is_401_recorded_before_anything_else(world: ExecuteWorld) -> None:
    request_id, grant_id, token = world.authorized()
    world.conn.execute(
        "UPDATE agentpay.agent_credentials SET revoked_at = %s,"
        " revocation_reason = 'AGENT_REVOKED' WHERE id = %s",
        (ISSUED_AT + timedelta(seconds=1), world.credential_id),
    )
    world.clock.current = EXECUTED_AT
    state = world.state(request_id)

    for target in (grant_id, uuid.uuid4()):  # also for a grant it cannot see
        with pytest.raises(CredentialNoLongerValidError) as refused:
            world.execute(target, token)
        assert refused.value.reason.value == "agent_revoked"

    assert world.state(request_id) == state
    assert len(world.audit("auth.rejected")) == 2


def test_a_lock_wait_over_the_timeout_is_busy_and_nothing_changes(
    world: ExecuteWorld, postgres: PostgresInstance
) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    state = world.state(request_id)
    with RowLock(postgres, request_id), pytest.raises(PurchaseRequestBusyError):
        world.execute(grant_id, token)
    assert world.state(request_id) == state


# ---- reads (DATA_MODEL §19.9.4; API_SPEC §17.5, §17.11) --------------------------------------


def test_get_execution_and_the_purchase_members(
    world: ExecuteWorld, app: psycopg.Connection
) -> None:
    request_id, grant_id, token = world.authorized()
    human = AdminContext(world.tenant_id, Actor.human(world.human_id), "cid-read")
    reads = GetPurchaseRequest(world.factory, world.clock)
    before = reads(world.agent, request_id)
    assert before.grant is not None and before.execution is None
    assert (before.grant.grant_id, before.grant.status) == (grant_id, GrantStatus.ISSUED)
    world.clock.current = EXECUTED_AT
    claim = world.execute(grant_id, token)

    view = GetExecution(world.factory)(world.agent, claim.execution_id)

    assert (view.execution_id, view.request_id, view.grant_id) == (
        claim.execution_id,
        request_id,
        grant_id,
    )
    assert (view.status.value, view.attempt_count, view.result) == ("PENDING", 0, None)
    assert render_execution(view) == claim.body
    assert GetExecution(world.factory)(human, claim.execution_id) == view
    sibling = _other_agent(world, app)
    with pytest.raises(ExecutionNotFoundError):
        GetExecution(world.factory)(sibling, claim.execution_id)
    for reader in (world.agent, human):
        purchase = reads(reader, request_id)
        assert purchase.grant is not None and purchase.execution is not None
        assert (purchase.grant.grant_id, purchase.grant.status) == (grant_id, GrantStatus.CLAIMED)
        assert (purchase.execution.execution_id, purchase.execution.status.value) == (
            claim.execution_id,
            "PENDING",
        )
    [listed] = [
        item
        for item in ListPurchaseRequests(world.factory, world.clock)(world.agent).items
        if item.request_id == request_id
    ]
    assert listed.execution is not None and listed.execution.execution_id == claim.execution_id


def test_the_purchase_view_reports_a_lapsed_grant_expired(world: ExecuteWorld) -> None:
    request_id, _, _ = world.authorized()
    world.clock.current = world.grant(request_id)["expires_at"]
    view = GetPurchaseRequest(world.factory, world.clock)(world.agent, request_id)
    assert view.grant is not None and view.grant.status is GrantStatus.EXPIRED
    assert world.grant(request_id)["status"] == "ISSUED"
