"""Approve and deny use cases with in-memory fakes (DATA_MODEL §18.7 A1-A15, §18.8; API_SPEC
§16.3, §16.4, §16.7). The same rows against PostgreSQL: tests/integration/test_approve_deny.py."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from identity_fakes import FakeLockTimeout, IdentityStore, MembershipRow

from agentpay.application.approval_transaction import (
    APPROVE_OPERATION,
    DENY_OPERATION,
    LOCK_TIMEOUT_MILLISECONDS,
)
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
    BudgetBusyError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvalidIdempotencyKeyError,
    InvariantViolationError,
    PurchaseRequestBusyError,
    PurchaseRequestNotFoundError,
    PurchaseRequestNotPendingError,
)
from agentpay.application.purchase_views import PurchaseRequestView
from agentpay.application.repositories import AgentRow, CredentialRow
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor
from agentpay.domain.approval import ApprovalAction, ApprovalOutcome, InvalidNoteError
from agentpay.domain.canonical import approval_request_hash
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus
from agentpay.identity.agents import AgentStatus
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.identity.scopes import Scope

NOW = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
DECIDED = NOW + timedelta(minutes=20)
TTL = 3600
DAILY = 15_000_000
AMOUNT = 3_000_000  # above the 2_500_000 threshold: PENDING_APPROVAL
KEY = "approve-key-1"
MERCHANT = "merchant-flipkart-demo"


class FakeClock:
    def __init__(self) -> None:
        self.value = NOW

    def now(self) -> datetime:
        return self.value


class RandomIds:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


def _render(view: PurchaseRequestView) -> bytes:
    approval = view.approval
    return json.dumps(
        {
            "request_id": str(view.request_id),
            "status": view.status.value,
            "reservation": None if view.reservation is None else view.reservation.status.value,
            "approval": None
            if approval is None
            else {
                "approval_id": str(approval.approval_id),
                "action": approval.action.value,
                "outcome": approval.outcome.value,
                "approver": str(approval.approver_id),
                "note": approval.note,
                "revalidation": None
                if approval.revalidation is None
                else {
                    "decision": approval.revalidation.decision.value,
                    "reason_codes": [c.value for c in approval.revalidation.reason_codes],
                    "policy_version_id": None
                    if approval.revalidation.policy_version_id is None
                    else str(approval.revalidation.policy_version_id),
                    "policy_version": approval.revalidation.policy_version,
                },
                "decided_at": approval.decided_at.isoformat(),
            },
        },
        sort_keys=True,
    ).encode()


class World:
    def __init__(self) -> None:
        self.store = IdentityStore()
        self.clock = FakeClock()
        self.renders = 0
        self.tenant_id = uuid.uuid4()
        self.store.state.seed_tenant(self.tenant_id)
        self.agent_id = self._agent()
        self.approver_id = uuid.uuid4()
        self.store.state.memberships[self.approver_id] = MembershipRow(
            tenant_id=self.tenant_id, tenant_admin=False, approver=True
        )
        self.context = ApproverContext(
            tenant_id=self.tenant_id,
            human_principal_id=self.approver_id,
            correlation_id="cid-approve-1",
        )

        def render(view: PurchaseRequestView) -> bytes:
            self.renders += 1
            return _render(view)

        ids = RandomIds()
        self.approve = ApprovePurchaseRequest(self.store.factory, self.clock, ids, render)
        self.deny = DenyPurchaseRequest(self.store.factory, self.clock, ids, render)
        self.create = CreatePurchaseRequest(
            self.store.factory, self.clock, ids, _render, reservation_ttl_seconds=TTL
        )
        self.policy()

    def _agent(self) -> uuid.UUID:
        agent_id, credential_id = uuid.uuid4(), uuid.uuid4()
        self.credential_id = credential_id
        self.store.state.agents[agent_id] = AgentRow(
            id=agent_id,
            tenant_id=self.tenant_id,
            name=f"agent-{agent_id.hex[:8]}",
            status=AgentStatus.ACTIVE,
            created_at=NOW,
            updated_at=NOW,
            revoked_at=None,
        )
        self.store.state.credentials[credential_id] = CredentialRow(
            id=credential_id,
            tenant_id=self.tenant_id,
            agent_id=agent_id,
            credential_hash=uuid.uuid4().bytes * 2,
            hash_key_id="k1",
            scopes=(Scope.PURCHASE_CREATE,),
            replaces_credential_id=None,
            created_at=NOW - timedelta(days=1),
            expires_at=NOW + timedelta(days=30),
            revoked_at=None,
            revocation_reason=None,
            last_used_at=None,
        )
        return agent_id

    def policy(
        self,
        *,
        maximum: int = 8_000_000,
        threshold: int = 2_500_000,
        daily: int = DAILY,
        currency: str = "INR",
        blocked: tuple[str, ...] = (),
        allowed: tuple[str, ...] = (MERCHANT, "merchant-amazon-demo"),
        valid_until: datetime | None = None,
    ) -> uuid.UUID:
        admin = AdminContext(
            tenant_id=self.tenant_id, actor=Actor.human(uuid.uuid4()), correlation_id="cid-adm"
        )
        current = next(
            (
                row.current_version
                for row in self.store.state.spending_policies.values()
                if row.agent_id == self.agent_id
            ),
            None,
        )
        result = CreatePolicyVersion(self.store.factory, self.clock, RandomIds())(
            admin,
            self.agent_id,
            PolicyDraft(
                limits=(PolicyLimitInput(currency, maximum, threshold, daily),),
                allowed_merchants=tuple(m for m in allowed if m not in blocked),
                blocked_merchants=blocked,
                valid_until=valid_until,
            ),
            base_version=current,
        )
        return result.view.policy_version_id

    def purchase(self, amount: int = AMOUNT, key: str | None = None) -> uuid.UUID:
        context = AgentContext(
            tenant_id=self.tenant_id,
            agent_id=self.agent_id,
            credential_id=self.credential_id,
            correlation_id="cid-create",
        )
        created = self.create(
            context,
            key or f"create-{uuid.uuid4().hex[:12]}",
            PurchaseDraft(
                merchant_id=MERCHANT, amount_minor=amount, currency="INR", purpose="Laptop"
            ),
        )
        return created.request_id

    def set_agent(self, status: AgentStatus) -> None:
        row = self.store.state.agents[self.agent_id]
        self.store.state.agents[self.agent_id] = dataclasses.replace(
            row, status=status, revoked_at=NOW if status is AgentStatus.REVOKED else None
        )

    def request(self, request_id: uuid.UUID):  # type: ignore[no-untyped-def]
        return self.store.state.purchase_requests[request_id]

    def reservation(self, request_id: uuid.UUID):  # type: ignore[no-untyped-def]
        return next(
            r
            for r in self.store.state.spending_reservations.values()
            if r.purchase_request_id == request_id
        )

    def reserved(self) -> int:
        return sum(b.reserved_minor for b in self.store.state.budget_buckets.values())

    def approvals(self) -> list:  # type: ignore[type-arg]
        return list(self.store.state.approvals.values())

    def records(self) -> list:  # type: ignore[type-arg]
        return list(self.store.state.human_idempotency_records.values())

    def audit(self, action: AuditAction) -> list:  # type: ignore[type-arg]
        return [r for r in self.store.state.audit if r.action is action]


@pytest.fixture
def world() -> World:
    return World()


def _approve(world: World, request_id: uuid.UUID, key: str = KEY, note: str | None = None):  # type: ignore[no-untyped-def]
    world.clock.value = max(world.clock.value, DECIDED)
    return world.approve(world.context, request_id, key, note)


def _deny(world: World, request_id: uuid.UUID, key: str = KEY, note: str | None = None):  # type: ignore[no-untyped-def]
    world.clock.value = max(world.clock.value, DECIDED)
    return world.deny(world.context, request_id, key, note)


def _assert_released_once(world: World, request_id: uuid.UUID, before: int) -> None:
    reservation = world.reservation(request_id)
    assert reservation.status is ReservationStatus.RELEASED
    assert reservation.closed_at == DECIDED
    assert world.reserved() == before - AMOUNT


def _snapshot(world: World) -> object:
    state = world.store.state
    return (
        dict(state.purchase_requests),
        dict(state.spending_reservations),
        dict(state.budget_buckets),
        dict(state.approvals),
        dict(state.human_idempotency_records),
        list(state.audit),
    )


# ---- A13, A14: approved ----------------------------------------------------------------------


def test_a13_unchanged_policy_approves_keeps_the_hold_and_records_everything(
    world: World,
) -> None:
    request_id = world.purchase()
    version_id = world.request(request_id).policy_version_id
    before = world.reserved()
    audit_before = len(world.store.state.audit)

    result = _approve(world, request_id, note="Budgeted replacement")

    assert result.replayed is False and result.request_id == request_id
    row = world.request(request_id)
    assert row.status is PurchaseStatus.APPROVED and row.updated_at == DECIDED
    reservation = world.reservation(request_id)
    assert reservation.status is ReservationStatus.HELD
    assert reservation.expires_at == row.expires_at == NOW + timedelta(seconds=TTL)
    assert world.reserved() == before
    [approval] = world.approvals()
    assert (approval.action, approval.outcome) == (ApprovalAction.APPROVE, ApprovalOutcome.APPROVED)
    assert approval.approver_id == world.approver_id and approval.agent_id == world.agent_id
    assert approval.note == "Budgeted replacement" and approval.decided_at == DECIDED
    assert approval.revalidation_decision is Decision.REQUIRE_HUMAN_APPROVAL
    assert approval.revalidation_reason_codes == (ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD,)
    assert approval.revalidation_policy_version_id == version_id
    [audit] = world.audit(AuditAction.APPROVAL_APPROVED)
    assert len(world.store.state.audit) == audit_before + 1
    assert audit.actor == Actor.human(world.approver_id)
    assert (audit.resource_type, audit.resource_id) == (ResourceType.PURCHASE_REQUEST, request_id)
    assert audit.correlation_id == "cid-approve-1" and audit.created_at == DECIDED
    assert dict(audit.metadata) == {
        "approval_id": str(approval.id),
        "action": "APPROVE",
        "outcome": "APPROVED",
        "reservation_id": str(reservation.id),
        "reservation_status": "HELD",
        "revalidation_decision": "REQUIRE_HUMAN_APPROVAL",
        "revalidation_reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
        "revalidation_policy_version_id": str(version_id),
    }
    assert "Budgeted" not in json.dumps(dict(audit.metadata))
    [record] = world.records()
    assert record.operation == APPROVE_OPERATION and record.resource_id == approval.id
    assert record.human_principal_id == world.approver_id
    assert record.response_status == 200 and record.response_body == result.body
    assert record.request_hash == approval_request_hash(
        request_id=request_id, note="Budgeted replacement"
    )
    body = json.loads(result.body)
    assert body["status"] == "APPROVED" and body["approval"]["revalidation"]["policy_version"] == 1
    assert world.store.lock_timeouts[-1] == LOCK_TIMEOUT_MILLISECONDS


def test_a14_threshold_raised_to_the_amount_approves_as_authorize(world: World) -> None:
    request_id = world.purchase()
    version_id = world.policy(threshold=AMOUNT)

    _approve(world, request_id)

    assert world.request(request_id).status is PurchaseStatus.APPROVED
    [approval] = world.approvals()
    assert approval.revalidation_decision is Decision.AUTHORIZE
    assert approval.revalidation_reason_codes == (ReasonCode.WITHIN_POLICY,)
    assert approval.revalidation_policy_version_id == version_id
    assert world.reservation(request_id).status is ReservationStatus.HELD
    assert len(world.audit(AuditAction.APPROVAL_APPROVED)) == 1


def test_a13_threshold_one_below_the_amount_stays_require_human_approval(world: World) -> None:
    request_id = world.purchase()
    world.policy(threshold=AMOUNT - 1)
    _approve(world, request_id)
    [approval] = world.approvals()
    assert approval.revalidation_decision is Decision.REQUIRE_HUMAN_APPROVAL
    assert approval.outcome is ApprovalOutcome.APPROVED


# ---- A5-A12: approve that ends DENIED --------------------------------------------------------


def _assert_revalidation_denied(
    world: World, request_id: uuid.UUID, before: int, codes: tuple[ReasonCode, ...]
) -> None:
    assert world.request(request_id).status is PurchaseStatus.DENIED
    _assert_released_once(world, request_id, before)
    [approval] = world.approvals()
    assert (approval.action, approval.outcome) == (ApprovalAction.APPROVE, ApprovalOutcome.DENIED)
    assert approval.revalidation_decision is Decision.DENY
    assert approval.revalidation_reason_codes == codes
    [audit] = world.audit(AuditAction.APPROVAL_REVALIDATION_DENIED)
    assert audit.metadata["reservation_status"] == "RELEASED"
    assert audit.metadata["outcome"] == "DENIED"
    assert audit.metadata["revalidation_reason_codes"] == [c.value for c in codes]
    assert world.audit(AuditAction.APPROVAL_APPROVED) == []


def test_a5_revoked_agent_is_denied_and_released(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.set_agent(AgentStatus.REVOKED)
    _approve(world, request_id)
    _assert_revalidation_denied(world, request_id, before, (ReasonCode.AGENT_REVOKED,))


def test_a6_suspended_agent_reports_every_other_hard_code_too(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.policy(maximum=AMOUNT - 1, threshold=1_000_000, blocked=(MERCHANT,))
    world.set_agent(AgentStatus.SUSPENDED)
    locks = world.store.bucket_locks
    _approve(world, request_id)
    _assert_revalidation_denied(
        world,
        request_id,
        before,
        (
            ReasonCode.AGENT_SUSPENDED,
            ReasonCode.MERCHANT_BLOCKED,
            ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX,
        ),
    )
    # B' is skipped with a hard code: no bucket lock for it (the release settles by statement).
    assert world.store.bucket_locks == locks


def test_a7_no_policy_is_denied_with_no_version(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.store.state.spending_policies.clear()
    _approve(world, request_id)
    _assert_revalidation_denied(world, request_id, before, (ReasonCode.POLICY_NOT_CONFIGURED,))
    [approval] = world.approvals()
    assert approval.revalidation_policy_version_id is None
    [audit] = world.audit(AuditAction.APPROVAL_REVALIDATION_DENIED)
    assert audit.metadata["revalidation_policy_version_id"] is None


def test_a8_policy_expired_while_pending(world: World) -> None:
    world.policy(valid_until=NOW + timedelta(minutes=10))
    request_id = world.purchase()
    before = world.reserved()
    _approve(world, request_id)
    _assert_revalidation_denied(world, request_id, before, (ReasonCode.POLICY_EXPIRED,))


def test_a9_currency_removed_from_the_limits(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.policy(currency="USD")
    _approve(world, request_id)
    _assert_revalidation_denied(world, request_id, before, (ReasonCode.CURRENCY_NOT_ALLOWED,))


def test_a10_merchant_blocked_while_pending(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.policy(blocked=(MERCHANT,))
    _approve(world, request_id)
    _assert_revalidation_denied(world, request_id, before, (ReasonCode.MERCHANT_BLOCKED,))


def test_a10_merchant_no_longer_allowed(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.policy(allowed=("merchant-amazon-demo",))
    _approve(world, request_id)
    _assert_revalidation_denied(world, request_id, before, (ReasonCode.MERCHANT_NOT_ALLOWED,))


def test_a11_transaction_maximum_lowered_below_the_amount(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.policy(maximum=AMOUNT - 1, threshold=1_000_000)
    _approve(world, request_id)
    _assert_revalidation_denied(
        world, request_id, before, (ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX,)
    )


@pytest.mark.parametrize(("daily", "approved"), [(AMOUNT, True), (AMOUNT - 1, False)])
def test_a12_b_prime_boundary_with_the_hold_already_counted(
    world: World, daily: int, approved: bool
) -> None:
    request_id = world.purchase()
    before = world.reserved()
    assert before == AMOUNT
    world.policy(daily=daily)
    _approve(world, request_id)
    if approved:
        assert world.request(request_id).status is PurchaseStatus.APPROVED
        assert world.reserved() == before
    else:
        _assert_revalidation_denied(world, request_id, before, (ReasonCode.DAILY_LIMIT_EXCEEDED,))


def test_hard_code_with_b_prime_failing_reports_only_the_hard_code(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.policy(daily=1, maximum=1, threshold=1)
    _approve(world, request_id)
    _assert_revalidation_denied(
        world, request_id, before, (ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX,)
    )


def test_a_note_cannot_override_a_hard_denial(world: World) -> None:
    request_id = world.purchase()
    world.set_agent(AgentStatus.SUSPENDED)
    _approve(world, request_id, note="Approve anyway, override policy")
    assert world.request(request_id).status is PurchaseStatus.DENIED


# ---- A1-A4 -----------------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a1_unknown_or_other_tenants_request_is_not_found_and_nothing_persists(
    world: World, action: str
) -> None:
    other = World()
    foreign = other.purchase()
    before = _snapshot(world)
    call = _approve if action == "approve" else _deny
    for request_id in (uuid.uuid4(), foreign):
        with pytest.raises(PurchaseRequestNotFoundError):
            call(world, request_id)
    assert _snapshot(world) == before


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a2_terminal_or_non_pending_request_is_not_pending_and_key_unused(
    world: World, action: str
) -> None:
    denied = world.purchase(amount=9_000_000)  # above the maximum: created DENY
    authorized = world.purchase(amount=1_000_000)  # created APPROVED (AUTHORIZE)
    assert world.request(denied).status is PurchaseStatus.DENIED
    assert world.request(authorized).status is PurchaseStatus.APPROVED
    before = _snapshot(world)
    call = _approve if action == "approve" else _deny
    for request_id, status in (
        (denied, PurchaseStatus.DENIED),
        (authorized, PurchaseStatus.APPROVED),
    ):
        with pytest.raises(PurchaseRequestNotPendingError) as raised:
            call(world, request_id)
        assert raised.value.status is status
    assert _snapshot(world) == before


def test_a2_after_a_decision_the_other_route_gets_the_winners_status(world: World) -> None:
    request_id = world.purchase()
    _approve(world, request_id)
    with pytest.raises(PurchaseRequestNotPendingError) as raised:
        _deny(world, request_id, key="deny-key")
    assert raised.value.status is PurchaseStatus.APPROVED
    with pytest.raises(PurchaseRequestNotPendingError):
        _approve(world, request_id, key="second-key")
    assert len(world.approvals()) == 1 and len(world.records()) == 1


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a3_past_deadline_expires_in_the_call_and_the_key_is_not_consumed(
    world: World, action: str
) -> None:
    request_id = world.purchase()
    before = world.reserved()
    deadline = world.request(request_id).expires_at
    world.clock.value = deadline  # now >= expires_at: expired at the deadline itself
    call = world.approve if action == "approve" else world.deny
    with pytest.raises(PurchaseRequestNotPendingError) as raised:
        call(world.context, request_id, KEY, None)
    assert raised.value.status is PurchaseStatus.EXPIRED
    assert world.request(request_id).status is PurchaseStatus.EXPIRED
    reservation = world.reservation(request_id)
    assert reservation.status is ReservationStatus.EXPIRED
    assert world.reserved() == before - AMOUNT
    assert world.approvals() == [] and world.records() == []
    [expired] = world.audit(AuditAction.PURCHASE_REQUEST_EXPIRED)
    assert expired.actor == Actor.system()
    assert expired.metadata["source"] == "approval_call"
    assert expired.metadata["reservation_status"] == "EXPIRED"
    assert len(world.audit(AuditAction.RESERVATION_EXPIRED)) == 1
    # The key is free: the same key now meets the then-current state, not a replay.
    with pytest.raises(PurchaseRequestNotPendingError) as again:
        call(world.context, request_id, KEY, None)
    assert again.value.status is PurchaseStatus.EXPIRED
    assert len(world.audit(AuditAction.PURCHASE_REQUEST_EXPIRED)) == 1


@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("action", ["approve", "deny"])
def test_a4_pending_request_without_a_held_reservation_fails_closed(
    world: World, action: str, held: bool
) -> None:
    request_id = world.purchase()
    reservation = world.reservation(request_id)
    if held:
        world.store.state.spending_reservations[reservation.id] = dataclasses.replace(
            reservation, status=ReservationStatus.RELEASED, closed_at=NOW
        )
    else:
        del world.store.state.spending_reservations[reservation.id]
    before = _snapshot(world)
    call = _approve if action == "approve" else _deny
    with pytest.raises(InvariantViolationError):
        call(world, request_id)
    assert _snapshot(world) == before


# ---- A15: busy -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "where", ["agent", "request", "reservation", "bucket_lock", "bucket_settle"]
)
def test_a15_any_lock_wait_past_the_timeout_is_busy_and_changes_nothing(
    world: World, where: str
) -> None:
    request_id = world.purchase()
    if where == "bucket_settle":
        world.set_agent(AgentStatus.SUSPENDED)  # a release: the settle statement waits
    before = _snapshot(world)
    store = world.store
    if where == "agent":
        store.agent_lock_failure = FakeLockTimeout()
    elif where == "request":
        store.purchase_lock_failure = FakeLockTimeout()
    elif where == "reservation":
        store.reservation_lock_failure = FakeLockTimeout()
    elif where == "bucket_lock":
        store.bucket_lock_failure = BudgetBusyError()
    else:
        reservation = world.reservation(request_id)
        store.bucket_settle_failures[
            (world.tenant_id, world.agent_id, "INR", reservation.budget_period)
        ] = FakeLockTimeout()
    with pytest.raises(PurchaseRequestBusyError):
        _approve(world, request_id)
    assert _snapshot(world) == before


def test_deny_takes_no_agent_lock_and_a_busy_request_is_busy(world: World) -> None:
    request_id = world.purchase()
    world.store.agent_lock_failure = FakeLockTimeout()
    _deny(world, request_id)
    assert world.request(request_id).status is PurchaseStatus.DENIED

    world.store.agent_lock_failure = None
    other = world.purchase()
    world.store.purchase_lock_failure = FakeLockTimeout()
    with pytest.raises(PurchaseRequestBusyError):
        _deny(world, other, key="deny-2")
    assert world.request(other).status is PurchaseStatus.PENDING_APPROVAL


def test_claim_wait_past_the_timeout_is_in_progress(world: World) -> None:
    request_id = world.purchase()
    before = _snapshot(world)
    world.store.claim_failure = IdempotencyInProgressError()
    with pytest.raises(IdempotencyInProgressError):
        _approve(world, request_id)
    assert _snapshot(world) == before


# ---- deny ------------------------------------------------------------------------------------


def test_deny_releases_once_records_deny_and_never_re_evaluates(world: World) -> None:
    request_id = world.purchase()
    before = world.reserved()
    world.set_agent(AgentStatus.SUSPENDED)  # deny ignores agent status and policy
    world.store.state.spending_policies.clear()

    result = _deny(world, request_id, note="Not needed")

    assert world.request(request_id).status is PurchaseStatus.DENIED
    _assert_released_once(world, request_id, before)
    [approval] = world.approvals()
    assert (approval.action, approval.outcome) == (ApprovalAction.DENY, ApprovalOutcome.DENIED)
    assert approval.revalidation_decision is None
    assert approval.revalidation_reason_codes is None
    assert approval.revalidation_policy_version_id is None
    assert approval.note == "Not needed"
    [audit] = world.audit(AuditAction.APPROVAL_DENIED)
    assert dict(audit.metadata) == {
        "approval_id": str(approval.id),
        "action": "DENY",
        "outcome": "DENIED",
        "reservation_id": str(world.reservation(request_id).id),
        "reservation_status": "RELEASED",
    }
    assert json.loads(result.body)["approval"]["revalidation"] is None
    [record] = world.records()
    assert record.operation == DENY_OPERATION and record.response_body == result.body

    # A second deny with another key releases nothing more.
    with pytest.raises(PurchaseRequestNotPendingError):
        _deny(world, request_id, key="deny-again")
    assert world.reserved() == before - AMOUNT


# ---- idempotency -----------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_replay_returns_the_stored_bytes_and_writes_nothing_even_after_expiry(
    world: World, action: str
) -> None:
    request_id = world.purchase()
    call = _approve if action == "approve" else _deny
    first = call(world, request_id, note="ok")
    before = _snapshot(world)
    renders = world.renders

    again = call(world, request_id, note="ok")
    world.clock.value = NOW + timedelta(hours=2)  # past the request's deadline
    late = call(world, request_id, note="ok")

    for replay in (again, late):
        assert replay.replayed is True and replay.body == first.body
        assert replay.request_id == request_id
    assert world.renders == renders
    assert _snapshot(world) == before


def test_conflict_on_another_note_or_request_is_audited_with_the_key_hash(world: World) -> None:
    first = world.purchase()
    second = world.purchase()
    _approve(world, first, note="ok")
    before = _snapshot(world)
    for request_id, note in ((first, "different"), (first, None), (second, "ok")):
        with pytest.raises(IdempotencyKeyConflictError):
            _approve(world, request_id, note=note)
    conflicts = world.audit(AuditAction.APPROVAL_IDEMPOTENCY_CONFLICT)
    assert len(conflicts) == 3
    for record in conflicts:
        assert record.actor == Actor.human(world.approver_id)
        assert (record.resource_type, record.resource_id) == (ResourceType.PURCHASE_REQUEST, first)
        assert dict(record.metadata) == {
            "operation": APPROVE_OPERATION,
            "idempotency_key_sha256": hashlib.sha256(KEY.encode()).hexdigest(),
        }
    assert world.request(second).status is PurchaseStatus.PENDING_APPROVAL
    state = world.store.state
    assert dict(state.approvals) == before[3]  # type: ignore[index]


def test_approve_and_deny_keys_and_two_humans_keys_are_independent(world: World) -> None:
    first = world.purchase()
    second = world.purchase()
    third = world.purchase()
    _approve(world, first)
    _deny(world, second)  # same key, other operation: no conflict
    other_human = uuid.uuid4()
    world.store.state.memberships[other_human] = MembershipRow(
        tenant_id=world.tenant_id, tenant_admin=False, approver=True
    )
    world.approve(
        ApproverContext(world.tenant_id, other_human, "cid-2"), third, KEY, None
    )  # same key, other human
    assert [world.request(r).status for r in (first, second, third)] == [
        PurchaseStatus.APPROVED,
        PurchaseStatus.DENIED,
        PurchaseStatus.APPROVED,
    ]


def test_an_expired_record_is_taken_over(world: World) -> None:
    first = world.purchase()
    _approve(world, first)
    [old] = world.records()
    world.clock.value = old.expires_at  # expired is absent, janitor or not
    second = world.purchase()
    result = world.approve(world.context, second, KEY, None)
    assert result.replayed is False
    [record] = world.records()
    assert record.id != old.id and record.response_body == result.body


def test_a_committed_record_without_its_response_fails_closed(world: World) -> None:
    request_id = world.purchase()
    _approve(world, request_id)
    [record] = world.records()
    world.store.state.human_idempotency_records[record.id] = dataclasses.replace(
        record, response_status=None, response_body=None
    )
    with pytest.raises(InvariantViolationError):
        _approve(world, request_id)


# ---- input and identity ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "note", "error"),
    [
        ("bad key!", None, InvalidIdempotencyKeyError),
        ("agp_key", None, InvalidIdempotencyKeyError),
        (KEY, "", InvalidNoteError),
        (KEY, " padded", InvalidNoteError),
        (KEY, "line\nbreak", InvalidNoteError),
        (KEY, "x" * 501, InvalidNoteError),
        (KEY, "paste agp_secret here", InvalidNoteError),
    ],
)
def test_invalid_key_or_note_is_refused_before_any_read(
    world: World, key: str, note: str | None, error: type[Exception]
) -> None:
    request_id = world.purchase()
    opened = world.store.units_opened
    with pytest.raises(error):
        world.approve(world.context, request_id, key, note)
    with pytest.raises(error):
        world.deny(world.context, request_id, key, note)
    assert world.store.units_opened == opened


def test_note_is_stored_nfc_and_hashed_that_way(world: World) -> None:
    request_id = world.purchase()
    _approve(world, request_id, note="Cafe\u0301")
    [approval] = world.approvals()
    assert approval.note == "Caf\u00e9"
    replay = _approve(world, request_id, note="Caf\u00e9")
    assert replay.replayed is True


def test_approver_context_requires_the_approver_role_in_a_tenant() -> None:
    tenant, human = uuid.uuid4(), uuid.uuid4()

    def principal(roles: frozenset[Role]) -> HumanPrincipal:
        return HumanPrincipal(
            issuer="https://idp.example",
            subject="alice",
            human_principal_id=human,
            tenant_id=tenant if roles else None,
            roles=roles,
            platform_admin=not roles,
        )

    context = ApproverContext.of(principal(frozenset({Role.APPROVER})), "cid")
    assert (context.tenant_id, context.human_principal_id) == (tenant, human)
    for roles in (frozenset({Role.TENANT_ADMIN}), frozenset()):
        with pytest.raises(ValueError):
            ApproverContext.of(principal(roles), "cid")
