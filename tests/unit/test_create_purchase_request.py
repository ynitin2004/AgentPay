"""Create-purchase use case with in-memory fakes (M2-07; DATA_MODEL §16.8, API_SPEC §5.2,
§6.14, §13; ADR-079-ADR-089).

Lock waits and the database's own refusals are proved against PostgreSQL in
tests/integration/test_create_purchase_request.py and tests/failure/.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from identity_fakes import IdentityStore

from agentpay.application.context import AdminContext, AgentContext
from agentpay.application.create_policy_version import (
    CreatePolicyVersion,
    PolicyDraft,
    PolicyLimitInput,
)
from agentpay.application.create_purchase_request import (
    IDEMPOTENCY_RETENTION,
    LOCK_TIMEOUT_MILLISECONDS,
    OPERATION,
    CreatePurchaseRequest,
    PurchaseDraft,
    build_purchase_input,
    check_idempotency_key,
)
from agentpay.application.errors import (
    BudgetBusyError,
    CredentialNoLongerValidError,
    IdempotencyInProgressError,
    IdempotencyKeyConflictError,
    InvalidIdempotencyKeyError,
    InvalidPurchaseRequestError,
    InvariantViolationError,
)
from agentpay.application.purchase_views import PurchaseRequestView
from agentpay.application.repositories import AgentRow, CredentialRow
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor
from agentpay.domain.canonical import policy_content_hash, request_hash
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import RevocationReason
from agentpay.identity.rejections import AuthFailureReason
from agentpay.identity.scopes import Scope

NOW = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
MAX_WIRE = 2**53 - 1
KEY = "key-0001"
TTL = 3600
DAILY_LIMIT = 15_000_000


class FakeClock:
    def __init__(self) -> None:
        self.value = NOW

    def now(self) -> datetime:
        return self.value


class RandomIds:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


def _render(view: PurchaseRequestView) -> bytes:
    """A stand-in for the API renderer: enough to tell two creations apart."""
    return json.dumps(
        {
            "request_id": str(view.request_id),
            "decision": view.decision.value,
            "status": view.status.value,
            "reason_codes": [code.value for code in view.reason_codes],
            "policy_version": view.policy_version,
            "description": view.description,
            "reservation": (
                None
                if view.reservation is None
                else {
                    "status": view.reservation.status.value,
                    "budget_period": view.reservation.budget_period.isoformat(),
                    "expires_at": view.reservation.expires_at.isoformat(),
                }
            ),
            "expires_at": None if view.expires_at is None else view.expires_at.isoformat(),
        },
        sort_keys=True,
    ).encode()


def _draft(**overrides: object) -> PurchaseDraft:
    values: dict[str, object] = {
        "merchant_id": "merchant-flipkart-demo",
        "amount_minor": 2_000_000,
        "currency": "INR",
        "purpose": "Replacement laptop for the design team",
    }
    values.update(overrides)
    return PurchaseDraft(**values)  # type: ignore[arg-type]


class World:
    def __init__(self) -> None:
        self.store = IdentityStore()
        self.clock = FakeClock()
        self.renders = 0
        self.tenant_id = uuid.uuid4()
        self.store.state.seed_tenant(self.tenant_id)
        self.agent_id, self.credential_id = self.agent()
        self.context = AgentContext(
            tenant_id=self.tenant_id,
            agent_id=self.agent_id,
            credential_id=self.credential_id,
            correlation_id="cid-purchase-1",
        )

        def render(view: PurchaseRequestView) -> bytes:
            self.renders += 1
            return _render(view)

        self.create = CreatePurchaseRequest(
            self.store.factory, self.clock, RandomIds(), render, reservation_ttl_seconds=TTL
        )

    def agent(
        self, status: AgentStatus = AgentStatus.ACTIVE, tenant_id: uuid.UUID | None = None
    ) -> tuple[uuid.UUID, uuid.UUID]:
        tenant = tenant_id or self.tenant_id
        agent_id, credential_id = uuid.uuid4(), uuid.uuid4()
        self.store.state.agents[agent_id] = AgentRow(
            id=agent_id,
            tenant_id=tenant,
            name=f"agent-{agent_id.hex[:8]}",
            status=status,
            created_at=NOW,
            updated_at=NOW,
            revoked_at=NOW if status is AgentStatus.REVOKED else None,
        )
        self.store.state.credentials[credential_id] = CredentialRow(
            id=credential_id,
            tenant_id=tenant,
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
        return agent_id, credential_id

    def policy(
        self,
        *,
        maximum: int = 8_000_000,
        threshold: int = 2_500_000,
        valid_until: datetime | None = None,
        blocked: tuple[str, ...] = (),
        agent_id: uuid.UUID | None = None,
        daily: int = DAILY_LIMIT,
    ) -> uuid.UUID:
        admin = AdminContext(
            tenant_id=self.tenant_id, actor=Actor.human(uuid.uuid4()), correlation_id="cid-adm"
        )
        target = agent_id or self.agent_id
        current = None
        for row in self.store.state.spending_policies.values():
            if row.agent_id == target:
                current = row.current_version
        result = CreatePolicyVersion(self.store.factory, self.clock, RandomIds())(
            admin,
            target,
            PolicyDraft(
                limits=(PolicyLimitInput("INR", maximum, threshold, daily),),
                allowed_merchants=("merchant-flipkart-demo", "merchant-amazon-demo"),
                blocked_merchants=blocked,
                valid_until=valid_until,
            ),
            base_version=current,
        )
        return result.view.policy_version_id

    def purchases(self) -> list:  # type: ignore[type-arg]
        return list(self.store.state.purchase_requests.values())

    def records(self) -> list:  # type: ignore[type-arg]
        return list(self.store.state.idempotency_records.values())

    def reservations(self) -> list:  # type: ignore[type-arg]
        return list(self.store.state.spending_reservations.values())

    def buckets(self) -> list:  # type: ignore[type-arg]
        return list(self.store.state.budget_buckets.values())

    def audit(self, action: AuditAction) -> list:  # type: ignore[type-arg]
        return [r for r in self.store.state.audit if r.action is action]


@pytest.fixture
def world() -> World:
    return World()


# ---- decisions -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("amount", "decision", "status", "codes"),
    [
        (2_000_000, Decision.AUTHORIZE, PurchaseStatus.APPROVED, [ReasonCode.WITHIN_POLICY]),
        (2_500_000, Decision.AUTHORIZE, PurchaseStatus.APPROVED, [ReasonCode.WITHIN_POLICY]),
        (
            2_500_001,
            Decision.REQUIRE_HUMAN_APPROVAL,
            PurchaseStatus.PENDING_APPROVAL,
            [ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD],
        ),
        (
            8_000_000,
            Decision.REQUIRE_HUMAN_APPROVAL,
            PurchaseStatus.PENDING_APPROVAL,
            [ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD],
        ),
        (
            8_000_001,
            Decision.DENY,
            PurchaseStatus.DENIED,
            [ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX],
        ),
    ],
)
def test_each_decision_is_stored_with_version_snapshot_audit_and_response(
    world: World,
    amount: int,
    decision: Decision,
    status: PurchaseStatus,
    codes: list[ReasonCode],
) -> None:
    version_id = world.policy()

    result = world.create(world.context, KEY, _draft(amount_minor=amount))

    assert not result.replayed
    [row] = world.purchases()
    assert row.id == result.request_id
    assert (row.tenant_id, row.agent_id) == (world.tenant_id, world.agent_id)
    assert (row.decision, row.status, list(row.reason_codes)) == (decision, status, codes)
    assert row.status is not PurchaseStatus.AUTHORIZED
    assert row.policy_version_id == version_id
    [version] = world.store.state.policy_versions.values()
    assert row.policy_snapshot is not None
    assert policy_content_hash(row.policy_snapshot) == version.content_hash
    assert row.amount_minor == amount and row.currency == "INR"
    assert row.created_at == row.updated_at == NOW
    assert row.request_hash == request_hash(
        merchant_id="merchant-flipkart-demo",
        amount_minor=amount,
        currency="INR",
        purpose="Replacement laptop for the design team",
        description=None,
    )
    [record] = world.records()
    assert (record.operation, record.idempotency_key, record.resource_id) == (
        OPERATION,
        KEY,
        row.id,
    )
    assert record.request_hash == row.request_hash
    assert (record.response_status, record.response_body) == (201, result.body)
    assert (record.created_at, record.expires_at) == (NOW, NOW + IDEMPOTENCY_RETENTION)
    body = json.loads(result.body)
    assert (body["decision"], body["policy_version"]) == (decision.value, 1)
    reservations = world.reservations()
    if decision is Decision.DENY:
        # ADR-093: a policy DENY takes no bucket lock and holds nothing.
        assert reservations == [] and world.buckets() == []
        assert world.store.bucket_locks == 0
        assert body["reservation"] is None
    else:
        [reservation] = reservations
        assert (reservation.purchase_request_id, reservation.amount_minor) == (row.id, amount)
        assert reservation.status is ReservationStatus.HELD
        assert reservation.budget_period == NOW.date()
        assert reservation.expires_at == NOW + timedelta(seconds=TTL)
        [bucket] = world.buckets()
        assert (bucket.reserved_minor, bucket.committed_minor) == (amount, 0)
        assert bucket.limit_minor == DAILY_LIMIT
        assert body["reservation"] == {
            "status": "HELD",
            "budget_period": "2026-12-18",
            "expires_at": (NOW + timedelta(seconds=TTL)).isoformat(),
        }
    [audit] = world.audit(AuditAction.PURCHASE_REQUEST_CREATED)
    assert audit.actor == Actor.agent(world.agent_id)
    assert (audit.resource_type, audit.resource_id) == (ResourceType.PURCHASE_REQUEST, row.id)
    assert audit.correlation_id == "cid-purchase-1"
    assert dict(audit.metadata) == {
        "decision": decision.value,
        "reason_codes": [code.value for code in codes],
        "policy_version_id": str(version_id),
        "merchant_id": "merchant-flipkart-demo",
        "amount_minor": amount,
        "currency": "INR",
        "reservation_id": None if not reservations else str(reservations[0].id),
        "budget_period": None if not reservations else "2026-12-18",
    }
    assert world.store.lock_timeouts == [LOCK_TIMEOUT_MILLISECONDS]
    assert world.store.commits == 2  # the policy PUT, then this creation


def test_no_policy_is_a_stored_deny_with_no_version_or_snapshot(world: World) -> None:
    result = world.create(world.context, KEY, _draft())

    [row] = world.purchases()
    assert (row.decision, row.status) == (Decision.DENY, PurchaseStatus.DENIED)
    assert row.reason_codes == (ReasonCode.POLICY_NOT_CONFIGURED,)
    assert row.policy_version_id is None and row.policy_snapshot is None
    assert json.loads(result.body)["policy_version"] is None
    [audit] = world.audit(AuditAction.PURCHASE_REQUEST_CREATED)
    assert audit.metadata["policy_version_id"] is None


def test_suspended_agent_is_denied_and_recorded(world: World) -> None:
    world.policy()
    agent = world.store.state.agents[world.agent_id]
    world.store.state.agents[world.agent_id] = dataclasses.replace(
        agent, status=AgentStatus.SUSPENDED
    )

    world.create(world.context, KEY, _draft())

    [row] = world.purchases()
    assert (row.decision, row.reason_codes) == (Decision.DENY, (ReasonCode.AGENT_SUSPENDED,))


def test_expired_policy_and_other_hard_codes_are_all_reported(world: World) -> None:
    world.policy(valid_until=NOW + timedelta(minutes=5))
    world.clock.value = NOW + timedelta(minutes=5)

    world.create(world.context, KEY, _draft(currency="usd", merchant_id="merchant-unknown-demo"))

    [row] = world.purchases()
    assert row.reason_codes == (ReasonCode.POLICY_EXPIRED,)
    assert row.currency == "USD"


def test_unsupported_and_disallowed_currency_and_merchant(world: World) -> None:
    world.policy()

    world.create(world.context, KEY, _draft(currency="eur"))
    world.create(world.context, "key-2", _draft(currency="usd", merchant_id="merchant-x-demo"))

    first, second = sorted(world.purchases(), key=lambda r: r.currency)
    assert (first.currency, first.reason_codes) == ("EUR", (ReasonCode.CURRENCY_NOT_SUPPORTED,))
    assert second.reason_codes == (
        ReasonCode.CURRENCY_NOT_ALLOWED,
        ReasonCode.MERCHANT_NOT_ALLOWED,
    )


def test_the_version_current_at_creation_is_the_one_recorded(world: World) -> None:
    first = world.policy(maximum=8_000_000)
    world.create(world.context, KEY, _draft(amount_minor=9_000_000))
    second = world.policy(maximum=9_000_000)
    world.create(world.context, "key-2", _draft(amount_minor=9_000_000))

    by_version = {row.policy_version_id: row for row in world.purchases()}
    assert by_version[first].decision is Decision.DENY
    assert by_version[second].decision is Decision.REQUIRE_HUMAN_APPROVAL


# ---- budget step (DATA_MODEL §17.5, ADR-092 to ADR-095) --------------------------------------


@pytest.mark.parametrize(
    ("used", "amount", "fits"),
    [
        (DAILY_LIMIT - 1_000_000, 1_000_000, True),  # exactly the limit: inclusive
        (DAILY_LIMIT - 1_000_000, 1_000_001, False),  # limit + 1
    ],
)
def test_budget_boundary_is_inclusive(world: World, used: int, amount: int, fits: bool) -> None:
    world.policy()
    world.create(world.context, "fill", _draft(amount_minor=used // 2))
    world.create(world.context, "fill-2", _draft(amount_minor=used - used // 2))

    result = world.create(world.context, KEY, _draft(amount_minor=amount))

    row = world.store.state.purchase_requests[result.request_id]
    [bucket] = world.buckets()
    body = json.loads(result.body)
    if fits:
        assert (row.decision, row.reason_codes) == (Decision.AUTHORIZE, (ReasonCode.WITHIN_POLICY,))
        assert bucket.reserved_minor == DAILY_LIMIT
        assert body["reservation"]["status"] == "HELD"
    else:
        assert (row.decision, row.status, row.reason_codes) == (
            Decision.DENY,
            PurchaseStatus.DENIED,
            (ReasonCode.DAILY_LIMIT_EXCEEDED,),
        )
        assert bucket.reserved_minor == used
        assert body["reservation"] is None
        assert len(world.reservations()) == 2


def test_insufficient_budget_above_threshold_is_deny_never_pending_approval(world: World) -> None:
    # F-60, ADR-093: AMOUNT_ABOVE_APPROVAL_THRESHOLD is dropped; nothing is held.
    world.policy(daily=3_000_000)

    result = world.create(world.context, KEY, _draft(amount_minor=3_000_001))

    row = world.store.state.purchase_requests[result.request_id]
    assert (row.decision, row.status, row.reason_codes) == (
        Decision.DENY,
        PurchaseStatus.DENIED,
        (ReasonCode.DAILY_LIMIT_EXCEEDED,),
    )
    assert world.reservations() == []
    [audit] = world.audit(AuditAction.PURCHASE_REQUEST_CREATED)
    assert (audit.metadata["reservation_id"], audit.metadata["budget_period"]) == (None, None)


def test_pending_approval_holds_budget(world: World) -> None:
    world.policy()

    result = world.create(world.context, KEY, _draft(amount_minor=6_499_900))

    row = world.store.state.purchase_requests[result.request_id]
    assert row.status is PurchaseStatus.PENDING_APPROVAL
    [reservation] = world.reservations()
    assert (reservation.purchase_request_id, reservation.status) == (
        row.id,
        ReservationStatus.HELD,
    )
    assert world.buckets()[0].reserved_minor == 6_499_900


@pytest.mark.parametrize(
    ("amount", "status"),
    [(2_000_000, PurchaseStatus.APPROVED), (6_499_900, PurchaseStatus.PENDING_APPROVAL)],
)
def test_a_non_deny_request_has_its_reservations_deadline(
    world: World, amount: int, status: PurchaseStatus
) -> None:
    # DATA_MODEL §18.6, AP-7: one instant, written to both rows.
    world.policy()

    result = world.create(world.context, KEY, _draft(amount_minor=amount))

    row = world.store.state.purchase_requests[result.request_id]
    [reservation] = world.reservations()
    assert row.status is status
    assert row.expires_at == reservation.expires_at == NOW + timedelta(seconds=TTL)
    assert json.loads(result.body)["expires_at"] == (NOW + timedelta(seconds=TTL)).isoformat()


@pytest.mark.parametrize(
    ("daily", "amount", "reasons"),
    [
        (DAILY_LIMIT, 8_000_001, (ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX,)),
        # A budget denial at step 5c is a DENY too, with no deadline.
        (3_000_000, 3_000_001, (ReasonCode.DAILY_LIMIT_EXCEEDED,)),
    ],
)
def test_a_deny_has_no_deadline(
    world: World, daily: int, amount: int, reasons: tuple[ReasonCode, ...]
) -> None:
    world.policy(daily=daily)

    result = world.create(world.context, KEY, _draft(amount_minor=amount))

    row = world.store.state.purchase_requests[result.request_id]
    assert (row.decision, row.reason_codes, row.expires_at) == (Decision.DENY, reasons, None)
    assert json.loads(result.body)["expires_at"] is None


def test_policy_deny_with_exhausted_budget_reports_only_policy_codes(world: World) -> None:
    world.policy(daily=2_000_000)
    world.create(world.context, "fill", _draft(amount_minor=2_000_000))
    locks = world.store.bucket_locks

    result = world.create(world.context, KEY, _draft(amount_minor=8_000_001))

    row = world.store.state.purchase_requests[result.request_id]
    assert row.reason_codes == (ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX,)
    assert world.store.bucket_locks == locks


def test_limit_change_applies_on_the_next_request(world: World) -> None:
    # ADR-092: the judged version's limit decides; the bucket records the admitted limit.
    world.policy(daily=2_000_000)
    world.create(world.context, "a", _draft(amount_minor=2_000_000))
    denied = world.create(world.context, "b", _draft(amount_minor=1))
    assert world.store.state.purchase_requests[denied.request_id].decision is Decision.DENY

    world.policy(daily=3_000_000)
    raised = world.create(world.context, "c", _draft(amount_minor=1_000_000))

    assert world.store.state.purchase_requests[raised.request_id].decision is Decision.AUTHORIZE
    [bucket] = world.buckets()
    assert (bucket.limit_minor, bucket.reserved_minor) == (3_000_000, 3_000_000)

    world.policy(daily=1_000_000)
    lowered = world.create(world.context, "d", _draft(amount_minor=1))

    assert world.store.state.purchase_requests[lowered.request_id].reason_codes == (
        ReasonCode.DAILY_LIMIT_EXCEEDED,
    )
    # A lowered limit never rewrites the bucket or the holds already made.
    [bucket] = world.buckets()
    assert (bucket.limit_minor, bucket.reserved_minor) == (3_000_000, 3_000_000)
    assert len(world.reservations()) == 2


def test_bucket_is_the_utc_day_of_the_evaluation_instant(world: World) -> None:
    world.policy()
    world.clock.value = datetime(2026, 12, 18, 23, 59, 59, 999_999, tzinfo=UTC)
    world.create(world.context, "a", _draft())
    world.clock.value = datetime(2026, 12, 19, 0, 0, tzinfo=UTC)
    world.create(world.context, "b", _draft())

    periods = sorted(b.budget_period for b in world.buckets())
    assert [str(p) for p in periods] == ["2026-12-18", "2026-12-19"]


def test_budget_busy_creates_nothing_and_leaves_the_key_reusable(world: World) -> None:
    world.policy()
    world.store.bucket_lock_failure = BudgetBusyError()
    commits = world.store.commits

    with pytest.raises(BudgetBusyError):
        world.create(world.context, KEY, _draft())

    assert world.purchases() == [] and world.records() == [] and world.reservations() == []
    assert world.audit(AuditAction.PURCHASE_REQUEST_CREATED) == []
    assert world.store.commits == commits
    world.store.bucket_lock_failure = None
    assert not world.create(world.context, KEY, _draft()).replayed
    assert len(world.reservations()) == 1


def test_replay_never_reserves_twice(world: World) -> None:
    world.policy()
    first = world.create(world.context, KEY, _draft())
    locks = world.store.bucket_locks

    again = world.create(world.context, KEY, _draft())

    assert again.replayed and again.body == first.body
    assert len(world.reservations()) == 1
    assert world.buckets()[0].reserved_minor == 2_000_000
    assert world.store.bucket_locks == locks


@pytest.mark.parametrize("ttl", [299, 86_401, 0, True])
def test_reservation_ttl_outside_the_range_is_refused_at_wiring(world: World, ttl: int) -> None:
    with pytest.raises(ValueError, match="reservation_ttl_seconds"):
        CreatePurchaseRequest(
            world.store.factory, world.clock, RandomIds(), _render, reservation_ttl_seconds=ttl
        )


# ---- idempotency -----------------------------------------------------------------------------


def test_replay_returns_the_stored_bytes_and_writes_nothing(world: World) -> None:
    world.policy()
    first = world.create(world.context, KEY, _draft())
    commits, audit = world.store.commits, len(world.store.state.audit)

    # Same values after normalisation: currency case and NFC do not change the hash.
    again = world.create(world.context, KEY, _draft(currency="inr"))

    assert again.replayed
    assert (again.request_id, again.body) == (first.request_id, first.body)
    assert len(world.purchases()) == 1
    assert world.store.commits == commits
    assert len(world.store.state.audit) == audit
    assert world.renders == 1


def test_replay_survives_a_policy_change(world: World) -> None:
    world.policy()
    first = world.create(world.context, KEY, _draft(amount_minor=8_000_001))
    world.policy(maximum=9_000_000)

    again = world.create(world.context, KEY, _draft(amount_minor=8_000_001))

    assert again.replayed and again.body == first.body
    assert json.loads(again.body)["decision"] == "DENY"


def test_different_payload_same_key_is_a_conflict_audited_with_a_key_hash(world: World) -> None:
    world.policy()
    first = world.create(world.context, KEY, _draft())
    [record] = world.records()

    with pytest.raises(IdempotencyKeyConflictError):
        world.create(world.context, KEY, _draft(amount_minor=2_000_001))

    assert len(world.purchases()) == 1
    assert world.records() == [record]
    [conflict] = world.audit(AuditAction.PURCHASE_REQUEST_IDEMPOTENCY_CONFLICT)
    assert (conflict.resource_type, conflict.resource_id) == (
        ResourceType.PURCHASE_REQUEST,
        first.request_id,
    )
    assert dict(conflict.metadata) == {
        "idempotency_key_sha256": hashlib.sha256(KEY.encode()).hexdigest()
    }
    assert KEY not in repr(conflict)
    assert len(world.audit(AuditAction.PURCHASE_REQUEST_CREATED)) == 1


def test_same_key_from_another_agent_is_an_independent_scope(world: World) -> None:
    world.policy()
    other_agent, other_credential = world.agent()
    other = AgentContext(world.tenant_id, other_agent, other_credential, "cid-other")

    first = world.create(world.context, KEY, _draft())
    second = world.create(other, KEY, _draft(amount_minor=1))

    assert not second.replayed and second.request_id != first.request_id
    assert len(world.records()) == 2


def test_an_expired_record_is_taken_over_by_a_new_purchase(world: World) -> None:
    world.policy()
    first = world.create(world.context, KEY, _draft())
    world.clock.value = NOW + IDEMPOTENCY_RETENTION

    # Even a different payload: an expired key is a new operation (API_SPEC §5.2 Retention).
    second = world.create(world.context, KEY, _draft(amount_minor=3_000_000))

    assert not second.replayed and second.request_id != first.request_id
    assert len(world.purchases()) == 2
    [record] = world.records()
    assert record.resource_id == second.request_id
    assert record.created_at == NOW + IDEMPOTENCY_RETENTION


def test_a_record_one_microsecond_before_expiry_still_replays(world: World) -> None:
    world.policy()
    first = world.create(world.context, KEY, _draft())
    world.clock.value = NOW + IDEMPOTENCY_RETENTION - timedelta(microseconds=1)

    assert world.create(world.context, KEY, _draft()).body == first.body


def test_lock_wait_timeout_is_in_progress_and_creates_nothing(world: World) -> None:
    world.policy()
    world.store.claim_failure = IdempotencyInProgressError()

    with pytest.raises(IdempotencyInProgressError):
        world.create(world.context, KEY, _draft())

    assert world.purchases() == [] and world.records() == []
    assert world.audit(AuditAction.PURCHASE_REQUEST_CREATED) == []


def test_a_committed_record_without_its_response_fails_closed(world: World) -> None:
    world.policy()
    world.create(world.context, KEY, _draft())
    [record] = world.records()
    world.store.state.idempotency_records[record.id] = dataclasses.replace(
        record, response_status=None, response_body=None
    )

    with pytest.raises(InvariantViolationError):
        world.create(world.context, KEY, _draft())


def test_a_failure_after_the_claim_leaves_nothing_and_the_key_reusable(world: World) -> None:
    world.policy()

    def broken(view: PurchaseRequestView) -> bytes:
        raise RuntimeError("renderer failed")

    failing = CreatePurchaseRequest(
        world.store.factory, world.clock, RandomIds(), broken, reservation_ttl_seconds=TTL
    )
    with pytest.raises(RuntimeError):
        failing(world.context, KEY, _draft())

    assert world.purchases() == [] and world.records() == []
    assert world.audit(AuditAction.PURCHASE_REQUEST_CREATED) == []
    # F-52: the reservation and the counter roll back with everything else.
    assert world.reservations() == []
    assert all(b.reserved_minor == 0 for b in world.store.state.budget_buckets.values())
    assert not world.create(world.context, KEY, _draft()).replayed


# ---- identity re-check (ADR-083) -------------------------------------------------------------


def _revoke_credential(world: World, reason: RevocationReason) -> None:
    row = world.store.state.credentials[world.credential_id]
    world.store.state.credentials[world.credential_id] = dataclasses.replace(
        row, revoked_at=NOW, revocation_reason=reason
    )


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("agent_revoked", AuthFailureReason.AGENT_REVOKED),
        ("rotated", AuthFailureReason.CREDENTIAL_ROTATED),
        ("expired", AuthFailureReason.CREDENTIAL_EXPIRED),
    ],
)
def test_identity_changed_since_authentication_is_refused_and_recorded(
    world: World, change: str, reason: AuthFailureReason
) -> None:
    world.policy()
    if change == "agent_revoked":
        agent = world.store.state.agents[world.agent_id]
        world.store.state.agents[world.agent_id] = dataclasses.replace(
            agent, status=AgentStatus.REVOKED, revoked_at=NOW
        )
        _revoke_credential(world, RevocationReason.AGENT_REVOKED)
    elif change == "rotated":
        _revoke_credential(world, RevocationReason.ROTATED)
    else:
        world.clock.value = NOW + timedelta(days=30)

    with pytest.raises(CredentialNoLongerValidError) as caught:
        world.create(world.context, KEY, _draft())

    assert caught.value.reason is reason
    assert world.purchases() == [] and world.records() == []
    [rejected] = world.audit(AuditAction.AUTH_REJECTED)
    assert dict(rejected.metadata) == {"reason": reason.value}
    assert (rejected.resource_type, rejected.resource_id) == (
        ResourceType.AGENT_CREDENTIAL,
        world.credential_id,
    )


def test_another_tenants_agent_is_never_reached(world: World) -> None:
    other_tenant = uuid.uuid4()
    world.store.state.seed_tenant(other_tenant)
    # The credential names an agent that is not in the caller's tenant.
    foreign = AgentContext(other_tenant, world.agent_id, world.credential_id, "cid-x")

    with pytest.raises(CredentialNoLongerValidError):
        world.create(foreign, KEY, _draft())

    assert world.purchases() == []


# ---- input rules -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("amount_minor", 0),
        ("amount_minor", -1),
        ("amount_minor", MAX_WIRE + 1),
        ("amount_minor", True),
        ("amount_minor", "6499900"),
        ("amount_minor", 6499900.0),
        ("currency", "IN"),
        ("currency", "INRR"),
        ("currency", "I1R"),
        ("currency", "ÍNR"),
        ("merchant_id", "Merchant-Upper"),
        ("merchant_id", "-lead"),
        ("merchant_id", "m" * 65),
        ("purpose", ""),
        ("purpose", "x" * 201),
        ("purpose", " leading"),
        ("purpose", "trailing" + chr(0x00A0)),  # NO-BREAK SPACE
        ("purpose", chr(0x200B) + "hidden"),  # ZERO WIDTH SPACE
        ("purpose", "line\nbreak"),
        ("purpose", "tab\there"),
        ("purpose", "c1\u0085"),
        ("purpose", "pay agp_0190 now"),
        ("purpose", "PAY AGP_ NOW"),
        ("purpose", "lone \ud800 surrogate"),
        ("description", "d" * 1001),
        ("description", "has agp_ inside"),
        ("description", "nul\x00"),
        ("description", " "),
    ],
)
def test_invalid_input_is_refused_before_any_read(world: World, field: str, value: object) -> None:
    with pytest.raises(InvalidPurchaseRequestError) as caught:
        world.create(world.context, KEY, _draft(**{field: value}))

    assert caught.value.field == field
    if isinstance(value, str) and len(value) > 3:
        assert value not in str(caught.value)
    assert world.store.units_opened == 0


def test_text_is_nfc_normalised_and_limits_count_code_points(world: World) -> None:
    # "e" + COMBINING ACUTE ACCENT: 201 code points, 200 once composed.
    decomposed = "Cafe" + chr(0x0301) + " " + "é" * 195
    assert len(decomposed) == 201

    result = build_purchase_input(_draft(purpose=decomposed, description="", currency="usd"))

    assert result.purpose == "Café " + "é" * 195
    assert result.description == ""
    assert result.currency == "USD"
    assert build_purchase_input(_draft(description="d" * 1000)).description == "d" * 1000
    assert build_purchase_input(_draft(amount_minor=MAX_WIRE)).amount_minor == MAX_WIRE
    # Inside the text, spaces and visible punctuation are fine; agp without "_" is too.
    assert build_purchase_input(_draft(purpose="agp review: a b")).purpose == "agp review: a b"


@pytest.mark.parametrize(
    "key",
    ["", "k" * 129, "has space", "ümlaut", "agp_abc", "xAGP_y", "line\n", "semi;colon"],
)
def test_invalid_idempotency_keys_are_refused(key: str) -> None:
    with pytest.raises(InvalidIdempotencyKeyError):
        check_idempotency_key(key)


@pytest.mark.parametrize("key", ["a", "k" * 128, "A-z_0.9:x", str(uuid.uuid4())])
def test_valid_idempotency_keys(key: str) -> None:
    assert check_idempotency_key(key) == key
