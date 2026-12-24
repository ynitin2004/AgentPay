"""The approver's queue, the ``approval`` member on reads, and what an agent reader may see of
it, with in-memory fakes (task M4-11; API_SPEC §16.1, §16.2, §6.15, §6.16; ADR-099).

HTTP and PostgreSQL behaviour is in tests/integration/test_approvals_api.py.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from identity_fakes import IdentityStore

from agentpay.application.context import AdminContext, AgentContext, ApproverContext
from agentpay.application.get_purchase_request import GetPurchaseRequest
from agentpay.application.list_approval_queue import ListApprovalQueue
from agentpay.application.list_purchase_requests import ListPurchaseRequests
from agentpay.application.purchase_views import as_seen_by_agent
from agentpay.application.repositories import ApprovalRow, PurchaseRequestRow
from agentpay.audit.records import Actor
from agentpay.domain.approval import ApprovalAction, ApprovalOutcome
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from apps.api.pagination import (
    InvalidCursorError,
    PurchaseListFilters,
    decode_queue_cursor,
    encode_purchase_cursor,
    encode_queue_cursor,
)
from apps.api.purchase_schemas import render_purchase_request

NOW = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
TENANT = uuid.UUID("00000000-0000-7000-8000-000000000001")
OTHER_TENANT = uuid.UUID("00000000-0000-7000-8000-000000000002")
AGENT_A = uuid.UUID("00000000-0000-7000-8000-00000000000a")
AGENT_B = uuid.UUID("00000000-0000-7000-8000-00000000000b")
APPROVER = uuid.UUID("00000000-0000-7000-8000-0000000000aa")
NOTE = "Budgeted replacement, ticket 4411"


class FixedClock:
    def __init__(self, now: datetime) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current


def _approver(tenant_id: uuid.UUID = TENANT) -> ApproverContext:
    return ApproverContext(tenant_id=tenant_id, human_principal_id=APPROVER, correlation_id="c")


def _agent(agent_id: uuid.UUID = AGENT_A) -> AgentContext:
    return AgentContext(
        tenant_id=TENANT, agent_id=agent_id, credential_id=uuid.uuid4(), correlation_id="c"
    )


def _human() -> AdminContext:
    return AdminContext(tenant_id=TENANT, actor=Actor.human(APPROVER), correlation_id="c")


def _seed(
    store: IdentityStore,
    *,
    expires_at: datetime | None,
    status: PurchaseStatus = PurchaseStatus.PENDING_APPROVAL,
    agent_id: uuid.UUID = AGENT_A,
    tenant_id: uuid.UUID = TENANT,
    request_id: uuid.UUID | None = None,
) -> uuid.UUID:
    rid = request_id or uuid.uuid4()
    decision = Decision.DENY if expires_at is None else Decision.REQUIRE_HUMAN_APPROVAL
    created_at = NOW - timedelta(minutes=30)
    store.state.purchase_requests[rid] = PurchaseRequestRow(
        id=rid,
        tenant_id=tenant_id,
        agent_id=agent_id,
        merchant_id="merchant-flipkart-demo",
        amount_minor=3_000_000,
        currency="INR",
        purpose="Replacement laptop",
        description=None,
        status=status,
        decision=decision,
        reason_codes=(ReasonCode.POLICY_NOT_CONFIGURED,),
        policy_version_id=None,
        policy_snapshot=None,
        request_hash=b"\x00" * 32,
        created_at=created_at,
        updated_at=created_at,
        expires_at=expires_at,
    )
    return rid


def _decide(store: IdentityStore, request_id: uuid.UUID, *, action: ApprovalAction) -> uuid.UUID:
    approval_id = uuid.uuid4()
    approve = action is ApprovalAction.APPROVE
    store.state.approvals[approval_id] = ApprovalRow(
        id=approval_id,
        tenant_id=TENANT,
        agent_id=store.state.purchase_requests[request_id].agent_id,
        purchase_request_id=request_id,
        approver_id=APPROVER,
        action=action,
        outcome=ApprovalOutcome.DENIED,
        note=NOTE,
        revalidation_decision=Decision.DENY if approve else None,
        revalidation_reason_codes=(ReasonCode.POLICY_NOT_CONFIGURED,) if approve else None,
        revalidation_policy_version_id=None,
        decided_at=NOW,
    )
    return approval_id


def _ids(items: tuple[object, ...]) -> list[uuid.UUID]:
    return [item.request_id for item in items]  # type: ignore[attr-defined]


# ---- the queue -------------------------------------------------------------------------------


def test_queue_lists_only_unexpired_pending_requests_of_the_tenant_soonest_first() -> None:
    store = IdentityStore()
    later = _seed(store, expires_at=NOW + timedelta(minutes=50))
    sooner = _seed(store, expires_at=NOW + timedelta(minutes=10))
    tie_low = _seed(store, expires_at=NOW + timedelta(minutes=30), request_id=uuid.UUID(int=1))
    tie_high = _seed(store, expires_at=NOW + timedelta(minutes=30), request_id=uuid.UUID(int=2))
    _seed(store, expires_at=NOW)  # due: now >= expires_at, not approvable
    _seed(store, expires_at=NOW - timedelta(seconds=1))
    _seed(store, expires_at=NOW + timedelta(minutes=5), status=PurchaseStatus.APPROVED)
    _seed(store, expires_at=None, status=PurchaseStatus.DENIED)
    _seed(store, expires_at=NOW + timedelta(minutes=5), tenant_id=OTHER_TENANT)

    page = ListApprovalQueue(store.factory, FixedClock(NOW))(_approver())

    assert _ids(page.items) == [sooner, tie_low, tie_high, later]
    assert not page.has_more
    assert all(item.approval is None for item in page.items)


def test_queue_reads_one_now_per_call() -> None:
    store = IdentityStore()
    rid = _seed(store, expires_at=NOW + timedelta(minutes=1))
    clock = FixedClock(NOW)
    use_case = ListApprovalQueue(store.factory, clock)
    assert _ids(use_case(_approver()).items) == [rid]
    clock.current = NOW + timedelta(minutes=1)
    assert _ids(use_case(_approver()).items) == []


def test_queue_filters_by_agent_and_an_unknown_agent_matches_nothing() -> None:
    store = IdentityStore()
    a = _seed(store, expires_at=NOW + timedelta(minutes=10))
    b = _seed(store, expires_at=NOW + timedelta(minutes=20), agent_id=AGENT_B)
    use_case = ListApprovalQueue(store.factory, FixedClock(NOW))
    assert _ids(use_case(_approver(), agent_id=AGENT_A).items) == [a]
    assert _ids(use_case(_approver(), agent_id=AGENT_B).items) == [b]
    assert _ids(use_case(_approver(), agent_id=uuid.uuid4()).items) == []


def test_queue_pages_strictly_after_the_position() -> None:
    store = IdentityStore()
    ids = [_seed(store, expires_at=NOW + timedelta(minutes=m)) for m in (10, 20, 30)]
    use_case = ListApprovalQueue(store.factory, FixedClock(NOW))
    first = use_case(_approver(), limit=2)
    assert _ids(first.items) == ids[:2] and first.has_more
    last = first.items[-1]
    assert last.expires_at is not None
    second = use_case(_approver(), limit=2, after=(last.expires_at, last.request_id))
    assert _ids(second.items) == ids[2:] and not second.has_more


@pytest.mark.parametrize("limit", [0, 101, True, 2.0])
def test_queue_refuses_a_page_size_out_of_range(limit: object) -> None:
    use_case = ListApprovalQueue(IdentityStore().factory, FixedClock(NOW))
    with pytest.raises(ValueError, match="limit"):
        use_case(_approver(), limit=limit)  # type: ignore[arg-type]


@pytest.mark.parametrize("caller", [_human(), _agent()])
def test_queue_takes_only_an_approver_context(caller: object) -> None:
    use_case = ListApprovalQueue(IdentityStore().factory, FixedClock(NOW))
    with pytest.raises(TypeError):
        use_case(caller)  # type: ignore[arg-type]


# ---- the approval member on reads ------------------------------------------------------------


def test_a_human_reader_gets_the_whole_approval() -> None:
    store = IdentityStore()
    rid = _seed(store, expires_at=NOW + timedelta(minutes=10), status=PurchaseStatus.DENIED)
    approval_id = _decide(store, rid, action=ApprovalAction.DENY)
    view = GetPurchaseRequest(store.factory, FixedClock(NOW))(_human(), rid)
    assert view.approval is not None
    assert (view.approval.approval_id, view.approval.approver_id, view.approval.note) == (
        approval_id,
        APPROVER,
        NOTE,
    )
    (listed,) = ListPurchaseRequests(store.factory, FixedClock(NOW))(_human()).items
    assert listed.approval == view.approval


def test_an_agent_reader_never_gets_the_approver_or_the_note() -> None:
    store = IdentityStore()
    rid = _seed(store, expires_at=NOW + timedelta(minutes=10), status=PurchaseStatus.DENIED)
    approval_id = _decide(store, rid, action=ApprovalAction.APPROVE)
    for view in (
        GetPurchaseRequest(store.factory, FixedClock(NOW))(_agent(), rid),
        *ListPurchaseRequests(store.factory, FixedClock(NOW))(_agent()).items,
    ):
        approval = view.approval
        assert approval is not None
        assert approval.approver_id is None and approval.note is None
        # Everything else stays visible to the agent (OQ-M4-7).
        assert approval.approval_id == approval_id
        assert approval.action is ApprovalAction.APPROVE
        assert approval.outcome is ApprovalOutcome.DENIED
        assert approval.revalidation is not None
        assert approval.revalidation.reason_codes == (ReasonCode.POLICY_NOT_CONFIGURED,)
        assert approval.decided_at == NOW


def test_as_seen_by_agent_leaves_a_view_without_approval_unchanged() -> None:
    store = IdentityStore()
    rid = _seed(store, expires_at=NOW + timedelta(minutes=10))
    view = GetPurchaseRequest(store.factory, FixedClock(NOW))(_human(), rid)
    assert view.approval is None
    assert as_seen_by_agent(view) is view


# ---- representation --------------------------------------------------------------------------


def test_the_representation_carries_expires_at_and_approval_last() -> None:
    store = IdentityStore()
    rid = _seed(store, expires_at=NOW + timedelta(minutes=10), status=PurchaseStatus.DENIED)
    approval_id = _decide(store, rid, action=ApprovalAction.DENY)
    human = json.loads(
        render_purchase_request(GetPurchaseRequest(store.factory, FixedClock(NOW))(_human(), rid))
    )
    agent = json.loads(
        render_purchase_request(GetPurchaseRequest(store.factory, FixedClock(NOW))(_agent(), rid))
    )

    # M5 (API_SPEC §17.11) appends grant and execution after approval.
    assert list(human)[-5:] == ["updated_at", "expires_at", "approval", "grant", "execution"]
    assert human["expires_at"] == "2026-12-18T10:10:00.000000Z"
    assert human["approval"] == {
        "approval_id": str(approval_id),
        "action": "DENY",
        "outcome": "DENIED",
        "approver": {"actor_type": "human", "actor_id": str(APPROVER)},
        "note": NOTE,
        "revalidation": None,
        "decided_at": "2026-12-18T10:00:00.000000Z",
    }
    assert agent["approval"] == {**human["approval"], "approver": None, "note": None}
    assert NOTE.encode() not in render_purchase_request(
        GetPurchaseRequest(store.factory, FixedClock(NOW))(_agent(), rid)
    )


def test_a_deny_decision_has_null_expires_at_and_approval() -> None:
    store = IdentityStore()
    rid = _seed(store, expires_at=None, status=PurchaseStatus.DENIED)
    body = json.loads(
        render_purchase_request(GetPurchaseRequest(store.factory, FixedClock(NOW))(_human(), rid))
    )
    assert (body["expires_at"], body["approval"]) == (None, None)


# ---- queue cursor ----------------------------------------------------------------------------


def test_queue_cursor_round_trips_and_is_bound_to_the_agent_filter() -> None:
    rid = uuid.uuid4()
    deadline = NOW + timedelta(microseconds=7)
    for agent in (None, AGENT_A):
        cursor = encode_queue_cursor(deadline, rid, agent)
        assert decode_queue_cursor(cursor, agent) == (deadline, rid)
    with pytest.raises(InvalidCursorError):
        decode_queue_cursor(encode_queue_cursor(deadline, rid, None), AGENT_A)
    with pytest.raises(InvalidCursorError):
        decode_queue_cursor(encode_queue_cursor(deadline, rid, AGENT_A), AGENT_B)


def test_queue_cursor_refuses_other_lists_cursors_and_edits() -> None:
    purchase = encode_purchase_cursor(NOW, uuid.uuid4(), PurchaseListFilters(None, None, None))
    with pytest.raises(InvalidCursorError):
        decode_queue_cursor(purchase, None)
    for payload in (
        {"v": 2, "e": "2026-12-18T10:00:00.000000Z", "i": str(uuid.uuid4()), "a": None},
        {"v": 1, "e": "2026-12-18T10:00:00Z", "i": str(uuid.uuid4()), "a": None},
        {"v": 1, "e": "2026-12-18T10:00:00.000000Z", "i": "not-a-uuid", "a": None},
        {"v": 1, "e": "2026-12-18T10:00:00.000000Z", "i": str(uuid.uuid4()), "a": 5},
        {"v": 1, "e": "2026-12-18T10:00:00.000000Z", "i": str(uuid.uuid4())},
    ):
        raw = json.dumps(payload, separators=(",", ":")).encode()
        cursor = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        with pytest.raises(InvalidCursorError):
            decode_queue_cursor(cursor, None)
