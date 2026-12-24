"""Purchase-request reads with in-memory fakes (M2-08; API_SPEC §6.15-§6.16, ADR-065, ADR-083).

Visibility (an agent sees only its own requests, a human its tenant), filters, keyset order,
and the purchase-list cursor's filter binding. HTTP and PostgreSQL behaviour is in
tests/integration/test_list_purchase_requests.py.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from identity_fakes import IdentityStore

from agentpay.application.context import AdminContext, AgentContext
from agentpay.application.errors import PurchaseRequestNotFoundError
from agentpay.application.get_purchase_request import GetPurchaseRequest
from agentpay.application.list_purchase_requests import (
    AgentFilterNotAllowedError,
    ListPurchaseRequests,
)
from agentpay.application.repositories import PurchaseRequestRow
from agentpay.audit.records import Actor
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from apps.api.pagination import (
    MAX_CURSOR_LENGTH,
    InvalidCursorError,
    PurchaseListFilters,
    decode_agent_cursor,
    decode_purchase_cursor,
    encode_agent_cursor,
    encode_purchase_cursor,
)

T1 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
TENANT = uuid.UUID("00000000-0000-7000-8000-000000000001")
OTHER_TENANT = uuid.UUID("00000000-0000-7000-8000-000000000002")
AGENT_A = uuid.UUID("00000000-0000-7000-8000-00000000000a")
AGENT_B = uuid.UUID("00000000-0000-7000-8000-00000000000b")


class _FixedClock:
    def now(self) -> datetime:
        return T1


_CLOCK = _FixedClock()


def _agent(agent_id: uuid.UUID, tenant_id: uuid.UUID = TENANT) -> AgentContext:
    return AgentContext(
        tenant_id=tenant_id, agent_id=agent_id, credential_id=uuid.uuid4(), correlation_id="c"
    )


def _human(tenant_id: uuid.UUID = TENANT) -> AdminContext:
    return AdminContext(tenant_id=tenant_id, actor=Actor.human(uuid.uuid4()), correlation_id="c")


def _seed(
    store: IdentityStore,
    agent_id: uuid.UUID,
    created_at: datetime,
    *,
    tenant_id: uuid.UUID = TENANT,
    request_id: uuid.UUID | None = None,
    decision: Decision = Decision.DENY,
) -> uuid.UUID:
    rid = request_id or uuid.uuid4()
    status = {
        Decision.DENY: PurchaseStatus.DENIED,
        Decision.AUTHORIZE: PurchaseStatus.APPROVED,
        Decision.REQUIRE_HUMAN_APPROVAL: PurchaseStatus.PENDING_APPROVAL,
    }[decision]
    store.state.purchase_requests[rid] = PurchaseRequestRow(
        id=rid,
        tenant_id=tenant_id,
        agent_id=agent_id,
        merchant_id="acme-store",
        amount_minor=1000,
        currency="INR",
        purpose="Buy a laptop",
        description=None,
        status=status,
        decision=decision,
        reason_codes=(ReasonCode.POLICY_NOT_CONFIGURED,),
        policy_version_id=None,
        policy_snapshot=None,
        request_hash=b"\x00" * 32,
        created_at=created_at,
        updated_at=created_at,
        expires_at=None if decision is Decision.DENY else created_at + timedelta(hours=1),
    )
    return rid


def _ids(page_items: tuple[object, ...]) -> list[uuid.UUID]:
    return [item.request_id for item in page_items]  # type: ignore[attr-defined]


def test_agent_sees_only_its_own_requests() -> None:
    store = IdentityStore()
    own = _seed(store, AGENT_A, T1)
    _seed(store, AGENT_B, T1 + timedelta(seconds=1))
    _seed(store, AGENT_A, T1, tenant_id=OTHER_TENANT)
    page = ListPurchaseRequests(store.factory, _CLOCK)(_agent(AGENT_A))
    assert _ids(page.items) == [own]
    assert not page.has_more


def test_agent_cannot_choose_the_agent_filter() -> None:
    store = IdentityStore()
    with pytest.raises(AgentFilterNotAllowedError):
        ListPurchaseRequests(store.factory, _CLOCK)(_agent(AGENT_A), agent_id=AGENT_B)


def test_human_sees_the_tenant_and_may_filter_by_agent() -> None:
    store = IdentityStore()
    a = _seed(store, AGENT_A, T1)
    b = _seed(store, AGENT_B, T1 + timedelta(seconds=1))
    _seed(store, AGENT_A, T1, tenant_id=OTHER_TENANT)
    use_case = ListPurchaseRequests(store.factory, _CLOCK)
    assert _ids(use_case(_human()).items) == [b, a]
    assert _ids(use_case(_human(), agent_id=AGENT_B).items) == [b]
    assert _ids(use_case(_human(), agent_id=uuid.uuid4()).items) == []


def test_status_and_decision_filters() -> None:
    store = IdentityStore()
    denied = _seed(store, AGENT_A, T1)
    approved = _seed(store, AGENT_A, T1 + timedelta(seconds=1), decision=Decision.AUTHORIZE)
    use_case = ListPurchaseRequests(store.factory, _CLOCK)
    assert _ids(use_case(_human(), status=PurchaseStatus.DENIED).items) == [denied]
    assert _ids(use_case(_human(), decision=Decision.AUTHORIZE).items) == [approved]
    none = use_case(_human(), status=PurchaseStatus.APPROVED, decision=Decision.DENY)
    assert _ids(none.items) == []


def test_keyset_pages_newest_first_with_id_tiebreak() -> None:
    store = IdentityStore()
    low = _seed(store, AGENT_A, T1, request_id=uuid.UUID(int=1))
    high = _seed(store, AGENT_A, T1, request_id=uuid.UUID(int=2))
    newest = _seed(store, AGENT_A, T1 + timedelta(microseconds=1))
    use_case = ListPurchaseRequests(store.factory, _CLOCK)
    first = use_case(_human(), limit=2)
    assert _ids(first.items) == [newest, high]
    assert first.has_more
    last = first.items[-1]
    second = use_case(_human(), after=(last.created_at, last.request_id), limit=2)
    assert _ids(second.items) == [low]
    assert not second.has_more


@pytest.mark.parametrize("limit", [0, 101, True])
def test_limit_out_of_range_is_refused(limit: int) -> None:
    with pytest.raises(ValueError, match="limit"):
        ListPurchaseRequests(IdentityStore().factory, _CLOCK)(_human(), limit=limit)


def test_detail_visibility() -> None:
    store = IdentityStore()
    rid = _seed(store, AGENT_A, T1)
    get = GetPurchaseRequest(store.factory, _CLOCK)
    assert get(_agent(AGENT_A), rid).request_id == rid
    assert get(_human(), rid).agent_id == AGENT_A
    for reader in (_agent(AGENT_B), _human(OTHER_TENANT), _agent(AGENT_A, OTHER_TENANT)):
        with pytest.raises(PurchaseRequestNotFoundError):
            get(reader, rid)
    with pytest.raises(PurchaseRequestNotFoundError):
        get(_human(), uuid.uuid4())


def test_reads_write_no_audit() -> None:
    store = IdentityStore()
    rid = _seed(store, AGENT_A, T1)
    ListPurchaseRequests(store.factory, _CLOCK)(_human())
    GetPurchaseRequest(store.factory, _CLOCK)(_human(), rid)
    assert store.state.audit == []


FILTERS = PurchaseListFilters(
    status=PurchaseStatus.PENDING_APPROVAL,
    decision=Decision.REQUIRE_HUMAN_APPROVAL,
    agent_id=AGENT_A,
)


def test_purchase_cursor_round_trip_and_length() -> None:
    created = datetime(2026, 12, 18, 10, 0, 0, 123456, tzinfo=UTC)
    rid = uuid.uuid4()
    cursor = encode_purchase_cursor(created, rid, FILTERS)
    assert len(cursor) <= MAX_CURSOR_LENGTH
    assert decode_purchase_cursor(cursor, FILTERS) == (created, rid)


@pytest.mark.parametrize(
    "other",
    [
        PurchaseListFilters(None, Decision.REQUIRE_HUMAN_APPROVAL, AGENT_A),
        PurchaseListFilters(PurchaseStatus.PENDING_APPROVAL, None, AGENT_A),
        PurchaseListFilters(PurchaseStatus.PENDING_APPROVAL, Decision.REQUIRE_HUMAN_APPROVAL, None),
        PurchaseListFilters(
            PurchaseStatus.PENDING_APPROVAL, Decision.REQUIRE_HUMAN_APPROVAL, AGENT_B
        ),
    ],
)
def test_purchase_cursor_bound_to_filters(other: PurchaseListFilters) -> None:
    cursor = encode_purchase_cursor(T1, uuid.uuid4(), FILTERS)
    with pytest.raises(InvalidCursorError):
        decode_purchase_cursor(cursor, other)


def test_other_list_cursors_are_refused_both_ways() -> None:
    agent_cursor = encode_agent_cursor(T1, uuid.uuid4(), None)
    with pytest.raises(InvalidCursorError):
        decode_purchase_cursor(agent_cursor, PurchaseListFilters(None, None, None))
    purchase_cursor = encode_purchase_cursor(
        T1, uuid.uuid4(), PurchaseListFilters(None, None, None)
    )
    with pytest.raises(InvalidCursorError):
        decode_agent_cursor(purchase_cursor, None)


def _encoded(payload: dict[str, object]) -> str:
    text = json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


@pytest.mark.parametrize(
    "change",
    [
        {"s": "NOT_A_STATE"},
        {"d": "MAYBE"},
        {"a": "not-a-uuid"},
        {"a": str(AGENT_A).upper()},
        {"i": 5},
        {"v": 2},
    ],
)
def test_malformed_purchase_cursor_is_refused(change: dict[str, object]) -> None:
    payload: dict[str, object] = {
        "v": 1,
        "c": "2026-12-18T10:00:00.000000Z",
        "i": str(uuid.uuid4()),
        "s": None,
        "d": None,
        "a": None,
    }
    payload.update(change)
    with pytest.raises(InvalidCursorError):
        decode_purchase_cursor(_encoded(payload), PurchaseListFilters(None, None, None))
