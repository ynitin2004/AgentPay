"""The allowed-merchants projection rule (API_SPEC §20.4, DATA_MODEL §22.1; ADR-173)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from identity_fakes import IdentityStore

from agentpay.application.context import AgentContext
from agentpay.application.list_allowed_merchants import ListAllowedMerchants
from agentpay.application.repositories import (
    AgentRow,
    PolicyLimitRow,
    PolicyVersionRow,
    SpendingPolicyRow,
)
from agentpay.identity.agents import AgentStatus
from agentpay.policy.allowed_merchants import usable_merchant_ids
from agentpay.policy.document import PolicyError

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
LISTED = ("merchant-zeta", "merchant-alpha", "merchant-amazon-demo", "Merchant-B")


def test_an_active_agent_with_an_unexpired_version_gets_its_list_sorted_ascending() -> None:
    ids = usable_merchant_ids(
        allowed_merchants=LISTED, valid_until=NOW + timedelta(days=1), agent_active=True, now=NOW
    )
    # Code-point order, the order of the canonical document (DATA_MODEL §16.7 (2)).
    assert ids == ("Merchant-B", "merchant-alpha", "merchant-amazon-demo", "merchant-zeta")


def test_a_version_with_no_expiry_is_usable() -> None:
    assert usable_merchant_ids(
        allowed_merchants=("m-2", "m-1"), valid_until=None, agent_active=True, now=NOW
    ) == ("m-1", "m-2")


def test_no_policy_version_gives_an_empty_list() -> None:
    assert (
        usable_merchant_ids(allowed_merchants=None, valid_until=None, agent_active=True, now=NOW)
        == ()
    )


@pytest.mark.parametrize("valid_until", [NOW, NOW - timedelta(microseconds=1)])
def test_an_expired_version_gives_an_empty_list(valid_until: datetime) -> None:
    # Expired means now >= valid_until (API_SPEC §13.3 check 3): the boundary instant included.
    assert (
        usable_merchant_ids(
            allowed_merchants=LISTED, valid_until=valid_until, agent_active=True, now=NOW
        )
        == ()
    )


def test_one_microsecond_before_expiry_is_still_usable() -> None:
    ids = usable_merchant_ids(
        allowed_merchants=("m-1",),
        valid_until=NOW + timedelta(microseconds=1),
        agent_active=True,
        now=NOW,
    )
    assert ids == ("m-1",)


def test_an_agent_that_is_not_active_gets_an_empty_list() -> None:
    assert (
        usable_merchant_ids(allowed_merchants=LISTED, valid_until=None, agent_active=False, now=NOW)
        == ()
    )


def test_the_result_is_a_tuple_of_the_ids_and_nothing_else() -> None:
    ids = usable_merchant_ids(
        allowed_merchants=["m-1"], valid_until=None, agent_active=True, now=NOW
    )
    assert isinstance(ids, tuple)
    assert all(type(item) is str for item in ids)


def test_a_naive_clock_is_refused() -> None:
    with pytest.raises(PolicyError):
        usable_merchant_ids(
            allowed_merchants=LISTED,
            valid_until=None,
            agent_active=True,
            now=datetime(2026, 12, 28, 12, 0),
        )


# ---- the use case over the in-memory repositories ---------------------------------------------

TENANT_A = uuid.UUID("00000000-0000-7000-8000-00000000000a")
TENANT_B = uuid.UUID("00000000-0000-7000-8000-00000000000b")
AGENT_A = uuid.UUID("00000000-0000-7000-8000-0000000000a1")
AGENT_B = uuid.UUID("00000000-0000-7000-8000-0000000000b1")


class _FixedClock:
    def now(self) -> datetime:
        return NOW


def _context(tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentContext:
    return AgentContext(
        tenant_id=tenant_id, agent_id=agent_id, credential_id=uuid.uuid4(), correlation_id="c-1"
    )


def _seed_agent(
    store: IdentityStore,
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    status: AgentStatus = AgentStatus.ACTIVE,
) -> None:
    store.state.agents[agent_id] = AgentRow(
        id=agent_id,
        tenant_id=tenant_id,
        name=f"agent-{agent_id}",
        status=status,
        created_at=NOW,
        updated_at=NOW,
        revoked_at=None,
    )


def _seed_policy(
    store: IdentityStore,
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    versions: list[tuple[tuple[str, ...], datetime | None]],
) -> None:
    policy_id = uuid.uuid4()
    store.state.spending_policies[policy_id] = SpendingPolicyRow(
        id=policy_id,
        tenant_id=tenant_id,
        agent_id=agent_id,
        current_version=len(versions),
        created_at=NOW,
        updated_at=NOW,
    )
    for number, (allowed, valid_until) in enumerate(versions, start=1):
        version_id = uuid.uuid4()
        store.state.policy_versions[version_id] = PolicyVersionRow(
            id=version_id,
            tenant_id=tenant_id,
            agent_id=agent_id,
            policy_id=policy_id,
            version=number,
            limits=(PolicyLimitRow("INR", 10_000, 5_000, 50_000),),
            allowed_merchants=allowed,
            blocked_merchants=("merchant-blocked",),
            valid_until=valid_until,
            content_hash=b"\x00" * 32,
            created_by=uuid.uuid4(),
            effective_at=NOW,
            created_at=NOW,
        )


def _list(store: IdentityStore, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> tuple[str, ...]:
    return ListAllowedMerchants(store.factory, _FixedClock())(_context(tenant_id, agent_id))


def test_the_use_case_returns_the_current_versions_list_only() -> None:
    store = IdentityStore()
    _seed_agent(store, TENANT_A, AGENT_A)
    _seed_policy(
        store,
        TENANT_A,
        AGENT_A,
        [(("merchant-old",), None), (("merchant-z", "merchant-a"), NOW + timedelta(hours=1))],
    )
    assert _list(store, TENANT_A, AGENT_A) == ("merchant-a", "merchant-z")


def test_the_use_case_gives_empty_for_no_policy_expired_or_suspended() -> None:
    store = IdentityStore()
    _seed_agent(store, TENANT_A, AGENT_A)
    assert _list(store, TENANT_A, AGENT_A) == ()
    _seed_policy(store, TENANT_A, AGENT_A, [(("merchant-a",), NOW)])
    assert _list(store, TENANT_A, AGENT_A) == ()
    suspended = IdentityStore()
    _seed_agent(suspended, TENANT_A, AGENT_A, AgentStatus.SUSPENDED)
    _seed_policy(suspended, TENANT_A, AGENT_A, [(("merchant-a",), None)])
    assert _list(suspended, TENANT_A, AGENT_A) == ()


def test_the_use_case_reads_only_the_callers_tenant() -> None:
    store = IdentityStore()
    _seed_agent(store, TENANT_A, AGENT_A)
    _seed_policy(store, TENANT_A, AGENT_A, [(("merchant-of-a",), None)])
    _seed_agent(store, TENANT_B, AGENT_B)
    # Agent A's ID under tenant B's context finds no agent, so nothing of A's list.
    assert _list(store, TENANT_B, AGENT_A) == ()
    assert _list(store, TENANT_B, AGENT_B) == ()
    assert store.commits == 2
