"""Policy use cases with in-memory fakes (M2-04b; DATA_MODEL §16.9, API_SPEC §6.11-§6.13).

Lock behaviour and the concurrent-PUT race are proved against PostgreSQL in
tests/integration/test_policy_endpoints.py and tests/concurrency/test_policy_put_race.py.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from identity_fakes import IdentityStore

from agentpay.application.context import AdminContext
from agentpay.application.create_policy_version import (
    CreatePolicyVersion,
    PolicyDraft,
    PolicyLimitInput,
)
from agentpay.application.errors import (
    AgentNotFoundError,
    AgentRevokedError,
    InvalidPolicyError,
    PolicyNotFoundError,
    PolicyVersionConflictError,
)
from agentpay.application.get_current_policy import GetCurrentPolicy
from agentpay.application.list_policy_versions import ListPolicyVersions
from agentpay.application.repositories import AgentRow
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor
from agentpay.domain.canonical import policy_content_hash
from agentpay.identity.agents import AgentStatus

NOW = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
MAX_WIRE = 2**53 - 1


class FakeClock:
    def __init__(self) -> None:
        self.value = NOW

    def now(self) -> datetime:
        return self.value


class SequentialIds:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


def _limit(
    currency: str = "INR",
    maximum: int = 8_000_000,
    threshold: int = 2_500_000,
    daily: int = 15_000_000,
) -> PolicyLimitInput:
    return PolicyLimitInput(currency, maximum, threshold, daily)


def _draft(**overrides: object) -> PolicyDraft:
    values: dict[str, object] = {
        "limits": (_limit(),),
        "allowed_merchants": ("merchant-amazon-demo", "merchant-flipkart-demo"),
        "blocked_merchants": (),
        "valid_until": None,
    }
    values.update(overrides)
    return PolicyDraft(**values)  # type: ignore[arg-type]


class World:
    def __init__(self) -> None:
        self.store = IdentityStore()
        self.clock = FakeClock()
        self.tenant_id = uuid.uuid4()
        self.store.state.seed_tenant(self.tenant_id)
        self.admin_id = uuid.uuid4()
        self.context = AdminContext(
            tenant_id=self.tenant_id, actor=Actor.human(self.admin_id), correlation_id="cid-1"
        )
        self.create = CreatePolicyVersion(self.store.factory, self.clock, SequentialIds())
        self.get = GetCurrentPolicy(self.store.factory, self.clock)
        self.list = ListPolicyVersions(self.store.factory, self.clock)

    def agent(
        self, status: AgentStatus = AgentStatus.ACTIVE, tenant_id: uuid.UUID | None = None
    ) -> uuid.UUID:
        agent_id = uuid.uuid4()
        self.store.state.agents[agent_id] = AgentRow(
            id=agent_id,
            tenant_id=tenant_id or self.tenant_id,
            name=f"agent-{agent_id.hex[:8]}",
            status=status,
            created_at=NOW,
            updated_at=NOW,
            revoked_at=NOW if status is AgentStatus.REVOKED else None,
        )
        return agent_id


@pytest.fixture
def world() -> World:
    return World()


# ---- create ----------------------------------------------------------------------------------


def test_first_put_creates_version_1_with_its_audit_row(world: World) -> None:
    agent_id = world.agent()

    result = world.create(world.context, agent_id, _draft(), base_version=None)

    assert result.created
    view = result.view
    assert (view.version, view.agent_id, view.created_by) == (1, agent_id, world.admin_id)
    assert view.effective_at == view.created_at == NOW
    assert not view.is_expired
    [policy] = world.store.state.spending_policies.values()
    assert (policy.id, policy.current_version) == (view.policy_id, 1)
    [row] = world.store.state.policy_versions.values()
    canonical = {
        "allowed_merchants": ["merchant-amazon-demo", "merchant-flipkart-demo"],
        "blocked_merchants": [],
        "limits": [
            {
                "approval_threshold_minor": 2_500_000,
                "currency": "INR",
                "daily_limit_minor": 15_000_000,
                "per_transaction_max_minor": 8_000_000,
            }
        ],
        "valid_until": None,
    }
    assert row.content_hash == policy_content_hash(canonical)
    [audit] = world.store.state.audit
    assert audit.action is AuditAction.POLICY_VERSION_CREATED
    assert (audit.resource_type, audit.resource_id) == (ResourceType.POLICY_VERSION, row.id)
    assert audit.actor == Actor.human(world.admin_id)
    assert audit.metadata == {
        "agent_id": str(agent_id),
        "policy_id": str(policy.id),
        "version": 1,
        "content_hash": row.content_hash.hex(),
    }


def test_versions_are_1_to_n_with_no_gaps_and_current_moves(world: World) -> None:
    agent_id = world.agent()
    base = None
    for maximum in (100, 200, 300, 400):
        result = world.create(
            world.context,
            agent_id,
            _draft(limits=(_limit(maximum=maximum, threshold=50),)),
            base_version=base,
        )
        base = result.view.version
    versions = sorted(row.version for row in world.store.state.policy_versions.values())
    assert versions == [1, 2, 3, 4]
    [policy] = world.store.state.spending_policies.values()
    assert policy.current_version == 4
    assert world.get(world.tenant_id, agent_id).limits[0].per_transaction_max_minor == 400
    assert len(world.store.state.audit) == 4


def test_first_put_with_a_base_version_is_a_conflict_with_null_current(world: World) -> None:
    agent_id = world.agent()

    with pytest.raises(PolicyVersionConflictError) as caught:
        world.create(world.context, agent_id, _draft(), base_version=1)

    assert caught.value.current_version is None
    assert world.store.state.spending_policies == {}
    assert world.store.state.policy_versions == {}
    assert world.store.state.audit == []


def test_stale_base_version_is_a_conflict_naming_the_current_version(world: World) -> None:
    agent_id = world.agent()
    world.create(world.context, agent_id, _draft(), base_version=None)
    world.create(world.context, agent_id, _draft(blocked_merchants=("merchant-x",)), base_version=1)
    before = world.store.state.copy()

    with pytest.raises(PolicyVersionConflictError) as caught:
        world.create(
            world.context, agent_id, _draft(valid_until=NOW + timedelta(days=1)), base_version=1
        )

    assert caught.value.current_version == 2
    assert world.store.state.policy_versions == before.policy_versions
    assert world.store.state.audit == before.audit


@pytest.mark.parametrize("base_version", [None, 1, 7, -3])
def test_identical_document_returns_current_and_writes_nothing(
    world: World, base_version: int | None
) -> None:
    agent_id = world.agent()
    first = world.create(world.context, agent_id, _draft(), base_version=None)
    commits = world.store.commits
    # Same content, other spelling: currency case and merchant order disappear in canonical form.
    same = _draft(
        limits=(_limit(currency="inr"),),
        allowed_merchants=("merchant-flipkart-demo", "merchant-amazon-demo"),
    )

    result = world.create(world.context, agent_id, same, base_version=base_version)

    assert not result.created
    assert result.view == first.view
    assert world.store.commits == commits
    assert len(world.store.state.policy_versions) == 1
    assert len(world.store.state.audit) == 1


def test_a_suspended_agent_may_get_a_new_version(world: World) -> None:
    agent_id = world.agent(AgentStatus.SUSPENDED)
    assert world.create(world.context, agent_id, _draft(), base_version=None).created


def test_a_revoked_agent_is_refused_and_nothing_is_written(world: World) -> None:
    agent_id = world.agent(AgentStatus.REVOKED)

    with pytest.raises(AgentRevokedError):
        world.create(world.context, agent_id, _draft(), base_version=None)

    assert world.store.state.spending_policies == {}
    assert world.store.state.audit == []


def test_unknown_and_other_tenant_agents_are_not_found(world: World) -> None:
    other = world.agent(tenant_id=uuid.uuid4())
    for agent_id in (uuid.uuid4(), other):
        with pytest.raises(AgentNotFoundError):
            world.create(world.context, agent_id, _draft(), base_version=None)
    assert world.store.state.spending_policies == {}


@pytest.mark.parametrize(
    ("draft", "field"),
    [
        (_draft(limits=()), "limits"),
        (_draft(limits=(_limit(), _limit())), "limits"),
        (_draft(limits=(_limit(currency="EUR"),)), "limits.0.currency"),
        (_draft(limits=(_limit(currency="IN"),)), "limits.0.currency"),
        (_draft(limits=(_limit(threshold=9_000_000),)), "limits.0"),
        (_draft(limits=(_limit(maximum=0, threshold=0),)), "limits.0"),
        (_draft(limits=(_limit(daily=0),)), "limits.0"),
        (_draft(limits=(_limit(maximum=MAX_WIRE + 1),)), "limits.0.per_transaction_max_minor"),
        (_draft(limits=(_limit(daily=MAX_WIRE + 1),)), "limits.0.daily_limit_minor"),
        (_draft(limits=(_limit(threshold=-1),)), "limits.0.approval_threshold_minor"),
        (_draft(limits=(_limit(maximum=True),)), "limits.0.per_transaction_max_minor"),  # type: ignore[arg-type]
        (_draft(allowed_merchants=()), "allowed_merchants"),
        (_draft(allowed_merchants=("Bad_ID",)), "allowed_merchants.0"),
        (_draft(allowed_merchants=("a", "a")), "allowed_merchants"),
        (_draft(allowed_merchants=tuple(f"m-{i}" for i in range(101))), "allowed_merchants"),
        (_draft(blocked_merchants=("ok", "-bad")), "blocked_merchants.1"),
        (_draft(blocked_merchants=("merchant-amazon-demo",)), "blocked_merchants"),
        (_draft(valid_until=NOW), "valid_until"),
        (_draft(valid_until=NOW - timedelta(seconds=1)), "valid_until"),
        # Naive on purpose: a time without an offset is refused.
        (_draft(valid_until=datetime(2027, 1, 1)), "valid_until"),
    ],
)
def test_document_rules_refuse_before_any_unit_of_work(
    world: World, draft: PolicyDraft, field: str
) -> None:
    agent_id = world.agent()

    with pytest.raises(InvalidPolicyError) as caught:
        world.create(world.context, agent_id, draft, base_version=None)
    with pytest.raises(InvalidPolicyError):
        world.create.check(draft)

    assert caught.value.field == field
    assert world.store.units_opened == 0


def test_boundary_documents_are_accepted(world: World) -> None:
    agent_id = world.agent()
    draft = _draft(
        limits=(
            _limit(currency="USD", maximum=MAX_WIRE, threshold=MAX_WIRE, daily=MAX_WIRE),
            _limit(currency="INR", maximum=1, threshold=0, daily=1),
        ),
        allowed_merchants=tuple(f"m-{i}" for i in range(100)),
        valid_until=NOW + timedelta(microseconds=1),
    )

    view = world.create(world.context, agent_id, draft, base_version=None).view

    assert [limit.currency for limit in view.limits] == ["INR", "USD"]
    assert view.allowed_merchants == tuple(sorted(f"m-{i}" for i in range(100)))


# ---- read ------------------------------------------------------------------------------------


def test_current_policy_errors(world: World) -> None:
    with pytest.raises(AgentNotFoundError):
        world.get(world.tenant_id, uuid.uuid4())
    with pytest.raises(AgentNotFoundError):
        world.get(world.tenant_id, world.agent(tenant_id=uuid.uuid4()))
    with pytest.raises(PolicyNotFoundError):
        world.get(world.tenant_id, world.agent())


def test_an_expired_current_version_is_returned_as_expired(world: World) -> None:
    agent_id = world.agent()
    world.create(
        world.context, agent_id, _draft(valid_until=NOW + timedelta(hours=1)), base_version=None
    )

    assert not world.get(world.tenant_id, agent_id).is_expired
    world.clock.value = NOW + timedelta(hours=1)
    assert world.get(world.tenant_id, agent_id).is_expired


def test_a_revoked_agents_policy_stays_readable(world: World) -> None:
    agent_id = world.agent()
    world.create(world.context, agent_id, _draft(), base_version=None)
    row = world.store.state.agents[agent_id]
    world.store.state.agents[agent_id] = AgentRow(
        id=row.id,
        tenant_id=row.tenant_id,
        name=row.name,
        status=AgentStatus.REVOKED,
        created_at=row.created_at,
        updated_at=NOW,
        revoked_at=NOW,
    )

    assert world.get(world.tenant_id, agent_id).version == 1
    assert [v.version for v in world.list(world.tenant_id, agent_id).items] == [1]


def test_history_pages_newest_first(world: World) -> None:
    agent_id = world.agent()
    base = None
    for maximum in range(1, 6):
        base = world.create(
            world.context,
            agent_id,
            _draft(limits=(_limit(maximum=maximum, threshold=0),)),
            base_version=base,
        ).view.version

    first = world.list(world.tenant_id, agent_id, limit=2)
    second = world.list(world.tenant_id, agent_id, before_version=first.items[-1].version, limit=2)
    last = world.list(world.tenant_id, agent_id, before_version=second.items[-1].version, limit=2)

    assert [v.version for v in first.items] == [5, 4] and first.has_more
    assert [v.version for v in second.items] == [3, 2] and second.has_more
    assert [v.version for v in last.items] == [1] and not last.has_more


def test_history_is_empty_for_an_agent_without_policy_and_404_for_others(world: World) -> None:
    page = world.list(world.tenant_id, world.agent())
    assert (page.items, page.has_more) == ((), False)
    with pytest.raises(AgentNotFoundError):
        world.list(world.tenant_id, world.agent(tenant_id=uuid.uuid4()))


@pytest.mark.parametrize("limit", [0, 101, True])
def test_history_limit_is_checked(world: World, limit: int) -> None:
    with pytest.raises(ValueError, match="limit"):
        world.list(world.tenant_id, world.agent(), limit=limit)
