"""Credential lifecycle use cases against in-memory fakes (DATA_MODEL §9.2-§9.6, §7)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from identity_fakes import IdentityStore

from agentpay.application.authenticate_agent import AgentAuthenticationRejected, AuthenticateAgent
from agentpay.application.context import AdminContext
from agentpay.application.errors import (
    AgentNameConflictError,
    AgentNotFoundError,
    AgentRevokedError,
    AuthenticationUnavailableError,
    CredentialRotationConflictError,
)
from agentpay.application.get_agent import GetAgent
from agentpay.application.list_agents import ListAgents
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.update_agent import UpdateAgent
from agentpay.application.views import IssuedCredential
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus, IllegalAgentTransitionError
from agentpay.identity.credentials import (
    CredentialStatus,
    InvalidCredentialLifetimeError,
    RevocationReason,
    credential_mac,
    parse_agent_credential,
)
from agentpay.identity.names import InvalidNameError
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.rejections import AuthFailureReason
from agentpay.identity.scopes import InvalidScopesError, Scope
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator

START = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
KEY_1 = Secret(b"unit-test-pepper-one-not-a-secret")
KEY_2 = Secret(b"unit-test-pepper-two-not-a-secret")


class FakeClock:
    def __init__(self) -> None:
        self.current = START

    def now(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


@dataclass
class World:
    store: IdentityStore
    clock: FakeClock
    keyring: PepperKeyring
    register: RegisterAgent
    rotate: RotateCredential
    update: UpdateAgent
    revoke: RevokeAgent
    get: GetAgent
    list: ListAgents
    authenticate: AuthenticateAgent
    tenant: AdminContext
    other_tenant: AdminContext


def _build(keyring: PepperKeyring, store: IdentityStore | None = None) -> World:
    store = store or IdentityStore()
    clock = FakeClock()
    ids = UuidV7Generator(time_ms=lambda: int(clock.now().timestamp() * 1000))
    secrets = TokenSecretGenerator()
    factory = store.factory
    return World(
        store=store,
        clock=clock,
        keyring=keyring,
        register=RegisterAgent(factory, clock, ids, secrets, keyring),
        rotate=RotateCredential(factory, clock, ids, secrets, keyring),
        update=UpdateAgent(factory, clock, ids),
        revoke=RevokeAgent(factory, clock, ids),
        get=GetAgent(factory, clock),
        list=ListAgents(factory, clock),
        authenticate=AuthenticateAgent(factory, clock, keyring),
        tenant=AdminContext(uuid.uuid4(), Actor.human(uuid.uuid4()), "req-tenant-a"),
        other_tenant=AdminContext(uuid.uuid4(), Actor.human(uuid.uuid4()), "req-tenant-b"),
    )


@pytest.fixture
def world() -> World:
    return _build(PepperKeyring("k1", KEY_1, {}))


def _register(world: World, name: str = "laptop-buyer", **kwargs: object) -> IssuedCredential:
    return world.register(
        world.tenant,
        name=name,
        scopes=kwargs.pop("scopes", ["purchase:read", "purchase:create"]),  # type: ignore[arg-type]
        **kwargs,  # type: ignore[arg-type]
    )


def _authenticate(world: World, credential: Secret) -> AgentPrincipal | AgentAuthenticationRejected:
    return world.authenticate(credential)


# ---- register (§9.2) -----------------------------------------------------------------------


def test_register_creates_agent_credential_and_audit_in_one_commit(world: World) -> None:
    issued = _register(world, credential_expires_in_days=30)
    state = world.store.state
    assert world.store.commits == 1
    agent = issued.agent
    assert agent.tenant_id == world.tenant.tenant_id
    assert agent.status is AgentStatus.ACTIVE
    assert agent.created_at == agent.updated_at == START
    assert agent.credential.status is CredentialStatus.ACTIVE
    assert agent.credential.scopes == (Scope.PURCHASE_CREATE, Scope.PURCHASE_READ)
    assert agent.credential.expires_at == START + timedelta(days=30)
    assert agent.credential.last_used_at is None
    assert issued.replaced_credential_id is None

    stored = state.credentials[agent.credential.credential_id]
    assert stored.hash_key_id == "k1"
    assert stored.replaces_credential_id is None
    (record,) = state.audit
    assert record.action is AuditAction.AGENT_CREATED
    assert record.tenant_id == world.tenant.tenant_id
    assert record.actor == world.tenant.actor
    assert record.resource_type is ResourceType.AGENT
    assert record.resource_id == agent.agent_id
    assert record.correlation_id == "req-tenant-a"
    assert record.metadata == {
        "name": "laptop-buyer",
        "credential_id": str(agent.credential.credential_id),
        "scopes": ["purchase:create", "purchase:read"],
        "expires_at": "2027-01-16T09:30:00.000000Z",
    }


def test_register_returns_the_full_credential_once_and_stores_only_its_hash(world: World) -> None:
    issued = _register(world)
    raw = issued.credential.reveal()
    assert isinstance(raw, str)
    parsed = parse_agent_credential(issued.credential)
    assert parsed.credential_id == issued.agent.credential.credential_id
    secret_text = parsed.secret.reveal()
    assert isinstance(secret_text, str)
    stored = world.store.state.credentials[parsed.credential_id]
    assert stored.credential_hash == credential_mac(KEY_1, parsed.credential_id, parsed.secret)
    assert stored.credential_hash != secret_text.encode()
    assert secret_text.encode() not in stored.credential_hash
    # Nothing else that is stored or returned as data carries the secret.
    assert secret_text not in repr(world.store.state)
    assert secret_text not in repr(issued)
    assert secret_text not in repr(issued.agent)


def test_register_normalises_the_name_and_defaults_to_ninety_days(world: World) -> None:
    issued = world.register(world.tenant, name="Cafe\N{COMBINING ACUTE ACCENT}", scopes=[])
    assert issued.agent.name == "Caf\N{LATIN SMALL LETTER E WITH ACUTE}"
    assert issued.agent.credential.scopes == ()
    assert issued.agent.credential.expires_at == START + timedelta(days=90)


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"name": " padded"}, InvalidNameError),
        ({"scopes": ["execution:delete"]}, InvalidScopesError),
        ({"credential_expires_in_days": 366}, InvalidCredentialLifetimeError),
    ],
)
def test_register_validates_before_any_write(
    world: World, kwargs: dict[str, object], error: type[Exception]
) -> None:
    values: dict[str, object] = {"name": "bot", "scopes": [], **kwargs}
    with pytest.raises(error):
        world.register(world.tenant, **values)  # type: ignore[arg-type]
    assert world.store.units_opened == 0


def test_register_name_conflict_is_case_insensitive_and_writes_nothing(world: World) -> None:
    _register(world, name="Bot")
    with pytest.raises(AgentNameConflictError):
        _register(world, name="bOT")
    assert len(world.store.state.agents) == 1
    assert len(world.store.state.audit) == 1


def test_same_name_in_another_tenant_is_allowed(world: World) -> None:
    _register(world, name="bot")
    world.register(world.other_tenant, name="bot", scopes=[])
    assert len(world.store.state.agents) == 2


# ---- rotate (§9.3) -------------------------------------------------------------------------


def test_after_rotation_the_old_credential_fails_and_the_new_one_passes(world: World) -> None:
    first = _register(world)
    world.clock.advance(timedelta(minutes=5))
    rotated = world.rotate(
        world.tenant,
        first.agent.agent_id,
        replaces_credential_id=first.agent.credential.credential_id,
    )
    old = _authenticate(world, first.credential)
    assert isinstance(old, AgentAuthenticationRejected)
    assert old.reason is AuthFailureReason.CREDENTIAL_ROTATED
    assert old.reason.problem_code == "credential_revoked"
    new = _authenticate(world, rotated.credential)
    assert isinstance(new, AgentPrincipal)
    assert new.credential_id == rotated.agent.credential.credential_id


def test_rotation_revokes_then_inserts_and_audits(world: World) -> None:
    first = _register(world, credential_expires_in_days=10)
    old_id = first.agent.credential.credential_id
    world.clock.advance(timedelta(hours=1))
    rotated = world.rotate(
        world.tenant,
        first.agent.agent_id,
        replaces_credential_id=old_id,
        scopes=["purchase:read"],
        credential_expires_in_days=7,
    )
    state = world.store.state
    old = state.credentials[old_id]
    assert old.revoked_at == world.clock.now()
    assert old.revocation_reason is RevocationReason.ROTATED
    new_id = rotated.agent.credential.credential_id
    new = state.credentials[new_id]
    assert new.replaces_credential_id == old_id
    assert new.scopes == (Scope.PURCHASE_READ,)
    assert new.expires_at == world.clock.now() + timedelta(days=7)
    assert rotated.replaced_credential_id == old_id
    assert rotated.agent.credential.status is CredentialStatus.ACTIVE
    record = state.audit[-1]
    assert record.action is AuditAction.AGENT_CREDENTIAL_ROTATED
    assert record.resource_id == first.agent.agent_id
    assert record.metadata == {
        "old_credential_id": str(old_id),
        "new_credential_id": str(new_id),
        "scopes": ["purchase:read"],
        "expires_at": rotated.agent.credential.expires_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }


def test_rotation_without_scopes_keeps_the_old_scopes(world: World) -> None:
    first = _register(world, scopes=["purchase:create"])
    rotated = world.rotate(
        world.tenant,
        first.agent.agent_id,
        replaces_credential_id=first.agent.credential.credential_id,
    )
    assert rotated.agent.credential.scopes == (Scope.PURCHASE_CREATE,)


def test_rotation_of_an_expired_credential_is_allowed(world: World) -> None:
    first = _register(world, credential_expires_in_days=1)
    world.clock.advance(timedelta(days=2))
    assert world.get(world.tenant.tenant_id, first.agent.agent_id).credential.status is (
        CredentialStatus.EXPIRED
    )
    rotated = world.rotate(
        world.tenant,
        first.agent.agent_id,
        replaces_credential_id=first.agent.credential.credential_id,
    )
    assert isinstance(_authenticate(world, rotated.credential), AgentPrincipal)


def test_stale_rotation_conflicts_and_changes_nothing(world: World) -> None:
    first = _register(world)
    old_id = first.agent.credential.credential_id
    world.rotate(world.tenant, first.agent.agent_id, replaces_credential_id=old_id)
    before = world.store.state.copy()
    with pytest.raises(CredentialRotationConflictError):
        world.rotate(world.tenant, first.agent.agent_id, replaces_credential_id=old_id)
    with pytest.raises(CredentialRotationConflictError):
        world.rotate(world.tenant, first.agent.agent_id, replaces_credential_id=uuid.uuid4())
    assert world.store.state.credentials == before.credentials
    assert len(world.store.state.audit) == len(before.audit)


def test_rotation_of_another_tenants_agent_is_not_found(world: World) -> None:
    first = _register(world)
    with pytest.raises(AgentNotFoundError):
        world.rotate(
            world.other_tenant,
            first.agent.agent_id,
            replaces_credential_id=first.agent.credential.credential_id,
        )
    with pytest.raises(AgentNotFoundError):
        world.rotate(world.tenant, uuid.uuid4(), replaces_credential_id=uuid.uuid4())
    assert len(world.store.state.credentials) == 1


def test_rotation_of_a_revoked_agent_is_rejected(world: World) -> None:
    first = _register(world)
    world.revoke(world.tenant, first.agent.agent_id)
    with pytest.raises(AgentRevokedError):
        world.rotate(
            world.tenant,
            first.agent.agent_id,
            replaces_credential_id=first.agent.credential.credential_id,
        )


def test_rotation_validates_input_before_any_read(world: World) -> None:
    first = _register(world)
    opened = world.store.units_opened
    with pytest.raises(InvalidScopesError):
        world.rotate(
            world.tenant,
            first.agent.agent_id,
            replaces_credential_id=first.agent.credential.credential_id,
            scopes=["purchase:read", "purchase:read"],
        )
    with pytest.raises(InvalidCredentialLifetimeError):
        world.rotate(
            world.tenant,
            first.agent.agent_id,
            replaces_credential_id=first.agent.credential.credential_id,
            credential_expires_in_days=0,
        )
    assert world.store.units_opened == opened


# ---- revoke (§9.5) -------------------------------------------------------------------------


def test_revoke_revokes_the_agent_and_its_credential(world: World) -> None:
    first = _register(world)
    world.clock.advance(timedelta(minutes=1))
    view = world.revoke(world.tenant, first.agent.agent_id)
    assert view.status is AgentStatus.REVOKED
    assert view.revoked_at == view.updated_at == world.clock.now()
    assert view.credential.status is CredentialStatus.REVOKED
    stored = world.store.state.credentials[first.agent.credential.credential_id]
    assert stored.revocation_reason is RevocationReason.AGENT_REVOKED
    record = world.store.state.audit[-1]
    assert record.action is AuditAction.AGENT_REVOKED
    assert record.metadata == {
        "revoked_credential_ids": [str(first.agent.credential.credential_id)]
    }
    rejected = _authenticate(world, first.credential)
    assert isinstance(rejected, AgentAuthenticationRejected)
    assert rejected.reason is AuthFailureReason.AGENT_REVOKED


def test_revoke_is_idempotent_without_a_second_audit_row(world: World) -> None:
    first = _register(world)
    world.revoke(world.tenant, first.agent.agent_id)
    audit_rows = len(world.store.state.audit)
    world.clock.advance(timedelta(minutes=1))
    again = world.revoke(world.tenant, first.agent.agent_id)
    assert again.status is AgentStatus.REVOKED
    assert len(world.store.state.audit) == audit_rows


def test_revoke_after_rotation_revokes_the_new_credential(world: World) -> None:
    first = _register(world)
    rotated = world.rotate(
        world.tenant,
        first.agent.agent_id,
        replaces_credential_id=first.agent.credential.credential_id,
    )
    world.revoke(world.tenant, first.agent.agent_id)
    assert world.store.state.audit[-1].metadata == {
        "revoked_credential_ids": [str(rotated.agent.credential.credential_id)]
    }
    for row in world.store.state.credentials.values():
        assert row.revoked_at is not None


def test_revoke_of_another_tenants_agent_is_not_found(world: World) -> None:
    first = _register(world)
    with pytest.raises(AgentNotFoundError):
        world.revoke(world.other_tenant, first.agent.agent_id)
    assert world.store.state.agents[first.agent.agent_id].status is AgentStatus.ACTIVE


# ---- update (§9.4) -------------------------------------------------------------------------


def test_update_records_changed_fields(world: World) -> None:
    first = _register(world, name="bot")
    world.clock.advance(timedelta(seconds=10))
    view = world.update(
        world.tenant, first.agent.agent_id, name="bot-2", status=AgentStatus.SUSPENDED
    )
    assert (view.name, view.status, view.updated_at) == (
        "bot-2",
        AgentStatus.SUSPENDED,
        world.clock.now(),
    )
    record = world.store.state.audit[-1]
    assert record.action is AuditAction.AGENT_UPDATED
    assert record.metadata == {
        "changes": {"name": ["bot", "bot-2"], "status": ["ACTIVE", "SUSPENDED"]}
    }


def test_update_to_current_values_writes_nothing(world: World) -> None:
    first = _register(world, name="bot")
    commits = world.store.commits
    view = world.update(world.tenant, first.agent.agent_id, status=AgentStatus.ACTIVE)
    assert view.updated_at == START
    assert len(world.store.state.audit) == 1
    assert world.store.state.agents[first.agent.agent_id].updated_at == START
    assert world.store.commits == commits + 1  # an empty commit, no write


def test_update_rejects_revocation_and_revoked_agents(world: World) -> None:
    first = _register(world)
    with pytest.raises(IllegalAgentTransitionError):
        world.update(world.tenant, first.agent.agent_id, status=AgentStatus.REVOKED)
    world.revoke(world.tenant, first.agent.agent_id)
    with pytest.raises(AgentRevokedError):
        world.update(world.tenant, first.agent.agent_id, name="renamed")


def test_update_name_conflict(world: World) -> None:
    _register(world, name="taken")
    second = _register(world, name="free")
    with pytest.raises(AgentNameConflictError):
        world.update(world.tenant, second.agent.agent_id, name="TAKEN")
    assert world.store.state.agents[second.agent.agent_id].name == "free"


def test_update_of_another_tenants_agent_is_not_found(world: World) -> None:
    first = _register(world)
    with pytest.raises(AgentNotFoundError):
        world.update(world.other_tenant, first.agent.agent_id, name="x")


def test_update_requires_a_field(world: World) -> None:
    first = _register(world)
    with pytest.raises(ValueError, match="at least one"):
        world.update(world.tenant, first.agent.agent_id)


# ---- get and list (§9.9) -------------------------------------------------------------------


def test_get_is_tenant_scoped(world: World) -> None:
    first = _register(world)
    assert world.get(world.tenant.tenant_id, first.agent.agent_id) == first.agent
    with pytest.raises(AgentNotFoundError):
        world.get(world.other_tenant.tenant_id, first.agent.agent_id)


def test_list_is_newest_first_keyset_paged_and_tenant_scoped(world: World) -> None:
    names = []
    for index in range(5):
        names.append(f"agent-{index}")
        _register(world, name=names[-1])
        world.clock.advance(timedelta(seconds=1))
    world.register(world.other_tenant, name="elsewhere", scopes=[])
    first_page = world.list(world.tenant.tenant_id, limit=2)
    assert [a.name for a in first_page.items] == ["agent-4", "agent-3"]
    assert first_page.has_more
    last = first_page.items[-1]
    rest = world.list(world.tenant.tenant_id, after=(last.created_at, last.agent_id), limit=10)
    assert [a.name for a in rest.items] == ["agent-2", "agent-1", "agent-0"]
    assert not rest.has_more


def test_list_filters_by_status(world: World) -> None:
    keep = _register(world, name="keep")
    _register(world, name="gone")
    world.update(world.tenant, keep.agent.agent_id, status=AgentStatus.SUSPENDED)
    page = world.list(world.tenant.tenant_id, status=AgentStatus.SUSPENDED)
    assert [a.name for a in page.items] == ["keep"]


@pytest.mark.parametrize("limit", [0, 101])
def test_list_limit_bounds(world: World, limit: int) -> None:
    with pytest.raises(ValueError, match="limit"):
        world.list(world.tenant.tenant_id, limit=limit)


# ---- authenticate (§5.3, §7, §8.2) ---------------------------------------------------------


def test_authentication_returns_the_principal_from_the_stored_row(world: World) -> None:
    issued = _register(world)
    principal = _authenticate(world, issued.credential)
    assert principal == AgentPrincipal(
        tenant_id=world.tenant.tenant_id,
        agent_id=issued.agent.agent_id,
        credential_id=issued.agent.credential.credential_id,
        scopes=(Scope.PURCHASE_CREATE, Scope.PURCHASE_READ),
        agent_name="laptop-buyer",
        agent_status=AgentStatus.ACTIVE,
        expires_at=issued.agent.credential.expires_at,
    )


def test_malformed_credential_is_rejected_without_a_read(world: World) -> None:
    opened = world.store.units_opened
    result = _authenticate(world, Secret("agp_not-a-credential"))
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.MALFORMED_CREDENTIAL
    assert result.credential_id is None
    assert world.store.units_opened == opened


def test_unknown_credential_id_is_rejected_with_its_id(world: World) -> None:
    unknown = uuid.uuid4()
    result = _authenticate(world, Secret(f"agp_{unknown}_{'A' * 43}"))
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.UNKNOWN_CREDENTIAL
    assert result.reason.problem_code == "invalid_credential"
    assert (result.credential_id, result.tenant_id) == (unknown, None)


def test_wrong_secret_is_a_mismatch_without_tenant_attribution(world: World) -> None:
    issued = _register(world)
    credential_id = issued.agent.credential.credential_id
    result = _authenticate(world, Secret(f"agp_{credential_id}_{'A' * 43}"))
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.SECRET_MISMATCH
    assert result.credential_id == credential_id
    assert result.tenant_id is None  # possession not proven (ADR-059 (5))


def test_expired_credential_is_rejected_after_the_secret_matches(world: World) -> None:
    issued = _register(world, credential_expires_in_days=1)
    world.clock.advance(timedelta(days=1))
    result = _authenticate(world, issued.credential)
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.CREDENTIAL_EXPIRED
    assert result.reason.problem_code == "credential_expired"
    assert (result.tenant_id, result.agent_id) == (world.tenant.tenant_id, issued.agent.agent_id)


def test_suspended_agent_authenticates(world: World) -> None:
    issued = _register(world)
    world.update(world.tenant, issued.agent.agent_id, status=AgentStatus.SUSPENDED)
    principal = _authenticate(world, issued.credential)
    assert isinstance(principal, AgentPrincipal)
    assert principal.agent_status is AgentStatus.SUSPENDED


def test_last_used_is_written_at_most_once_per_minute(world: World) -> None:
    issued = _register(world)
    credential_id = issued.agent.credential.credential_id
    _authenticate(world, issued.credential)
    assert world.store.state.credentials[credential_id].last_used_at == START
    commits = world.store.commits
    world.clock.advance(timedelta(seconds=59))
    _authenticate(world, issued.credential)
    assert world.store.state.credentials[credential_id].last_used_at == START
    world.clock.advance(timedelta(seconds=2))
    _authenticate(world, issued.credential)
    assert world.store.state.credentials[credential_id].last_used_at == world.clock.now()
    assert world.store.commits == commits + 2


def test_a_failed_authentication_does_not_touch_last_used(world: World) -> None:
    issued = _register(world, credential_expires_in_days=1)
    world.clock.advance(timedelta(days=2))
    _authenticate(world, issued.credential)
    assert world.store.state.credentials[issued.agent.credential.credential_id].last_used_at is None


def test_success_under_an_old_key_rehashes_under_the_current_key() -> None:
    old_world = _build(PepperKeyring("k1", KEY_1, {}))
    issued = _register(old_world)
    credential_id = issued.agent.credential.credential_id
    rotated_keys = _build(PepperKeyring("k2", KEY_2, {"k1": KEY_1}), store=old_world.store)
    assert isinstance(_authenticate(rotated_keys, issued.credential), AgentPrincipal)
    stored = rotated_keys.store.state.credentials[credential_id]
    assert stored.hash_key_id == "k2"
    parsed = parse_agent_credential(issued.credential)
    assert stored.credential_hash == credential_mac(KEY_2, credential_id, parsed.secret)
    # And it keeps working once the old key is retired.
    retired = _build(PepperKeyring("k2", KEY_2, {}), store=old_world.store)
    assert isinstance(_authenticate(retired, issued.credential), AgentPrincipal)


def test_rehash_and_last_used_are_one_write_after_the_row_lock() -> None:
    # QA-M1-04-3: record_use then rehash as two UPDATEs of one row re-runs the foreign-key
    # check on the second and deadlocks with a rotation queued on the row.
    old_world = _build(PepperKeyring("k1", KEY_1, {}))
    issued = _register(old_world)
    credential_id = issued.agent.credential.credential_id
    rotated_keys = _build(PepperKeyring("k2", KEY_2, {"k1": KEY_1}), store=old_world.store)
    assert isinstance(_authenticate(rotated_keys, issued.credential), AgentPrincipal)
    assert rotated_keys.store.credential_writes == ["lock_for_use", "rehash"]
    stored = rotated_keys.store.state.credentials[credential_id]
    assert stored.hash_key_id == "k2"
    assert stored.last_used_at == rotated_keys.clock.now()
    # Under the current key with last_used_at fresh, the path writes and locks nothing.
    rotated_keys.store.credential_writes.clear()
    assert isinstance(_authenticate(rotated_keys, issued.credential), AgentPrincipal)
    assert rotated_keys.store.credential_writes == []


def test_new_credentials_hash_under_the_current_key() -> None:
    world = _build(PepperKeyring("k2", KEY_2, {"k1": KEY_1}))
    issued = _register(world)
    assert world.store.state.credentials[issued.agent.credential.credential_id].hash_key_id == "k2"


def test_active_credential_under_an_unloaded_key_fails_closed() -> None:
    old_world = _build(PepperKeyring("k1", KEY_1, {}))
    issued = _register(old_world)
    without_old_key = _build(PepperKeyring("k2", KEY_2, {}), store=old_world.store)
    with pytest.raises(AuthenticationUnavailableError):
        _authenticate(without_old_key, issued.credential)


def test_revoked_credential_under_an_unloaded_key_is_unverifiable() -> None:
    old_world = _build(PepperKeyring("k1", KEY_1, {}))
    issued = _register(old_world)
    old_world.revoke(old_world.tenant, issued.agent.agent_id)
    without_old_key = _build(PepperKeyring("k2", KEY_2, {}), store=old_world.store)
    result = _authenticate(without_old_key, issued.credential)
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.SECRET_UNVERIFIABLE
    assert result.tenant_id is None


def test_audit_rows_never_carry_the_secret(world: World) -> None:
    issued = _register(world)
    rotated = world.rotate(
        world.tenant,
        issued.agent.agent_id,
        replaces_credential_id=issued.agent.credential.credential_id,
    )
    world.revoke(world.tenant, issued.agent.agent_id)
    texts = []
    for credential in (issued.credential, rotated.credential):
        raw = credential.reveal()
        assert isinstance(raw, str)
        texts.append(raw[41:])
    for record in world.store.state.audit:
        assert record.actor.actor_type is ActorType.HUMAN
        for text in texts:
            assert text not in repr(record)
