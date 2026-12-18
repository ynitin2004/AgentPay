"""Credential lifecycle against the migrated schema, connected as ``agentpay_app`` (M1-04).

Covers DATA_MODEL §5 (hash stored, never the secret; bound to the credential ID), §7 (throttled
``last_used_at``, re-hash under a new pepper), §8-§9 (rotation, revocation, update, reads, the
audit row in the same transaction), §10 (concurrent rotations serialize on the agent row),
and §12 (constraint names mapped to application errors when the lock is bypassed).
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.authenticate_agent import AgentAuthenticationRejected, AuthenticateAgent
from agentpay.application.context import AdminContext
from agentpay.application.errors import (
    AgentNameConflictError,
    AgentNotFoundError,
    CredentialHashCollisionError,
    CredentialRotationConflictError,
)
from agentpay.application.get_agent import GetAgent
from agentpay.application.list_agents import ListAgents
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.repositories import CredentialRow
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.update_agent import UpdateAgent
from agentpay.application.views import IssuedCredential
from agentpay.audit.records import Actor
from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import CredentialStatus, credential_mac, parse_agent_credential
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.rejections import AuthFailureReason
from agentpay.identity.scopes import Scope
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

KEY_1 = Secret(b"integration-pepper-one-not-secret")
KEY_2 = Secret(b"integration-pepper-two-not-secret")


class ManualClock:
    def __init__(self) -> None:
        # Microsecond precision, as timestamptz stores it.
        self.current = datetime.now(UTC).replace(microsecond=123456)

    def now(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current += delta


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@dataclass
class Identity:
    uow: UnitOfWorkFactory
    clock: ManualClock
    register: RegisterAgent
    rotate: RotateCredential
    update: UpdateAgent
    revoke: RevokeAgent
    get: GetAgent
    list: ListAgents
    authenticate: AuthenticateAgent
    tenant: AdminContext
    other_tenant: AdminContext


def _create_tenant(connection: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    connection.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"tenant-{tenant_id}"),
    )
    return tenant_id


def _identity(
    engine: sa.Engine,
    app: psycopg.Connection,
    keyring: PepperKeyring,
    *,
    clock: ManualClock | None = None,
    tenants: tuple[AdminContext, AdminContext] | None = None,
) -> Identity:
    uow = sql_unit_of_work_factory(engine)
    clock = clock or ManualClock()
    ids = UuidV7Generator()
    secrets = TokenSecretGenerator()
    if tenants is None:
        tenants = (
            AdminContext(_create_tenant(app), Actor.human(uuid.uuid4()), "it-tenant-a"),
            AdminContext(_create_tenant(app), Actor.human(uuid.uuid4()), "it-tenant-b"),
        )
    return Identity(
        uow=uow,
        clock=clock,
        register=RegisterAgent(uow, clock, ids, secrets, keyring),
        rotate=RotateCredential(uow, clock, ids, secrets, keyring),
        update=UpdateAgent(uow, clock, ids),
        revoke=RevokeAgent(uow, clock, ids),
        get=GetAgent(uow, clock),
        list=ListAgents(uow, clock),
        authenticate=AuthenticateAgent(uow, clock, keyring),
        tenant=tenants[0],
        other_tenant=tenants[1],
    )


@pytest.fixture
def identity(engine: sa.Engine, app: psycopg.Connection) -> Identity:
    return _identity(engine, app, PepperKeyring("k1", KEY_1, {}))


def _register(identity: Identity, name: str | None = None, days: int = 90) -> IssuedCredential:
    return identity.register(
        identity.tenant,
        name=name or f"agent-{uuid.uuid4().hex[:8]}",
        scopes=["purchase:read", "purchase:create"],
        credential_expires_in_days=days,
    )


def _credential_row(app: psycopg.Connection, credential_id: uuid.UUID) -> dict[str, Any]:
    with app.cursor(row_factory=psycopg.rows.dict_row) as cursor:
        row = cursor.execute(
            "SELECT * FROM agentpay.agent_credentials WHERE id = %s", (credential_id,)
        ).fetchone()
    assert row is not None
    return row


def _audit_rows(app: psycopg.Connection, agent_id: uuid.UUID) -> list[dict[str, Any]]:
    with app.cursor(row_factory=psycopg.rows.dict_row) as cursor:
        return cursor.execute(
            "SELECT * FROM agentpay.audit_events WHERE resource_id = %s ORDER BY created_at, id",
            (agent_id,),
        ).fetchall()


def _secret_text(issued: IssuedCredential) -> str:
    text = parse_agent_credential(issued.credential).secret.reveal()
    assert isinstance(text, str)
    return text


# ---- hashing (§5) --------------------------------------------------------------------------


def test_stored_hash_is_the_keyed_mac_never_the_secret(
    identity: Identity, app: psycopg.Connection
) -> None:
    issued = _register(identity)
    credential_id = issued.agent.credential.credential_id
    secret_text = _secret_text(issued)
    raw_credential = issued.credential.reveal()
    assert isinstance(raw_credential, str)
    row = _credential_row(app, credential_id)
    stored = bytes(row["credential_hash"])
    assert stored == credential_mac(KEY_1, credential_id, Secret(secret_text))
    assert row["hash_key_id"] == "k1"
    for raw in (secret_text.encode(), raw_credential.encode()):
        assert stored != raw
        assert raw not in stored
    # Nothing in any row written for this agent carries the secret in any text form.
    agent_id = issued.agent.agent_id
    dump = app.execute(
        "SELECT (SELECT string_agg(t::text, '|') FROM agentpay.agent_credentials t"
        "         WHERE agent_id = %s)"
        " || (SELECT string_agg(e::text, '|') FROM agentpay.audit_events e"
        "      WHERE resource_id = %s)"
        " || (SELECT string_agg(a::text, '|') FROM agentpay.agents a WHERE id = %s)",
        (agent_id, agent_id, agent_id),
    ).fetchone()
    assert dump is not None and dump[0]
    assert secret_text not in dump[0]
    assert raw_credential not in dump[0]


def test_hash_depends_on_the_credential_id(identity: Identity, app: psycopg.Connection) -> None:
    first = _register(identity)
    second = _register(identity)
    first_id = first.agent.credential.credential_id
    second_id = second.agent.credential.credential_id
    first_hash = bytes(_credential_row(app, first_id)["credential_hash"])
    # The same secret under another ID hashes differently, so a hash moved onto another
    # credential's row never verifies.
    secret = Secret(_secret_text(first))
    assert credential_mac(KEY_1, second_id, secret) != first_hash
    transplanted = f"agp_{second_id}_{_secret_text(first)}"
    result = identity.authenticate(Secret(transplanted))
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.SECRET_MISMATCH


# ---- register, rotate, verify (§9.2, §9.3, §9.6) --------------------------------------------


def test_register_writes_agent_credential_and_audit_together(
    identity: Identity, app: psycopg.Connection
) -> None:
    issued = _register(identity, days=30)
    agent_id = issued.agent.agent_id
    (audit,) = _audit_rows(app, agent_id)
    assert audit["action"] == "agent.created"
    assert audit["tenant_id"] == identity.tenant.tenant_id
    assert audit["actor_type"] == "human"
    assert audit["actor_id"] == identity.tenant.actor.actor_id
    assert audit["correlation_id"] == "it-tenant-a"
    assert audit["metadata"]["credential_id"] == str(issued.agent.credential.credential_id)
    assert audit["metadata"]["scopes"] == ["purchase:create", "purchase:read"]
    assert identity.get(identity.tenant.tenant_id, agent_id) == issued.agent


def test_after_rotation_the_old_credential_fails_and_the_new_one_passes(
    identity: Identity, app: psycopg.Connection
) -> None:
    first = _register(identity)
    before = identity.authenticate(first.credential)
    assert isinstance(before, AgentPrincipal)
    identity.clock.advance(timedelta(seconds=1))
    rotated = identity.rotate(
        identity.tenant,
        first.agent.agent_id,
        replaces_credential_id=first.agent.credential.credential_id,
        scopes=["purchase:read"],
    )
    old = identity.authenticate(first.credential)
    assert isinstance(old, AgentAuthenticationRejected)
    assert old.reason is AuthFailureReason.CREDENTIAL_ROTATED
    assert old.tenant_id == identity.tenant.tenant_id
    new = identity.authenticate(rotated.credential)
    assert isinstance(new, AgentPrincipal)
    assert new.credential_id == rotated.agent.credential.credential_id
    assert new.scopes == (Scope.PURCHASE_READ,)

    old_row = _credential_row(app, first.agent.credential.credential_id)
    new_row = _credential_row(app, rotated.agent.credential.credential_id)
    assert old_row["revocation_reason"] == "ROTATED"
    assert new_row["replaces_credential_id"] == first.agent.credential.credential_id
    actions = [row["action"] for row in _audit_rows(app, first.agent.agent_id)]
    assert actions == ["agent.created", "agent.credential_rotated"]


def test_unknown_and_malformed_credentials_are_rejected(identity: Identity) -> None:
    unknown = identity.authenticate(Secret(f"agp_{uuid.uuid4()}_{'A' * 43}"))
    assert isinstance(unknown, AgentAuthenticationRejected)
    assert unknown.reason is AuthFailureReason.UNKNOWN_CREDENTIAL
    malformed = identity.authenticate(Secret("agp_short"))
    assert isinstance(malformed, AgentAuthenticationRejected)
    assert malformed.reason is AuthFailureReason.MALFORMED_CREDENTIAL


def test_expired_credential_is_rejected_and_can_be_rotated(identity: Identity) -> None:
    first = _register(identity, days=1)
    identity.clock.advance(timedelta(days=1))
    expired = identity.authenticate(first.credential)
    assert isinstance(expired, AgentAuthenticationRejected)
    assert expired.reason is AuthFailureReason.CREDENTIAL_EXPIRED
    view = identity.get(identity.tenant.tenant_id, first.agent.agent_id)
    assert view.credential.status is CredentialStatus.EXPIRED
    rotated = identity.rotate(
        identity.tenant,
        first.agent.agent_id,
        replaces_credential_id=first.agent.credential.credential_id,
    )
    assert isinstance(identity.authenticate(rotated.credential), AgentPrincipal)


# ---- last_used_at and re-hash (§7) ---------------------------------------------------------


def test_last_used_at_is_written_at_most_once_per_minute(
    identity: Identity, app: psycopg.Connection
) -> None:
    issued = _register(identity)
    credential_id = issued.agent.credential.credential_id
    start = identity.clock.now()
    assert isinstance(identity.authenticate(issued.credential), AgentPrincipal)
    assert _credential_row(app, credential_id)["last_used_at"] == start
    identity.clock.advance(timedelta(seconds=30))
    identity.authenticate(issued.credential)
    assert _credential_row(app, credential_id)["last_used_at"] == start
    identity.clock.advance(timedelta(seconds=31))
    identity.authenticate(issued.credential)
    assert _credential_row(app, credential_id)["last_used_at"] == identity.clock.now()


def test_last_used_at_never_moves_backwards_or_stamps_a_revoked_row(
    identity: Identity, app: psycopg.Connection
) -> None:
    issued = _register(identity)
    credential_id = issued.agent.credential.credential_id
    now = identity.clock.now()
    with identity.uow() as uow:
        assert uow.credentials.record_use(credential_id, now)
        assert not uow.credentials.record_use(credential_id, now - timedelta(minutes=5))
        uow.commit()
    identity.revoke(identity.tenant, issued.agent.agent_id)
    with identity.uow() as uow:
        assert not uow.credentials.record_use(credential_id, now + timedelta(hours=1))
        uow.commit()
    assert _credential_row(app, credential_id)["last_used_at"] == now


def test_success_under_a_previous_pepper_rehashes_under_the_current_one(
    engine: sa.Engine, app: psycopg.Connection
) -> None:
    old_keys = _identity(engine, app, PepperKeyring("k1", KEY_1, {}))
    issued = _register(old_keys)
    credential_id = issued.agent.credential.credential_id
    rotated_keys = _identity(
        engine,
        app,
        PepperKeyring("k2", KEY_2, {"k1": KEY_1}),
        clock=old_keys.clock,
        tenants=(old_keys.tenant, old_keys.other_tenant),
    )
    assert isinstance(rotated_keys.authenticate(issued.credential), AgentPrincipal)
    row = _credential_row(app, credential_id)
    assert row["hash_key_id"] == "k2"
    assert bytes(row["credential_hash"]) == credential_mac(
        KEY_2, credential_id, Secret(_secret_text(issued))
    )
    retired = _identity(
        engine,
        app,
        PepperKeyring("k2", KEY_2, {}),
        clock=old_keys.clock,
        tenants=(old_keys.tenant, old_keys.other_tenant),
    )
    assert isinstance(retired.authenticate(issued.credential), AgentPrincipal)


# ---- revoke and update (§9.4, §9.5) --------------------------------------------------------


def test_revoke_revokes_agent_and_credentials_with_one_audit_row(
    identity: Identity, app: psycopg.Connection
) -> None:
    issued = _register(identity)
    # Audit rows are read in (created_at, id) order; distinct times keep that order defined.
    identity.clock.advance(timedelta(seconds=1))
    view = identity.revoke(identity.tenant, issued.agent.agent_id)
    assert view.status is AgentStatus.REVOKED
    assert view.credential.status is CredentialStatus.REVOKED
    assert view == identity.get(identity.tenant.tenant_id, issued.agent.agent_id)
    assert _credential_row(app, issued.agent.credential.credential_id)["revocation_reason"] == (
        "AGENT_REVOKED"
    )
    identity.revoke(identity.tenant, issued.agent.agent_id)
    audit = _audit_rows(app, issued.agent.agent_id)
    assert [row["action"] for row in audit] == ["agent.created", "agent.revoked"]
    assert audit[-1]["metadata"] == {
        "revoked_credential_ids": [str(issued.agent.credential.credential_id)]
    }
    rejected = identity.authenticate(issued.credential)
    assert isinstance(rejected, AgentAuthenticationRejected)
    assert rejected.reason is AuthFailureReason.AGENT_REVOKED


def test_update_and_name_conflict(identity: Identity, app: psycopg.Connection) -> None:
    taken = _register(identity, name=f"Taken-{uuid.uuid4().hex[:6]}")
    other = _register(identity)
    with pytest.raises(AgentNameConflictError):
        identity.update(identity.tenant, other.agent.agent_id, name=taken.agent.name.upper())
    identity.clock.advance(timedelta(seconds=1))
    view = identity.update(identity.tenant, other.agent.agent_id, status=AgentStatus.SUSPENDED)
    assert view.status is AgentStatus.SUSPENDED
    actions = [row["action"] for row in _audit_rows(app, other.agent.agent_id)]
    assert actions == ["agent.created", "agent.updated"]


def test_list_is_tenant_scoped_and_keyset_paged(identity: Identity) -> None:
    names = []
    for _ in range(3):
        names.append(_register(identity).agent.name)
        identity.clock.advance(timedelta(milliseconds=5))
    identity.register(identity.other_tenant, name="elsewhere", scopes=[])
    page = identity.list(identity.tenant.tenant_id, limit=2)
    assert [a.name for a in page.items] == names[::-1][:2]
    assert page.has_more
    last = page.items[-1]
    rest = identity.list(identity.tenant.tenant_id, after=(last.created_at, last.agent_id))
    assert [a.name for a in rest.items] == names[:1]
    assert not rest.has_more


def test_other_tenants_agents_are_not_found_and_unchanged(
    identity: Identity, app: psycopg.Connection
) -> None:
    issued = _register(identity)
    agent_id = issued.agent.agent_id
    other = identity.other_tenant
    for attempt in (
        lambda: identity.get(other.tenant_id, agent_id),
        lambda: identity.update(other, agent_id, name="stolen"),
        lambda: identity.revoke(other, agent_id),
        lambda: identity.rotate(
            other, agent_id, replaces_credential_id=issued.agent.credential.credential_id
        ),
    ):
        with pytest.raises(AgentNotFoundError):
            attempt()
    assert identity.get(identity.tenant.tenant_id, agent_id) == issued.agent
    assert len(_audit_rows(app, agent_id)) == 1


# ---- constraint mapping when the lock is bypassed (§12) ------------------------------------


def _extra_credential(
    issued: IssuedCredential, tenant_id: uuid.UUID, *, replaces: uuid.UUID | None
) -> CredentialRow:
    now = issued.agent.created_at
    return CredentialRow(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        agent_id=issued.agent.agent_id,
        credential_hash=uuid.uuid4().bytes * 2,
        hash_key_id="k1",
        scopes=(),
        replaces_credential_id=replaces,
        created_at=now,
        expires_at=now + timedelta(days=1),
        revoked_at=None,
        revocation_reason=None,
        last_used_at=None,
    )


def test_second_current_credential_maps_to_rotation_conflict(identity: Identity) -> None:
    issued = _register(identity)
    with pytest.raises(CredentialRotationConflictError), identity.uow() as uow:
        uow.credentials.add(_extra_credential(issued, identity.tenant.tenant_id, replaces=None))


def test_reused_replaces_credential_id_maps_to_rotation_conflict(identity: Identity) -> None:
    issued = _register(identity)
    rotated = identity.rotate(
        identity.tenant,
        issued.agent.agent_id,
        replaces_credential_id=issued.agent.credential.credential_id,
    )
    replaced = rotated.replaced_credential_id
    with pytest.raises(CredentialRotationConflictError), identity.uow() as uow:
        # Retire the current row first so only agent_credentials_replaces_key can fire.
        assert uow.credentials.revoke_rotated(
            identity.tenant.tenant_id,
            issued.agent.agent_id,
            rotated.agent.credential.credential_id,
            identity.clock.now(),
        )
        uow.credentials.add(_extra_credential(issued, identity.tenant.tenant_id, replaces=replaced))


def test_duplicate_hash_maps_to_collision(identity: Identity, app: psycopg.Connection) -> None:
    first = _register(identity)
    second = _register(identity)
    first_hash = bytes(
        _credential_row(app, first.agent.credential.credential_id)["credential_hash"]
    )
    with pytest.raises(CredentialHashCollisionError), identity.uow() as uow:
        assert uow.credentials.revoke_rotated(
            identity.tenant.tenant_id,
            second.agent.agent_id,
            second.agent.credential.credential_id,
            identity.clock.now(),
        )
        row = _extra_credential(second, identity.tenant.tenant_id, replaces=None)
        uow.credentials.add(replace(row, credential_hash=first_hash))


def test_a_rolled_back_registration_leaves_nothing(
    identity: Identity, app: psycopg.Connection
) -> None:
    taken = _register(identity)
    before = app.execute("SELECT count(*) FROM agentpay.agent_credentials").fetchone()
    with pytest.raises(AgentNameConflictError):
        _register(identity, name=taken.agent.name)
    after = app.execute("SELECT count(*) FROM agentpay.agent_credentials").fetchone()
    assert before == after


# ---- concurrent rotation, two connections (§9.3, §10) --------------------------------------


def _wait_for_lock_waiters(
    observer: psycopg.Connection, expected: int, timeout_seconds: float = 10.0
) -> None:
    """Block until ``expected`` application sessions are waiting on a row lock."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        row = observer.execute(
            "SELECT count(*) FROM pg_stat_activity"
            " WHERE usename = 'agentpay_app' AND wait_event_type = 'Lock'"
            " AND pid <> pg_backend_pid()"
        ).fetchone()
        if row is not None and row[0] >= expected:
            return
        time.sleep(0.02)
    pytest.fail(f"fewer than {expected} sessions waited on the agent-row lock")


def _start_threads(
    calls: list[Callable[[], object]],
) -> tuple[list[threading.Thread], list[object]]:
    """Start one thread per call; each slot of the result list gets a return value or error."""
    results: list[object] = [None] * len(calls)

    def run(index: int) -> None:
        try:
            results[index] = calls[index]()
        except Exception as error:  # collected and asserted by the test
            results[index] = error

    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    for thread in threads:
        thread.start()
    return threads, results


def test_concurrent_rotations_have_one_winner_and_one_conflict(
    identity: Identity,
    postgres: PostgresInstance,
    app: psycopg.Connection,
    superuser: psycopg.Connection,
) -> None:
    issued = _register(identity)
    agent_id = issued.agent.agent_id
    current_id = issued.agent.credential.credential_id
    identity.clock.advance(timedelta(seconds=1))

    def rotate() -> object:
        return identity.rotate(identity.tenant, agent_id, replaces_credential_id=current_id)

    # Hold the agent-row lock in a separate transaction so both rotations queue behind it,
    # then release it: the race is forced, not left to timing.
    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute("SELECT id FROM agentpay.agents WHERE id = %s FOR UPDATE", (agent_id,))
        threads, results = _start_threads([rotate, rotate])
        _wait_for_lock_waiters(superuser, expected=2)
        holder.rollback()
        for thread in threads:
            thread.join(timeout=30)
            assert not thread.is_alive()

    winners = [r for r in results if isinstance(r, IssuedCredential)]
    conflicts = [r for r in results if isinstance(r, CredentialRotationConflictError)]
    assert len(winners) == 1, results
    assert len(conflicts) == 1, results

    rows = app.execute(
        "SELECT id, revocation_reason, replaces_credential_id FROM agentpay.agent_credentials"
        " WHERE agent_id = %s ORDER BY created_at, id",
        (agent_id,),
    ).fetchall()
    assert len(rows) == 2
    current = [r for r in rows if r[1] is None]
    assert len(current) == 1
    assert current[0][0] == winners[0].agent.credential.credential_id
    assert current[0][2] == current_id
    actions = [row["action"] for row in _audit_rows(app, agent_id)]
    assert actions == ["agent.created", "agent.credential_rotated"]
    assert isinstance(identity.authenticate(winners[0].credential), AgentPrincipal)
    old = identity.authenticate(issued.credential)
    assert isinstance(old, AgentAuthenticationRejected)
    assert old.reason is AuthFailureReason.CREDENTIAL_ROTATED
