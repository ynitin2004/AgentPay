"""QA tests for the credential lifecycle (M1-04) against the migrated schema, as ``agentpay_app``.

Independent of tests/integration/test_credentials.py. Attacks: secrets or hashes reaching any
row, hash transplanting by someone who can write the table, audit atomicity (FAILURE_MATRIX F-28),
names (NFC, case, revoked agents), lifetime and expiry boundaries at microsecond precision,
cross-tenant access at the repository level, ``last_used_at`` and re-hash rules (section 7),
unloaded peppers (F-31), and lost-secret recovery (F-29).

Non-ASCII test characters are written as ``chr(0x...)``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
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
from agentpay.audit.records import Actor
from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus
from agentpay.identity.names import InvalidNameError
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.rejections import AuthFailureReason
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db import repositories as sql_repositories
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

PEPPER_1 = b"qa-integration-pepper-one-0000001"
PEPPER_2 = b"qa-integration-pepper-two-0000002"
E_ACUTE = chr(0x00E9)
COMBINING_ACUTE = chr(0x0301)
KELVIN = chr(0x212A)
LONE_SURROGATE = chr(0xD800)
IDENTITY_TABLES = (
    "tenants",
    "agents",
    "agent_credentials",
    "audit_events",
    "security_events",
    "human_principals",
    "tenant_memberships",
)


class Clock:
    def __init__(self) -> None:
        self.current = datetime.now(UTC).replace(microsecond=654321)

    def now(self) -> datetime:
        return self.current


@dataclass
class Ids:
    register: RegisterAgent
    rotate: RotateCredential
    update: UpdateAgent
    revoke: RevokeAgent
    get: GetAgent
    list: ListAgents
    authenticate: AuthenticateAgent
    clock: Clock
    a: AdminContext
    b: AdminContext
    engine: sa.Engine


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


def _tenant(app: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"qa-tenant-{tenant_id}"),
    )
    return tenant_id


def _build(
    engine: sa.Engine,
    keyring: PepperKeyring,
    a: AdminContext,
    b: AdminContext,
    clock: Clock | None = None,
) -> Ids:
    uow = sql_unit_of_work_factory(engine)
    clock = clock or Clock()
    ids = UuidV7Generator()
    secrets = TokenSecretGenerator()
    return Ids(
        register=RegisterAgent(uow, clock, ids, secrets, keyring),
        rotate=RotateCredential(uow, clock, ids, secrets, keyring),
        update=UpdateAgent(uow, clock, ids),
        revoke=RevokeAgent(uow, clock, ids),
        get=GetAgent(uow, clock),
        list=ListAgents(uow, clock),
        authenticate=AuthenticateAgent(uow, clock, keyring),
        clock=clock,
        a=a,
        b=b,
        engine=engine,
    )


@pytest.fixture
def contexts(app: psycopg.Connection) -> tuple[AdminContext, AdminContext]:
    return (
        AdminContext(_tenant(app), Actor.human(uuid.uuid4()), "qa-it-a"),
        AdminContext(_tenant(app), Actor.human(uuid.uuid4()), "qa-it-b"),
    )


@pytest.fixture
def it(engine: sa.Engine, contexts: tuple[AdminContext, AdminContext]) -> Ids:
    return _build(engine, PepperKeyring("k1", Secret(PEPPER_1), {}), *contexts)


def _register(
    it: Ids, name: str | None = None, ctx: AdminContext | None = None, days: int = 90
) -> IssuedCredential:
    return it.register(
        ctx or it.a,
        name=name or f"qa-{uuid.uuid4().hex[:10]}",
        scopes=["purchase:create"],
        credential_expires_in_days=days,
    )


def _raw(issued: IssuedCredential) -> str:
    value = issued.credential.reveal()
    assert isinstance(value, str)
    return value


def _row(app: psycopg.Connection, credential_id: uuid.UUID) -> dict[str, Any]:
    with app.cursor(row_factory=psycopg.rows.dict_row) as cursor:
        row = cursor.execute(
            "SELECT * FROM agentpay.agent_credentials WHERE id = %s", (credential_id,)
        ).fetchone()
    assert row is not None
    return row


def _agent(app: psycopg.Connection, agent_id: uuid.UUID) -> dict[str, Any] | None:
    with app.cursor(row_factory=psycopg.rows.dict_row) as cursor:
        return cursor.execute("SELECT * FROM agentpay.agents WHERE id = %s", (agent_id,)).fetchone()


def _count(app: psycopg.Connection, sql: str, *params: object) -> int:
    row = app.execute(sql, params).fetchone()
    assert row is not None
    return int(row[0])


# ---- the stored hash, and nothing else, reaches the database -------------------------------


def test_no_row_in_any_identity_table_contains_a_secret_or_the_presented_credential(
    it: Ids, app: psycopg.Connection
) -> None:
    first = _register(it)
    second = it.rotate(
        it.a, first.agent.agent_id, replaces_credential_id=first.agent.credential.credential_id
    )
    it.authenticate(first.credential)
    it.authenticate(second.credential)
    it.revoke(it.a, first.agent.agent_id)
    for issued in (first, second):
        raw = _raw(issued)
        secret = raw[41:]
        hash_row = _row(app, issued.agent.credential.credential_id)
        assert bytes(hash_row["credential_hash"]) not in (secret.encode(), raw.encode())
        for table in IDENTITY_TABLES:
            hits = _count(
                app,
                f"SELECT count(*) FROM agentpay.{table} t"  # noqa: S608 -- fixed table names
                " WHERE strpos(t::text, %s) > 0 OR strpos(t::text, %s) > 0"
                " OR strpos(t::text, %s) > 0",
                secret,
                secret.encode().hex(),
                raw[:41] + secret[:20],
            )
            assert hits == 0, table


def test_a_hash_transplanted_onto_another_credential_row_never_verifies(
    it: Ids, app: psycopg.Connection
) -> None:
    """Someone who can write the table copies credential A's hash onto credential B."""
    a = _register(it)
    b = _register(it)
    a_id = a.agent.credential.credential_id
    b_id = b.agent.credential.credential_id
    a_hash = bytes(_row(app, a_id)["credential_hash"])
    with app.transaction():
        # Free the unique hash first, then give B the hash computed for A's ID and secret.
        app.execute(
            "UPDATE agentpay.agent_credentials SET credential_hash = %s WHERE id = %s",
            (uuid.uuid4().bytes * 2, a_id),
        )
        app.execute(
            "UPDATE agentpay.agent_credentials SET credential_hash = %s WHERE id = %s",
            (a_hash, b_id),
        )
    transplanted = Secret(f"agp_{b_id}_{_raw(a)[41:]}")
    result = it.authenticate(transplanted)
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.SECRET_MISMATCH
    assert result.tenant_id is None


def test_a_wrong_secret_rejection_writes_nothing(it: Ids, app: psycopg.Connection) -> None:
    issued = _register(it)
    before = _row(app, issued.agent.credential.credential_id)
    result = it.authenticate(Secret(f"agp_{issued.agent.credential.credential_id}_{'Z' * 43}"))
    assert isinstance(result, AgentAuthenticationRejected)
    assert _row(app, issued.agent.credential.credential_id) == before


# ---- audit atomicity (FAILURE_MATRIX F-28) -------------------------------------------------


@pytest.fixture
def failing_audit(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Make the audit insert fail after the business writes, inside the same transaction."""
    calls: list[int] = []

    def add(self: object, record: object) -> None:
        calls.append(1)
        raise RuntimeError("injected audit failure")

    monkeypatch.setattr(sql_repositories.SqlAuditEventRepository, "add", add)
    return calls


def test_a_failed_audit_insert_rolls_back_registration(
    it: Ids, app: psycopg.Connection, failing_audit: list[int]
) -> None:
    name = f"qa-atomic-{uuid.uuid4().hex[:8]}"
    with pytest.raises(RuntimeError, match="injected"):
        _register(it, name=name)
    assert failing_audit
    assert _count(app, "SELECT count(*) FROM agentpay.agents WHERE name = %s", name) == 0
    assert (
        _count(
            app,
            "SELECT count(*) FROM agentpay.agent_credentials c JOIN agentpay.agents a"
            " ON a.id = c.agent_id WHERE a.tenant_id = %s",
            it.a.tenant_id,
        )
        == 0
    )


def test_a_failed_audit_insert_rolls_back_rotation_revocation_and_update(
    engine: sa.Engine,
    contexts: tuple[AdminContext, AdminContext],
    app: psycopg.Connection,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    it = _build(engine, PepperKeyring("k1", Secret(PEPPER_1), {}), *contexts)
    issued = _register(it, name=f"qa-atomic-{uuid.uuid4().hex[:8]}")
    agent_id = issued.agent.agent_id
    credential_id = issued.agent.credential.credential_id
    agent_before = _agent(app, agent_id)
    credential_before = _row(app, credential_id)

    def add(self: object, record: object) -> None:
        raise RuntimeError("injected audit failure")

    monkeypatch.setattr(sql_repositories.SqlAuditEventRepository, "add", add)
    it.clock.current += timedelta(seconds=3)
    for attempt in (
        lambda: it.rotate(it.a, agent_id, replaces_credential_id=credential_id),
        lambda: it.revoke(it.a, agent_id),
        lambda: it.update(it.a, agent_id, name="renamed-" + uuid.uuid4().hex[:6]),
        lambda: it.update(it.a, agent_id, status=AgentStatus.SUSPENDED),
    ):
        with pytest.raises(RuntimeError, match="injected"):
            attempt()
    assert _agent(app, agent_id) == agent_before
    assert _row(app, credential_id) == credential_before
    credentials = "SELECT count(*) FROM agentpay.agent_credentials WHERE agent_id = %s"
    assert _count(app, credentials, agent_id) == 1
    monkeypatch.undo()
    assert isinstance(it.authenticate(issued.credential), AgentPrincipal)


# ---- names in the database (ID-7) ----------------------------------------------------------


def test_nfc_and_case_variants_collide_in_the_database(it: Ids) -> None:
    suffix = uuid.uuid4().hex[:6]
    _register(it, name=f"Caf{E_ACUTE}-{suffix}")
    with pytest.raises(AgentNameConflictError):
        _register(it, name=f"CAFE{COMBINING_ACUTE}-{suffix.upper()}")
    _register(it, name=f"kilo-{suffix}")
    with pytest.raises(AgentNameConflictError):
        _register(it, name=f"{KELVIN}ILO-{suffix}")


def test_a_revoked_agents_name_is_still_taken_and_rename_collides(it: Ids) -> None:
    name = f"Retired-{uuid.uuid4().hex[:6]}"
    issued = _register(it, name=name)
    it.revoke(it.a, issued.agent.agent_id)
    with pytest.raises(AgentNameConflictError):
        _register(it, name=name.lower())
    other = _register(it)
    with pytest.raises(AgentNameConflictError):
        it.update(it.a, other.agent.agent_id, name=name.upper())
    _register(it, name=name, ctx=it.b)
    renamed = it.update(it.a, other.agent.agent_id, name=other.agent.name.upper())
    assert renamed.name == other.agent.name.upper()


def test_a_lone_surrogate_name_is_a_validation_error_not_a_driver_error(
    it: Ids, app: psycopg.Connection
) -> None:
    """QA-M1-04-2 (fixed): the domain rule rejects it before any statement, on register and on
    rename, so it never reaches psycopg as an unmapped ``UnicodeEncodeError`` (a 500)."""
    agents_before = _count(
        app, "SELECT count(*) FROM agentpay.agents WHERE tenant_id = %s", it.a.tenant_id
    )
    for name in ("bot" + LONE_SURROGATE + "x", LONE_SURROGATE, "bot" + chr(0xDFFF)):
        with pytest.raises(InvalidNameError):
            _register(it, name=name)
    existing = _register(it)
    for name in ("bot" + LONE_SURROGATE + "x", chr(0xDC00) + "bot"):
        with pytest.raises(InvalidNameError):
            it.update(it.a, existing.agent.agent_id, name=name)
    assert (
        _count(app, "SELECT count(*) FROM agentpay.agents WHERE tenant_id = %s", it.a.tenant_id)
        == agents_before + 1
    )
    assert (
        _count(
            app,
            "SELECT count(*) FROM agentpay.audit_events WHERE resource_id = %s"
            " AND action = 'agent.updated'",
            existing.agent.agent_id,
        )
        == 0
    )


# ---- lifetime and expiry at database precision ---------------------------------------------


@pytest.mark.parametrize("days", [1, 365])
def test_lifetime_bounds_are_stored_exactly(it: Ids, app: psycopg.Connection, days: int) -> None:
    issued = _register(it, days=days)
    row = _row(app, issued.agent.credential.credential_id)
    assert row["expires_at"] - row["created_at"] == timedelta(hours=24 * days)
    assert row["created_at"] == it.clock.current


def test_expiry_boundary_at_microsecond_precision(it: Ids) -> None:
    issued = _register(it, days=1)
    expires_at = issued.agent.credential.expires_at
    it.clock.current = expires_at - timedelta(microseconds=1)
    assert isinstance(it.authenticate(issued.credential), AgentPrincipal)
    it.clock.current = expires_at
    result = it.authenticate(issued.credential)
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.CREDENTIAL_EXPIRED


# ---- cross-tenant at the repository level (ID-1, T-03) -------------------------------------


def test_repositories_never_reach_another_tenants_rows(it: Ids, app: psycopg.Connection) -> None:
    mine = _register(it, ctx=it.a)
    theirs = _register(it, ctx=it.b)
    agent_id = mine.agent.agent_id
    credential_id = mine.agent.credential.credential_id
    agent_before = _agent(app, agent_id)
    credential_before = _row(app, credential_id)
    other = it.b.tenant_id
    now = it.clock.current + timedelta(seconds=1)
    with sql_unit_of_work_factory(it.engine)() as uow:
        assert uow.agents.lock(other, agent_id) is None
        assert uow.agents.get_with_current_credential(other, agent_id) is None
        assert not uow.agents.update(
            other,
            agent_id,
            expected_status=AgentStatus.ACTIVE,
            name="stolen",
            status=AgentStatus.SUSPENDED,
            updated_at=now,
        )
        assert not uow.agents.revoke(other, agent_id, now)
        assert uow.credentials.lock_current(other, agent_id) is None
        assert uow.credentials.lock_unrevoked(other, agent_id) == []
        assert not uow.credentials.revoke_rotated(other, agent_id, credential_id, now)
        assert uow.credentials.revoke_for_agent(other, agent_id, now) == []
        listed = uow.agents.list_with_current_credential(
            other, status=None, after=(now + timedelta(days=1), agent_id), limit=100
        )
        assert {a.tenant_id for a, _ in listed} == {other}
        assert theirs.agent.agent_id in {a.id for a, _ in listed}
        uow.commit()
    assert _agent(app, agent_id) == agent_before
    assert _row(app, credential_id) == credential_before


def test_every_use_case_returns_not_found_for_another_tenants_agent(
    it: Ids, app: psycopg.Connection
) -> None:
    mine = _register(it, ctx=it.a)
    agent_id = mine.agent.agent_id
    audit_before = _count(
        app, "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s", it.b.tenant_id
    )
    for attempt in (
        lambda: it.get(it.b.tenant_id, agent_id),
        lambda: it.update(it.b, agent_id, status=AgentStatus.SUSPENDED),
        lambda: it.revoke(it.b, agent_id),
        lambda: it.rotate(
            it.b, agent_id, replaces_credential_id=mine.agent.credential.credential_id
        ),
    ):
        with pytest.raises(AgentNotFoundError):
            attempt()
    assert it.get(it.a.tenant_id, agent_id) == mine.agent
    after = _count(
        app, "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s", it.b.tenant_id
    )
    assert after == audit_before


# ---- last_used_at and re-hash (section 7) --------------------------------------------------


def test_last_used_at_never_moves_backwards_through_the_use_case(
    it: Ids, app: psycopg.Connection
) -> None:
    issued = _register(it)
    credential_id = issued.agent.credential.credential_id
    start = it.clock.current
    it.authenticate(issued.credential)
    assert _row(app, credential_id)["last_used_at"] == start
    it.clock.current = start - timedelta(hours=1)
    assert isinstance(it.authenticate(issued.credential), AgentPrincipal)
    assert _row(app, credential_id)["last_used_at"] == start
    it.clock.current = start + timedelta(seconds=60)
    it.authenticate(issued.credential)
    assert _row(app, credential_id)["last_used_at"] == start
    it.clock.current = start + timedelta(seconds=60, microseconds=1)
    it.authenticate(issued.credential)
    assert _row(app, credential_id)["last_used_at"] == it.clock.current


def _rotated_keys(it: Ids) -> Ids:
    return _build(
        it.engine,
        PepperKeyring("k2", Secret(PEPPER_2), {"k1": Secret(PEPPER_1)}),
        it.a,
        it.b,
        clock=it.clock,
    )


def test_no_rehash_for_a_wrong_secret_a_revoked_or_an_expired_credential(
    it: Ids, app: psycopg.Connection
) -> None:
    wrong = _register(it)
    revoked = _register(it)
    expired = _register(it, days=1)
    it.revoke(it.a, revoked.agent.agent_id)
    new = _rotated_keys(it)
    before = {
        i.agent.credential.credential_id: _row(app, i.agent.credential.credential_id)
        for i in (wrong, revoked, expired)
    }
    new.authenticate(Secret(f"agp_{wrong.agent.credential.credential_id}_{'Q' * 43}"))
    new.authenticate(revoked.credential)
    it.clock.current += timedelta(days=1)
    new.authenticate(expired.credential)
    for credential_id, row in before.items():
        assert _row(app, credential_id) == row
        assert row["hash_key_id"] == "k1"


def test_an_active_credential_under_an_unloaded_key_fails_closed_without_writing(
    it: Ids, app: psycopg.Connection
) -> None:
    active = _register(it)
    revoked = _register(it)
    it.revoke(it.a, revoked.agent.agent_id)
    unloaded = _build(it.engine, PepperKeyring("k9", Secret(PEPPER_2), {}), it.a, it.b, it.clock)
    before = _row(app, active.agent.credential.credential_id)
    with pytest.raises(AuthenticationUnavailableError):
        unloaded.authenticate(active.credential)
    assert _row(app, active.agent.credential.credential_id) == before
    result = unloaded.authenticate(revoked.credential)
    assert isinstance(result, AgentAuthenticationRejected)
    assert result.reason is AuthFailureReason.SECRET_UNVERIFIABLE
    assert result.tenant_id is None


# ---- rotation details and lost-secret recovery (F-29) --------------------------------------


def test_revoke_after_rotation_keeps_the_rotated_rows_revocation(
    it: Ids, app: psycopg.Connection
) -> None:
    issued = _register(it)
    it.clock.current += timedelta(seconds=2)
    rotated = it.rotate(
        it.a, issued.agent.agent_id, replaces_credential_id=issued.agent.credential.credential_id
    )
    rotated_at = it.clock.current
    it.clock.current += timedelta(seconds=2)
    it.revoke(it.a, issued.agent.agent_id)
    old = _row(app, issued.agent.credential.credential_id)
    new = _row(app, rotated.agent.credential.credential_id)
    assert (old["revocation_reason"], old["revoked_at"]) == ("ROTATED", rotated_at)
    assert (new["revocation_reason"], new["revoked_at"]) == ("AGENT_REVOKED", it.clock.current)


def test_a_lost_rotation_response_is_recovered_by_rotating_the_current_credential(
    it: Ids,
) -> None:
    issued = _register(it)
    agent_id = issued.agent.agent_id
    lost = it.rotate(it.a, agent_id, replaces_credential_id=issued.agent.credential.credential_id)
    with pytest.raises(CredentialRotationConflictError):  # the client retries blindly
        it.rotate(it.a, agent_id, replaces_credential_id=issued.agent.credential.credential_id)
    current_id = it.get(it.a.tenant_id, agent_id).credential.credential_id
    assert current_id == lost.agent.credential.credential_id
    recovered = it.rotate(it.a, agent_id, replaces_credential_id=current_id)
    assert isinstance(it.authenticate(recovered.credential), AgentPrincipal)
    for stale in (issued, lost):
        result = it.authenticate(stale.credential)
        assert isinstance(result, AgentAuthenticationRejected)
        assert result.reason is AuthFailureReason.CREDENTIAL_ROTATED
