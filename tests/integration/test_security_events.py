"""``security_events`` writer against the migrated schema, as ``agentpay_app`` (M1-18).

DATA_MODEL §3.7, §11.2, ADR-058, ADR-063, ADR-064: a tenant-less authentication failure lands
in ``security_events`` (never ``audit_events``) with at most the parsed credential ID, the
counter goes up before the insert, the application role can only insert and read, and the
insert takes no lock on identity rows, so it cannot reverse the authentication transaction's
lock order.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from prometheus_client import CollectorRegistry
from psycopg import sql

from agentpay.application.authenticate_agent import AgentAuthenticationRejected, AuthenticateAgent
from agentpay.application.context import AdminContext
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.security_events import record_security_event
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.records import Actor, SecurityEventReason, SecurityEventRecord
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import format_agent_credential
from agentpay.identity.rejections import AuthFailureReason
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.observability.metrics import SECURITY_EVENTS_METRIC, SecurityEventMetrics

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

KEY = Secret(b"integration-pepper-security-events-not-secret")
# 43 base64url characters, distinctive so a search of the table cannot miss it.
PRESENTED_SECRET = "ZZsecretZZ" + "q" * 23 + "ZZsecretZZ"
REQUEST: dict[str, Any] = {
    "request_method": "GET",
    "request_path": "/v1/agents/me",
    "client_address": "203.0.113.7",
}


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def uow(engine: sa.Engine) -> UnitOfWorkFactory:
    return sql_unit_of_work_factory(engine)


@pytest.fixture
def metrics() -> tuple[SecurityEventMetrics, CollectorRegistry]:
    registry = CollectorRegistry()
    return SecurityEventMetrics(registry, [r.value for r in SecurityEventReason]), registry


def _count(registry: CollectorRegistry, reason: SecurityEventReason) -> float | None:
    return registry.get_sample_value(f"{SECURITY_EVENTS_METRIC}_total", {"reason": reason.value})


def _event(reason: SecurityEventReason, **columns: Any) -> SecurityEventRecord:
    return SecurityEventRecord(
        id=UuidV7Generator().new_id(),
        created_at=datetime.now(UTC),
        reason=reason,
        correlation_id=f"it-{uuid.uuid4().hex}",
        **columns,
    )


def _row(app: psycopg.Connection, event_id: uuid.UUID) -> dict[str, Any] | None:
    with app.cursor(row_factory=psycopg.rows.dict_row) as cursor:
        return cursor.execute(
            "SELECT * FROM agentpay.security_events WHERE id = %s", (event_id,)
        ).fetchone()


def _events_text(app: psycopg.Connection) -> str:
    """Every row of both event tables as text, so a search covers every column."""
    row = app.execute(
        "SELECT coalesce((SELECT string_agg(s::text, '|') FROM agentpay.security_events s), '')"
        " || coalesce((SELECT string_agg(a::text, '|') FROM agentpay.audit_events a), '')"
    ).fetchone()
    assert row is not None
    return str(row[0])


def _audit_count(app: psycopg.Connection, correlation_id: str) -> int:
    row = app.execute(
        "SELECT count(*) FROM agentpay.audit_events WHERE correlation_id = %s", (correlation_id,)
    ).fetchone()
    assert row is not None
    return int(row[0])


def _rejection(uow: UnitOfWorkFactory, presented: Secret) -> AgentAuthenticationRejected:
    result = AuthenticateAgent(uow, SystemClock(), PepperKeyring("k1", KEY, {}))(presented)
    assert isinstance(result, AgentAuthenticationRejected)
    return result


def _record_rejection(
    uow: UnitOfWorkFactory,
    counter: SecurityEventMetrics,
    rejection: AgentAuthenticationRejected,
) -> SecurityEventRecord:
    assert not rejection.reason.possession_proven
    event = _event(
        SecurityEventReason(rejection.reason.value),
        principal_type=ActorType.AGENT,
        credential_id=rejection.credential_id,
        **REQUEST,
    )
    with uow() as unit:
        record_security_event(unit, counter, event)
        unit.commit()
    return event


def test_unknown_credential_writes_a_row_with_no_secret_and_counts_it(
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """The M1-18 acceptance check."""
    counter, registry = metrics
    credential_id = uuid.uuid4()
    presented = format_agent_credential(credential_id, Secret(PRESENTED_SECRET))
    presented_text = presented.reveal()
    assert isinstance(presented_text, str)

    rejection = _rejection(uow, presented)
    assert rejection.reason is AuthFailureReason.UNKNOWN_CREDENTIAL
    event = _record_rejection(uow, counter, rejection)

    row = _row(app, event.id)
    assert row is not None
    assert row["reason"] == "unknown_credential"
    assert row["credential_id"] == credential_id
    assert row["principal_type"] == "agent"  # ADR-067
    assert row["human_issuer"] is None
    assert row["human_subject"] is None
    assert row["request_method"] == "GET"
    assert row["request_path"] == "/v1/agents/me"
    assert str(row["client_address"]) == "203.0.113.7"
    assert row["correlation_id"] == event.correlation_id
    assert _audit_count(app, event.correlation_id) == 0

    dump = _events_text(app)
    assert PRESENTED_SECRET not in dump
    assert presented_text not in dump
    assert "agp_" not in dump
    assert _count(registry, SecurityEventReason.UNKNOWN_CREDENTIAL) == 1.0


def test_secret_mismatch_on_a_real_credential_stores_only_its_id(
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """R5: the credential exists, but possession was not proven, so the event has no tenant
    and the tenant's audit gets nothing (ADR-059 (5))."""
    counter, registry = metrics
    credential_id = _register(uow, _create_tenant(app))
    presented = format_agent_credential(credential_id, Secret(PRESENTED_SECRET))

    rejection = _rejection(uow, presented)
    assert rejection.reason is AuthFailureReason.SECRET_MISMATCH
    assert rejection.tenant_id is None
    event = _record_rejection(uow, counter, rejection)

    row = _row(app, event.id)
    assert row is not None
    assert row["reason"] == "secret_mismatch"
    assert row["credential_id"] == credential_id
    assert set(row) == {
        "id",
        "created_at",
        "reason",
        "principal_type",
        "credential_id",
        "human_issuer",
        "human_subject",
        "request_method",
        "request_path",
        "client_address",
        "correlation_id",
    }
    assert _audit_count(app, event.correlation_id) == 0
    assert PRESENTED_SECRET not in _events_text(app)
    assert _count(registry, SecurityEventReason.SECRET_MISMATCH) == 1.0


def _create_tenant(app: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"tenant-{tenant_id}"),
    )
    return tenant_id


def _register(uow: UnitOfWorkFactory, tenant_id: uuid.UUID) -> uuid.UUID:
    """Register an agent; return its credential ID."""
    register = RegisterAgent(
        uow,
        SystemClock(),
        UuidV7Generator(),
        TokenSecretGenerator(),
        PepperKeyring("k1", KEY, {}),
    )
    issued = register(
        AdminContext(tenant_id, Actor.human(uuid.uuid4()), "it-security-events"),
        name=f"agent-{uuid.uuid4().hex[:8]}",
        scopes=["purchase:read"],
        credential_expires_in_days=90,
    )
    return issued.agent.credential.credential_id


def _columns_for(reason: SecurityEventReason) -> dict[str, Any]:
    """A valid value for every column DATA_MODEL §11.2 says ``reason`` fills."""
    if reason in (
        SecurityEventReason.PLATFORM_ADMIN_GRANTED,
        SecurityEventReason.PLATFORM_ADMIN_REVOKED,
    ):
        return {
            "principal_type": ActorType.HUMAN,
            "human_issuer": "https://issuer.example",
            "human_subject": "operator-seeded",
        }
    columns: dict[str, Any] = {
        "request_method": "POST",
        "request_path": "/v1/tenants",
        "client_address": "2001:db8::7",
    }
    # principal_type per reason (ADR-067); null only for R1 and R2.
    if reason is SecurityEventReason.MALFORMED_CREDENTIAL:
        columns["principal_type"] = ActorType.AGENT
    elif reason.value.startswith("jwt_"):
        columns["principal_type"] = ActorType.HUMAN
    elif reason in (
        SecurityEventReason.UNKNOWN_CREDENTIAL,
        SecurityEventReason.SECRET_MISMATCH,
        SecurityEventReason.SECRET_UNVERIFIABLE,
    ):
        columns["principal_type"] = ActorType.AGENT
        columns["credential_id"] = uuid.uuid4()
    elif reason in (
        SecurityEventReason.PRINCIPAL_TYPE_NOT_ALLOWED,
        SecurityEventReason.INSUFFICIENT_ROLE,
        SecurityEventReason.FORBIDDEN_FIELD,  # ADR-073
    ):
        columns["principal_type"] = ActorType.HUMAN
        columns.update(human_issuer="https://issuer.example", human_subject="no-tenant-user")
    return columns


@pytest.mark.parametrize("reason", list(SecurityEventReason))
def test_every_reason_round_trips_through_the_database_checks(
    reason: SecurityEventReason,
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """The per-reason column table and the record's value checks never produce a row the
    schema rejects (a rejected insert in the authentication transaction would be a 503)."""
    counter, registry = metrics
    event = _event(reason, **_columns_for(reason))
    with uow() as unit:
        record_security_event(unit, counter, event)
        unit.commit()
    row = _row(app, event.id)
    assert row is not None
    assert row["reason"] == reason.value
    assert row["created_at"] == event.created_at
    assert row["credential_id"] == event.credential_id
    assert row["principal_type"] == (
        None if event.principal_type is None else event.principal_type.value
    )
    assert row["human_issuer"] == event.human_issuer
    assert row["human_subject"] == event.human_subject
    assert row["request_method"] == event.request_method
    assert row["request_path"] == event.request_path
    assert (None if row["client_address"] is None else str(row["client_address"])) == (
        event.client_address
    )
    assert _count(registry, reason) == 1.0


def test_a_rolled_back_event_is_counted_but_not_stored(
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    counter, registry = metrics
    event = _event(SecurityEventReason.MISSING_AUTHORIZATION, **REQUEST)
    with uow() as unit:
        record_security_event(unit, counter, event)
    assert _row(app, event.id) is None
    assert _count(registry, SecurityEventReason.MISSING_AUTHORIZATION) == 1.0


def test_the_application_role_cannot_change_or_remove_a_written_event(
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    counter, _ = metrics
    event = _event(SecurityEventReason.MALFORMED_AUTHORIZATION, **REQUEST)
    with uow() as unit:
        record_security_event(unit, counter, event)
        unit.commit()
    row = app.execute("SELECT current_user").fetchone()
    assert row is not None
    assert row[0] == "agentpay_app"
    for statement in (
        "UPDATE agentpay.security_events SET reason = 'missing_authorization' WHERE id = %s",
        "DELETE FROM agentpay.security_events WHERE id = %s",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute(statement, (event.id,))
    assert _row(app, event.id) is not None


def test_the_writer_connects_as_the_application_role(engine: sa.Engine) -> None:
    with engine.connect() as connection:
        assert connection.execute(sa.text("SELECT current_user")).scalar_one() == "agentpay_app"


def test_the_insert_takes_no_lock_on_identity_rows(
    postgres: PostgresInstance,
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    metrics: tuple[SecurityEventMetrics, CollectorRegistry],
) -> None:
    """ADR-063 lock order is agents -> agent_credentials. A rotation holds both rows
    ``FOR UPDATE``; a security event naming that credential must still insert at once, because
    ``security_events`` has no foreign key that would take ``FOR KEY SHARE`` on either row."""
    counter, _ = metrics
    credential_id = _register(uow, _create_tenant(app))
    event = _event(
        SecurityEventReason.SECRET_MISMATCH,
        principal_type=ActorType.AGENT,
        credential_id=credential_id,
        **REQUEST,
    )

    def insert() -> None:
        with uow() as unit:
            record_security_event(unit, counter, event)
            unit.commit()

    blocked, outcome = _run_while_identity_rows_locked(postgres, credential_id, insert)
    assert not blocked, "the security-event insert waited on a locked agent or credential row"
    assert outcome == [None]
    assert _row(app, event.id) is not None


def test_control_the_probe_detects_an_insert_that_references_the_credential(
    postgres: PostgresInstance,
    uow: UnitOfWorkFactory,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
) -> None:
    """Shows the probe above can fail: an insert whose foreign key points at the locked
    credential row does wait. If ``security_events`` ever gained such a key, the test above
    would fail the same way."""
    credential_id = _register(uow, _create_tenant(app))
    probe = sql.Identifier("agentpay", f"probe_fk_{uuid.uuid4().hex[:12]}")
    migrator.execute(
        sql.SQL(
            "CREATE TABLE {} (id uuid PRIMARY KEY,"
            " credential_id uuid NOT NULL REFERENCES agentpay.agent_credentials (id))"
        ).format(probe)
    )
    try:

        def insert() -> None:
            with postgres.connect_app() as connection:
                connection.execute(
                    sql.SQL("INSERT INTO {} (id, credential_id) VALUES (%s, %s)").format(probe),
                    (uuid.uuid4(), credential_id),
                )

        blocked, outcome = _run_while_identity_rows_locked(postgres, credential_id, insert)
        assert blocked, "the probe did not detect a foreign-key wait on the locked credential"
        assert outcome == [None]
    finally:
        migrator.execute(sql.SQL("DROP TABLE IF EXISTS {}").format(probe))


LOCK_WAIT_SECONDS = 3.0


def _run_while_identity_rows_locked(
    postgres: PostgresInstance, credential_id: uuid.UUID, work: Callable[[], None]
) -> tuple[bool, list[BaseException | None]]:
    """Hold the agent and credential rows ``FOR UPDATE`` (as rotation does, ADR-063) while
    ``work`` runs in another thread. Returns whether ``work`` was still waiting after
    ``LOCK_WAIT_SECONDS``, and its outcome once the locks are released."""
    outcome: list[BaseException | None] = []

    def run() -> None:
        try:
            work()
            outcome.append(None)
        except BaseException as exc:  # reported to the caller
            outcome.append(exc)

    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "SELECT a.id FROM agentpay.agents a"
            " JOIN agentpay.agent_credentials c ON c.tenant_id = a.tenant_id AND c.agent_id = a.id"
            " WHERE c.id = %s FOR UPDATE OF a, c",
            (credential_id,),
        )
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(timeout=LOCK_WAIT_SECONDS)
        blocked = worker.is_alive()
        holder.rollback()
    worker.join(timeout=30)
    assert not worker.is_alive()
    return blocked, outcome
