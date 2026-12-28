"""Shared fixtures for the outbox publisher and retention tests (task M6-03).

The publisher and the purge read and write ``outbox_events`` across tenants by design (§20.1),
so every module that runs them gets a **database of its own** (bootstrapped, migrated to head,
dropped afterwards): rows other modules leave in the session database are never claimed,
published or deleted by these tests, and counts here are exact. Rows are inserted directly as
``agentpay_app`` (it holds ``INSERT``; §20.10), born unpublished as the trigger requires, with
payloads built by the ``agentpay.events`` builders so the publisher can encode them.
"""

from __future__ import annotations

import contextlib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import sqlalchemy as sa
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.payloads import EventDraft
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import PostgresInstance


@dataclass(frozen=True)
class OutboxDatabase:
    postgres: PostgresInstance
    name: str

    def app(self) -> psycopg.Connection:
        return self.postgres.connect(APP_ROLE, self.postgres.app_password, self.name)

    def migrator(self) -> psycopg.Connection:
        return self.postgres.connect(MIGRATION_ROLE, self.postgres.migration_password, self.name)

    def superuser(self) -> psycopg.Connection:
        return self.postgres.connect_superuser(self.name)

    def engine(self) -> sa.Engine:
        return create_app_engine(self.postgres.settings({"postgres_db": self.name}))


@contextlib.contextmanager
def own_database(postgres: PostgresInstance, prefix: str) -> Iterator[OutboxDatabase]:
    name = f"agentpay_{prefix}_{uuid.uuid4().hex[:12]}"
    with postgres.connect_superuser() as superuser:
        superuser.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        exit_code, output = postgres.run_bootstrap(database=name)
        assert exit_code == 0, f"bootstrap-roles.sh exited {exit_code}:\n{output}"
        migrated = postgres.alembic("upgrade", "head", database=name)
        assert migrated.returncode == 0, migrated.stdout + migrated.stderr
        yield OutboxDatabase(postgres, name)
    finally:
        with postgres.connect_superuser() as superuser:
            superuser.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


class MovableClock:
    def __init__(self, now: datetime | None = None) -> None:
        self.current = now or datetime.now(UTC).replace(microsecond=0)

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += timedelta(seconds=seconds)


class UpperBound:
    """A random source that always returns the ceiling, so every backoff delay is exact."""

    def uniform(self, a: float, b: float) -> float:
        return b


def add_tenant(conn: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    conn.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"outbox-{tenant_id.hex[:16]}"),
    )
    return tenant_id


def execution_requested(
    tenant_id: uuid.UUID, purchase_request_id: uuid.UUID | None = None
) -> EventDraft:
    return payloads.execution_requested(
        tenant_id=tenant_id,
        purchase_request_id=purchase_request_id or uuid.uuid4(),
        agent_id=uuid.uuid4(),
        execution_id=uuid.uuid4(),
        grant_id=uuid.uuid4(),
        merchant_id="merchant-demo",
        amount=PurchaseAmount(6_499_900, "INR"),
    )


def policy_version_created(tenant_id: uuid.UUID) -> EventDraft:
    return payloads.policy_version_created(
        tenant_id=tenant_id,
        agent_id=uuid.uuid4(),
        policy_id=uuid.uuid4(),
        policy_version_id=uuid.uuid4(),
        version=1,
        effective_at=datetime(2026, 12, 24, tzinfo=UTC),
    )


def add_event(
    conn: psycopg.Connection,
    draft: EventDraft,
    *,
    created_at: datetime,
    trace_context: str | None = None,
    correlation_id: str = "corr-outbox-test",
) -> uuid.UUID:
    """One ``outbox_events`` row as ``record_event`` writes it (§20.5): unclaimed, due at
    ``created_at``."""
    event_id = uuid.uuid4()
    conn.execute(
        "INSERT INTO agentpay.outbox_events (event_id, tenant_id, aggregate_type, aggregate_id,"
        " event_type, schema_version, topic, correlation_id, trace_context, payload, created_at,"
        " next_attempt_at, attempt_count, last_error_code, published_at)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0, NULL, NULL)",
        (
            event_id,
            draft.tenant_id,
            draft.aggregate_type.value,
            draft.aggregate_id,
            draft.event_type.value,
            draft.schema_version,
            draft.topic.value,
            correlation_id,
            trace_context,
            Jsonb(dict(draft.payload)),
            created_at,
            created_at,
        ),
    )
    return event_id


def event_row(conn: psycopg.Connection, event_id: uuid.UUID) -> dict[str, Any]:
    cursor = conn.execute(
        "SELECT attempt_count, next_attempt_at, last_error_code, published_at, created_at"
        " FROM agentpay.outbox_events WHERE event_id = %s",
        (event_id,),
    )
    row = cursor.fetchone()
    assert row is not None, "the outbox row is gone"
    columns = [column.name for column in cursor.description or ()]
    return dict(zip(columns, row, strict=True))
