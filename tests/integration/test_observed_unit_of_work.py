"""M6-07, ADR-M6-07-2: purchase-path counters count committed audit records only.

Against a real PostgreSQL: a committed transaction counts its records, a rolled-back one counts
nothing (the rows are gone and so are the increments), and the inserted rows are the same as
with the plain ``SqlUnitOfWork``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import psycopg
import pytest
import sqlalchemy as sa
from prometheus_client import CollectorRegistry

from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.observed_unit_of_work import (
    ObservedSqlUnitOfWork,
    business_metric_catalogue,
)
from agentpay.observability.metrics import BusinessMetrics, render_metrics

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def tenant_id(app: psycopg.Connection) -> uuid.UUID:
    tenant = uuid.uuid4()
    with app.transaction():
        app.execute(
            "INSERT INTO agentpay.tenants (id, name, status, created_at)"
            " VALUES (%s, %s, 'ACTIVE', %s)",
            (tenant, f"observed-{tenant.hex[:12]}", NOW),
        )
    return tenant


def _record(tenant_id: uuid.UUID, action: AuditAction) -> AuditRecord:
    return AuditRecord(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        created_at=NOW,
        actor=Actor.system(),
        action=action,
        resource_type=ResourceType.PURCHASE_REQUEST,
        resource_id=uuid.uuid4(),
        correlation_id="corr-observed",
        metadata={},
    )


def _count(registry: CollectorRegistry, line: str) -> bool:
    return line in render_metrics(registry)[0].decode()


def test_only_committed_records_are_counted(
    engine: sa.Engine, app: psycopg.Connection, tenant_id: uuid.UUID
) -> None:
    registry = CollectorRegistry()
    metrics = BusinessMetrics(registry, business_metric_catalogue())

    committed = _record(tenant_id, AuditAction.GRANT_ISSUED)
    with ObservedSqlUnitOfWork(engine, metrics) as uow:
        uow.audit_events.add(committed)
        uow.commit()

    rolled_back = _record(tenant_id, AuditAction.GRANT_ISSUED)
    with ObservedSqlUnitOfWork(engine, metrics) as uow:
        uow.audit_events.add(rolled_back)
        # leaving without commit() rolls back

    with pytest.raises(RuntimeError), ObservedSqlUnitOfWork(engine, metrics) as uow:
        uow.audit_events.add(_record(tenant_id, AuditAction.GRANT_ISSUED))
        raise RuntimeError("the use case failed before its commit")

    rows = app.execute(
        "SELECT id FROM agentpay.audit_events WHERE tenant_id = %s", (tenant_id,)
    ).fetchall()
    assert [row[0] for row in rows] == [committed.id]
    assert _count(registry, 'agentpay_grant_transitions_total{transition="issued"} 1.0')
    assert _count(registry, 'agentpay_audit_events_total{action="grant.issued"} 1.0')
