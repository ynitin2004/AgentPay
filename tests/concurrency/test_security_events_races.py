"""Security-event writes racing identity changes, against real PostgreSQL (M1-18, ADR-063).

The authentication transaction (DATA_MODEL §9.6) reads the credential without a lock and then,
for R4/R5/``secret_unverifiable``, inserts a ``security_events`` row. M1-05 will put both in one
transaction; these tests already do, through the real SQL Unit of Work, while rotations and
revocations hold the agent and credential rows ``FOR UPDATE``. The insert must never wait on
those rows (no foreign key) and never deadlock with them.

Afterwards the database is queried: every event is stored exactly once, the counter equals the
number of rows by reason, and the identity reconciliation (``RECONCILIATION_SQL``,
docs/TESTING.md §5) over the tenants created is clean.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from prometheus_client import CollectorRegistry

from agentpay.application.errors import AgentRevokedError, CredentialRotationConflictError
from agentpay.application.security_events import record_security_event
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.views import IssuedCredential
from agentpay.audit.records import SecurityEventReason, SecurityEventRecord
from agentpay.domain.principals import ActorType
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.observability.metrics import SECURITY_EVENTS_METRIC, SecurityEventMetrics
from tests.concurrency.test_credentials_races import (
    JOIN_SECONDS,
    Harness,
    _register,
    _run,
    engine,
    h,
)

__all__ = ["engine", "h"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

HTTP: dict[str, Any] = {
    "request_method": "GET",
    "request_path": "/v1/agents/me",
    "client_address": "2001:db8::9",
}


def _metrics() -> tuple[SecurityEventMetrics, CollectorRegistry]:
    registry = CollectorRegistry()
    return SecurityEventMetrics(registry, [r.value for r in SecurityEventReason]), registry


def _counted(registry: CollectorRegistry, reason: SecurityEventReason) -> float:
    value = registry.get_sample_value(f"{SECURITY_EVENTS_METRIC}_total", {"reason": reason.value})
    assert value is not None
    return value


def _rejection_in_one_transaction(
    uow: UnitOfWorkFactory,
    counter: SecurityEventMetrics,
    reason: SecurityEventReason,
    credential_id: uuid.UUID,
    correlation_id: str,
) -> Callable[[], None]:
    """The §9.6 shape: unlocked read of the credential, then the event insert, one commit."""

    def run() -> None:
        with uow() as unit:
            unit.credentials.find_for_authentication(credential_id)
            record_security_event(
                unit,
                counter,
                SecurityEventRecord(
                    id=UuidV7Generator().new_id(),
                    created_at=datetime.now(UTC),
                    reason=reason,
                    correlation_id=correlation_id,
                    # ADR-067: R4/R5 are about an agp_ value.
                    principal_type=ActorType.AGENT,
                    credential_id=credential_id,
                    **HTTP,
                ),
            )
            unit.commit()

    return run


def _rows_by_reason(h: Harness, prefix: str) -> Counter[str]:
    rows = h.rows(
        "SELECT reason, count(*) FROM agentpay.security_events"
        " WHERE correlation_id LIKE %s GROUP BY reason",
        prefix + "%",
    )
    return Counter({reason: int(count) for reason, count in rows})


def _lock_waiters(h: Harness) -> int:
    (row,) = h.rows(
        "SELECT count(*) FROM pg_stat_activity WHERE usename = 'agentpay_app'"
        " AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()"
    )
    return int(row[0])


def test_thirty_two_event_writers_never_wait_on_locked_identity_rows(h: Harness) -> None:
    """A holder keeps four agents and their credentials ``FOR UPDATE`` (rotation's locks).
    32 read-then-insert transactions naming those credentials all commit while the locks are
    held; none is ever seen queued on a lock."""
    ctx = h.tenant()
    issued = [_register(h, ctx) for _ in range(4)]
    credential_ids = [i.agent.credential.credential_id for i in issued]
    uow = sql_unit_of_work_factory(h.engine)
    counter, registry = _metrics()
    prefix = f"qa-sr-{uuid.uuid4().hex[:12]}-"
    calls: list[Callable[[], object]] = [
        _rejection_in_one_transaction(
            uow,
            counter,
            SecurityEventReason.SECRET_MISMATCH
            if n % 2
            else SecurityEventReason.UNKNOWN_CREDENTIAL,
            credential_ids[n % 4],
            f"{prefix}{n}",
        )
        for n in range(32)
    ]
    with h.postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "SELECT 1 FROM agentpay.agents a JOIN agentpay.agent_credentials c"
            " ON c.tenant_id = a.tenant_id AND c.agent_id = a.id"
            " WHERE c.id = ANY(%s) FOR UPDATE OF a, c",
            (credential_ids,),
        )
        outcome: list[list[object]] = []
        runner = threading.Thread(target=lambda: outcome.append(_run(calls)))
        runner.start()
        waiters_seen = 0
        deadline = time.monotonic() + JOIN_SECONDS
        while runner.is_alive() and time.monotonic() < deadline:
            waiters_seen = max(waiters_seen, _lock_waiters(h))
            runner.join(timeout=0.02)
        finished_under_lock = not runner.is_alive()
        holder.rollback()
        runner.join(timeout=JOIN_SECONDS)
    assert finished_under_lock, "event writers were still running while identity rows were locked"
    assert waiters_seen == 0
    (results,) = outcome
    assert results == [None] * 32
    assert _rows_by_reason(h, prefix) == Counter({"secret_mismatch": 16, "unknown_credential": 16})
    assert _counted(registry, SecurityEventReason.SECRET_MISMATCH) == 16.0
    assert _counted(registry, SecurityEventReason.UNKNOWN_CREDENTIAL) == 16.0


def test_free_running_event_writers_rotations_and_revocations(h: Harness) -> None:
    """32 contenders on 4 agents: 24 event writers (read + insert in one transaction), 4
    rotations, 4 revocations, released together. No deadlock or error besides the expected
    rotation outcomes; every event stored once and counted once; identity reconciliation clean
    (checked by the ``h`` fixture)."""
    ctx = h.tenant()
    issued: list[IssuedCredential] = [_register(h, ctx) for _ in range(4)]
    _, rotate, _, revoke, _ = h.use_cases()
    uow = sql_unit_of_work_factory(h.engine)
    counter, registry = _metrics()
    prefix = f"qa-sf-{uuid.uuid4().hex[:12]}-"
    reasons = (
        SecurityEventReason.UNKNOWN_CREDENTIAL,
        SecurityEventReason.SECRET_MISMATCH,
        SecurityEventReason.SECRET_UNVERIFIABLE,
    )
    calls: list[Callable[[], object]] = [
        _rejection_in_one_transaction(
            uow,
            counter,
            reasons[n % 3],
            issued[n % 4].agent.credential.credential_id,
            f"{prefix}{n}",
        )
        for n in range(24)
    ]
    for item in issued:
        agent_id = item.agent.agent_id
        current = item.agent.credential.credential_id
        calls.append(lambda a=agent_id, c=current: rotate(ctx, a, replaces_credential_id=c))
        calls.append(lambda a=agent_id: revoke(ctx, a))
    results = _run(calls)

    unexpected = [
        r
        for r in results[24:]
        if isinstance(r, Exception)
        and not isinstance(r, AgentRevokedError | CredentialRotationConflictError)
    ]
    assert unexpected == []
    assert results[:24] == [None] * 24
    assert _rows_by_reason(h, prefix) == Counter({r.value: 8 for r in reasons})
    for reason in reasons:
        assert _counted(registry, reason) == 8.0
    for item in issued:
        (status,) = h.rows("SELECT status FROM agentpay.agents WHERE id = %s", item.agent.agent_id)
        assert status == ("REVOKED",)
