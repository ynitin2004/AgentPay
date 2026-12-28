"""The outbox publisher's own store, as ``agentpay_app`` (task M6-03; ADR-141; DATA_MODEL §20.6).

Implements ``agentpay.application.publish_outbox.OutboxStore``: P1 (claim with a lease), P3/P4
(mark published, schedule retries) and the backlog read. Kept apart from the Unit of Work's
``OutboxEventRepository`` (M6-02c), which only *writes* events inside business transactions:
this store reads and updates rows across tenants by design (§20.1, DM-27) and is used by the
publisher process alone.

Each method is one short transaction with ``lock_timeout = 2s`` (§20.1); the connection is
returned to the pool before the method returns, so none is held while the publisher produces.
Every database error becomes ``OutboxStoreUnavailable`` carrying the error's class name only
(a driver message can quote row values).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from typing import Final

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from agentpay.application.publish_outbox import (
    Backlog,
    ClaimedEvent,
    OutboxStoreUnavailable,
    RetrySchedule,
    SettleResult,
)

LOCK_TIMEOUT: Final = "2s"
"""§20.1: ``SET LOCAL lock_timeout = '2s'`` in every M6 transaction."""

_CLAIM: Final = sa.text(
    """
    UPDATE agentpay.outbox_events o
       SET attempt_count = o.attempt_count + 1,
           next_attempt_at = :now + make_interval(secs => CAST(:lease AS double precision))
     WHERE o.event_id IN (SELECT event_id FROM agentpay.outbox_events
                           WHERE published_at IS NULL AND next_attempt_at <= :now
                           ORDER BY next_attempt_at, event_id
                           LIMIT :limit
                           FOR UPDATE SKIP LOCKED)
    RETURNING o.event_id, o.tenant_id, o.aggregate_type, o.aggregate_id, o.event_type,
              o.schema_version, o.topic, o.correlation_id, o.trace_context, o.payload,
              o.created_at, o.attempt_count
    """
)

# P3: not fenced on attempt_count (an ack from any claim proves a copy is on the broker).
_MARK_PUBLISHED: Final = sa.text(
    """
    UPDATE agentpay.outbox_events
       SET published_at = GREATEST(created_at, :now), last_error_code = NULL
     WHERE event_id = ANY(CAST(:acked AS uuid[])) AND published_at IS NULL
    RETURNING event_id
    """
)

# P4: fenced on the attempt_count this claim set, so a stalled publisher's late retry cannot
# move a row another publisher re-claimed after the lease (F-100).
_SCHEDULE_RETRY: Final = sa.text(
    """
    UPDATE agentpay.outbox_events o
       SET next_attempt_at = :now + make_interval(secs => f.delay), last_error_code = f.code
      FROM unnest(CAST(:ids AS uuid[]), CAST(:counts AS integer[]),
                  CAST(:delays AS double precision[]), CAST(:codes AS text[]))
           AS f(event_id, attempt_count, delay, code)
     WHERE o.event_id = f.event_id AND o.attempt_count = f.attempt_count
       AND o.published_at IS NULL
    RETURNING o.event_id
    """
)

# Index-only over outbox_events_unpublished_idx (created_at is INCLUDEd).
_BACKLOG: Final = sa.text(
    "SELECT count(*), min(created_at) FROM agentpay.outbox_events WHERE published_at IS NULL"
)


class SqlOutboxStore:
    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    @contextmanager
    def _transaction(self) -> Iterator[sa.Connection]:
        try:
            with self._engine.begin() as connection:
                # set_config(..., true) is SET LOCAL: it ends with this transaction.
                connection.execute(
                    sa.text("SELECT set_config('lock_timeout', :value, true)"),
                    {"value": LOCK_TIMEOUT},
                )
                yield connection
        except (DBAPIError, PoolTimeoutError) as error:
            raise OutboxStoreUnavailable(type(error).__name__) from error

    def claim_due(self, *, now: datetime, lease_seconds: int, limit: int) -> Sequence[ClaimedEvent]:
        with self._transaction() as connection:
            rows = connection.execute(
                _CLAIM, {"now": now, "lease": lease_seconds, "limit": limit}
            ).all()
        return [
            ClaimedEvent(
                event_id=row.event_id,
                tenant_id=row.tenant_id,
                aggregate_type=row.aggregate_type,
                aggregate_id=row.aggregate_id,
                event_type=row.event_type,
                schema_version=row.schema_version,
                topic=row.topic,
                correlation_id=row.correlation_id,
                trace_context=row.trace_context,
                payload=row.payload,
                created_at=row.created_at,
                attempt_count=row.attempt_count,
            )
            for row in rows
        ]

    def settle(
        self, *, now: datetime, acked: Sequence[uuid.UUID], retries: Sequence[RetrySchedule]
    ) -> SettleResult:
        """P3 and P4 in one transaction; either statement is skipped when it has no rows."""
        published: frozenset[uuid.UUID] = frozenset()
        rescheduled: frozenset[uuid.UUID] = frozenset()
        if not acked and not retries:
            return SettleResult(published=published, rescheduled=rescheduled)
        with self._transaction() as connection:
            if acked:
                published = frozenset(
                    connection.execute(_MARK_PUBLISHED, {"now": now, "acked": list(acked)})
                    .scalars()
                    .all()
                )
            if retries:
                rescheduled = frozenset(
                    connection.execute(
                        _SCHEDULE_RETRY,
                        {
                            "now": now,
                            "ids": [retry.event_id for retry in retries],
                            "counts": [retry.attempt_count for retry in retries],
                            "delays": [float(retry.delay_seconds) for retry in retries],
                            "codes": [retry.error_code.value for retry in retries],
                        },
                    )
                    .scalars()
                    .all()
                )
        return SettleResult(published=published, rescheduled=rescheduled)

    def backlog(self) -> Backlog:
        with self._transaction() as connection:
            count, oldest = connection.execute(_BACKLOG).one()
        return Backlog(unpublished=int(count), oldest_created_at=oldest)
