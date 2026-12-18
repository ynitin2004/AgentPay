"""Batch deletion of expired idempotency records as ``agentpay_app`` (DATA_MODEL §16.11).

Implements ``agentpay.application.purge_idempotency_records.ExpiredIdempotencyRecords``. Kept
apart from the request-path repositories: the janitor owns its connection and transaction per
batch and never shares a unit of work with a use case.
"""

from __future__ import annotations

from datetime import datetime

import sqlalchemy as sa

from agentpay.infrastructure.db.tables import idempotency_records


class SqlExpiredIdempotencyRecords:
    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    def delete_expired_batch(self, now: datetime, limit: int) -> int:
        # SKIP LOCKED steps over a record a create transaction is taking over (§16.8 step 3a)
        # or another janitor holds, so neither waits; primary-key order is ADR-050's rule.
        expired = (
            sa.select(idempotency_records.c.id)
            .where(idempotency_records.c.expires_at <= now)
            .order_by(idempotency_records.c.id)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        statement = sa.delete(idempotency_records).where(
            idempotency_records.c.id.in_(expired.scalar_subquery())
        )
        with self._engine.begin() as connection:
            return connection.execute(statement).rowcount
