"""Idempotency retention: delete records whose 24 h window has passed (DATA_MODEL §16.11).

Correctness never depends on this job: the create path treats an expired record as absent
whether or not it has been deleted (API_SPEC §5.2). The purge only keeps the table small.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from agentpay.application.ports import Clock

IDEMPOTENCY_PURGE_BATCH_SIZE = 500
"""Rows per batch transaction. A contract value (DATA_MODEL §16.13), not deployment tuning."""


class ExpiredIdempotencyRecords(Protocol):
    def delete_expired_batch(self, now: datetime, limit: int) -> int:
        """Delete at most ``limit`` records with ``expires_at <= now`` in one short transaction,
        in primary-key order, skipping rows another transaction holds (ADR-050, ADR-087).
        Returns the number deleted."""
        ...


@dataclass(frozen=True)
class PurgeResult:
    deleted: int
    batches: int
    stopped_early: bool


def purge_idempotency_records(
    records: ExpiredIdempotencyRecords,
    clock: Clock,
    *,
    batch_size: int = IDEMPOTENCY_PURGE_BATCH_SIZE,
    should_stop: Callable[[], bool] = lambda: False,
) -> PurgeResult:
    """Delete expired records batch by batch until a batch comes back short.

    ``now`` is read once per pass, so a pass always ends even while new records keep expiring;
    those are left for the next pass. ``should_stop`` is checked between batches so a shutdown
    never waits for more than one batch.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    now = clock.now()
    deleted = 0
    batches = 0
    while True:
        if should_stop():
            return PurgeResult(deleted=deleted, batches=batches, stopped_early=True)
        count = records.delete_expired_batch(now, batch_size)
        deleted += count
        batches += 1
        if count < batch_size:
            return PurgeResult(deleted=deleted, batches=batches, stopped_early=False)
