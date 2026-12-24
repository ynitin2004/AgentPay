"""Delivery-record retention: published outbox rows and old inbox rows (task M6-03; ADR-140;
DATA_MODEL §20.10).

Run by the janitor as ``agentpay_app``. Each batch is its own short transaction (ADR-087
pattern) of at most 500 rows, taken with ``SKIP LOCKED``. The outbox purge only ever selects
``published_at IS NOT NULL`` (OB-2; the database trigger refuses the delete of an unpublished
row anyway), so an event that was never delivered is kept however old it is. A pass that dies
loses only its uncommitted batch; the next pass continues.

Correctness never depends on this job: it only keeps two bookkeeping tables small. Inbox rows
are kept longer than published outbox rows and than broker retention, so a redelivery always
meets its inbox row (ADR-140, ADR-142 (4)).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Protocol

from agentpay.application.ports import Clock

DELIVERY_PURGE_BATCH_SIZE: Final = 500
"""Rows per batch transaction (§20.10; a code constant, not a setting)."""


class DeliveryRecordRetention(Protocol):
    """``infrastructure/db/delivery_retention.py``: the two §20.10 statements."""

    def delete_published_events_batch(self, *, now: datetime, days: int, limit: int) -> int:
        """Delete at most ``limit`` outbox rows published at or before ``now - days``, in
        primary-key order, skipping locked rows, in one transaction. Returns the count."""
        ...

    def delete_processed_inbox_batch(self, *, now: datetime, days: int, limit: int) -> int:
        """Delete at most ``limit`` inbox rows processed at or before ``now - days``, the same
        way. Returns the count."""
        ...


@dataclass(frozen=True, slots=True)
class DeliveryPurgeResult:
    outbox_deleted: int
    inbox_deleted: int
    batches: int
    stopped_early: bool


def purge_delivery_records(
    store: DeliveryRecordRetention,
    clock: Clock,
    *,
    outbox_retention_days: int,
    inbox_retention_days: int,
    batch_size: int = DELIVERY_PURGE_BATCH_SIZE,
    should_stop: Callable[[], bool] = lambda: False,
) -> DeliveryPurgeResult:
    """Purge the outbox, then the inbox, each batch by batch until a batch comes back short.

    ``now`` is read once per pass so a pass always ends. ``should_stop`` is checked before each
    batch so a shutdown never waits for more than one.
    """
    for name, days in (
        ("outbox_retention_days", outbox_retention_days),
        ("inbox_retention_days", inbox_retention_days),
    ):
        if type(days) is not int or days < 1:
            raise ValueError(f"{name} must be a positive integer")
    if type(batch_size) is not int or batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    now = clock.now()
    deleted = {"outbox": 0, "inbox": 0}
    batches = 0
    jobs: tuple[tuple[str, Callable[..., int], int], ...] = (
        ("outbox", store.delete_published_events_batch, outbox_retention_days),
        ("inbox", store.delete_processed_inbox_batch, inbox_retention_days),
    )
    for table, delete_batch, days in jobs:
        while True:
            if should_stop():
                return DeliveryPurgeResult(
                    outbox_deleted=deleted["outbox"],
                    inbox_deleted=deleted["inbox"],
                    batches=batches,
                    stopped_early=True,
                )
            count = delete_batch(now=now, days=days, limit=batch_size)
            deleted[table] += count
            batches += 1
            if count < batch_size:
                break
    return DeliveryPurgeResult(
        outbox_deleted=deleted["outbox"],
        inbox_deleted=deleted["inbox"],
        batches=batches,
        stopped_early=False,
    )
