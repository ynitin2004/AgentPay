"""Batch deletion of delivery records as ``agentpay_app`` (task M6-03; ADR-140; DATA_MODEL §20.10).

Implements ``agentpay.application.purge_delivery_records.DeliveryRecordRetention`` with the two
§20.10 statements. Each batch is its own transaction with ``lock_timeout = 2s`` (§20.1).
In the outbox statement ``SKIP LOCKED`` steps over a row the publisher or another janitor
holds; the inbox statement takes no row lock (ADR-159). The outbox statement
selects only published rows; the ``outbox_events_forbid_rewrite`` trigger refuses the delete of
an unpublished one regardless (OB-2).
"""

from __future__ import annotations

from datetime import datetime
from typing import Final

import sqlalchemy as sa

LOCK_TIMEOUT: Final = "2s"

_DELETE_PUBLISHED_EVENTS: Final = sa.text(
    """
    DELETE FROM agentpay.outbox_events WHERE event_id IN (
      SELECT event_id FROM agentpay.outbox_events
       WHERE published_at IS NOT NULL
         AND published_at <= :now - make_interval(days => CAST(:days AS integer))
       ORDER BY event_id LIMIT :limit FOR UPDATE SKIP LOCKED)
    """
)

# ADR-159: no row-locking clause. PostgreSQL requires UPDATE privilege for FOR UPDATE, which
# agentpay_app does not hold on consumer_inbox (§20.10), and nothing ever updates an inbox row,
# so there is nothing to skip: two purges deleting the same row is harmless (the second waits
# for the first, then deletes nothing). Primary-key order: no index on processed_at.
_DELETE_PROCESSED_INBOX: Final = sa.text(
    """
    DELETE FROM agentpay.consumer_inbox WHERE (consumer_name, event_id) IN (
      SELECT consumer_name, event_id FROM agentpay.consumer_inbox
       WHERE processed_at <= :now - make_interval(days => CAST(:days AS integer))
       ORDER BY consumer_name, event_id LIMIT :limit)
    """
)


class SqlDeliveryRecordRetention:
    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    def _delete_batch(self, statement: sa.TextClause, now: datetime, days: int, limit: int) -> int:
        with self._engine.begin() as connection:
            connection.execute(
                sa.text("SELECT set_config('lock_timeout', :value, true)"),
                {"value": LOCK_TIMEOUT},
            )
            return connection.execute(
                statement, {"now": now, "days": days, "limit": limit}
            ).rowcount

    def delete_published_events_batch(self, *, now: datetime, days: int, limit: int) -> int:
        return self._delete_batch(_DELETE_PUBLISHED_EVENTS, now, days, limit)

    def delete_processed_inbox_batch(self, *, now: datetime, days: int, limit: int) -> int:
        return self._delete_batch(_DELETE_PROCESSED_INBOX, now, days, limit)
