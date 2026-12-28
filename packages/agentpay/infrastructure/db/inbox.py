"""The consumer transaction as ``agentpay_app``: inbox insert plus the handler's effect
(ADR-142; DATA_MODEL §20.7, §20.10, §20.12).

Implements ``agentpay.application.consume_event.InboxStore``. Kept apart from the request-path
unit of work: a consumer owns one connection and one transaction per attempt. The inbox row is
the first row the transaction writes (lock position 5a); a handler takes its own locks after it
through ``SqlInboxTransaction.connection``. ``consumer_inbox`` is platform-level (no
``tenant_id``), read and written only by worker processes (§20.1).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert

from agentpay.application.consume_event import LOCK_TIMEOUT_MILLISECONDS
from agentpay.events.catalogue import EventType
from agentpay.infrastructure.db.tables import consumer_inbox

_SET_LOCK_TIMEOUT = sa.text(f"SET LOCAL lock_timeout = '{int(LOCK_TIMEOUT_MILLISECONDS)}ms'")


class SqlInboxTransaction:
    """Implements ``agentpay.application.consume_event.InboxTransaction``."""

    def __init__(self, connection: sa.Connection) -> None:
        self.connection = connection
        """The open transaction's connection, for the handler's effect. Never used after the
        ``SqlInboxStore.transaction`` block ends."""

    def insert_inbox_row(
        self, *, consumer_name: str, event_id: UUID, event_type: EventType, processed_at: datetime
    ) -> bool:
        statement = (
            insert(consumer_inbox)
            .values(
                consumer_name=consumer_name,
                event_id=event_id,
                event_type=event_type.value,
                processed_at=processed_at,
            )
            .on_conflict_do_nothing(constraint="consumer_inbox_pkey")
            .returning(consumer_inbox.c.event_id)
        )
        return self.connection.execute(statement).first() is not None


class SqlInboxStore:
    """Implements ``agentpay.application.consume_event.InboxStore[SqlInboxTransaction]``."""

    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    @contextmanager
    def transaction(self) -> Iterator[SqlInboxTransaction]:
        # engine.begin(): COMMIT when the block exits normally, ROLLBACK when it raises, and the
        # connection goes back to the pool either way before the caller makes any broker call.
        with self._engine.begin() as connection:
            connection.execute(_SET_LOCK_TIMEOUT)
            yield SqlInboxTransaction(connection)
