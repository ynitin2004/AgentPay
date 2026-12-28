"""The ``webhook-sender``'s database access, as ``agentpay_app`` (DATA_MODEL §22.7, §22.4, §22.9;
ADR-182, ADR-186).

- ``SqlWebhookFanoutStore`` / ``SqlWebhookFanoutTransaction``: the ``webhook-fanout`` consumer's
  transaction (F): the inbox insert of ``SqlInboxStore``, then the tenant's subscribed ``ACTIVE``
  endpoints ``FOR SHARE``, then one ``ON CONFLICT DO NOTHING`` delivery insert per endpoint.
- ``SqlWebhookDeliveryStore``: S1 (expired-final-lease sweep, ``SKIP LOCKED`` claim, endpoint
  read without lock) and S3 (one fenced update per attempt, with the ``CANCELLED`` record form),
  plus the backlog gauges' read. Each call is one short transaction with ``lock_timeout`` 2 s; no
  connection is held between calls, so none is held while the worker sends (S2).

Lock order (§22.9): inbox → endpoints ``FOR SHARE`` → fresh delivery rows (F); deliveries ``SKIP
LOCKED`` with endpoints read unlocked (S1); one delivery row (S3).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert

from agentpay.application.deliver_webhooks import (
    LOCK_TIMEOUT_MILLISECONDS,
    AttemptRecord,
    ClaimBatch,
    ClaimedDelivery,
    EndpointSnapshot,
    RecordResult,
    SealedSigningSecret,
)
from agentpay.events.catalogue import EventType
from agentpay.events.webhook_delivery import MAX_ATTEMPTS, DeliveryStatus, EndpointStatus
from agentpay.infrastructure.db.inbox import SqlInboxStore, SqlInboxTransaction
from agentpay.infrastructure.db.tables import webhook_deliveries, webhook_endpoints

_SET_LOCK_TIMEOUT = sa.text(f"SET LOCAL lock_timeout = '{int(LOCK_TIMEOUT_MILLISECONDS)}ms'")

# §22.7 F step 2. FOR SHARE serialises with the disable's FOR UPDATE (WH-8); the app role holds
# column UPDATE on webhook_endpoints, which FOR SHARE requires.
_LOCK_SUBSCRIBED = sa.text(
    """
SELECT id FROM agentpay.webhook_endpoints
 WHERE tenant_id = :tenant_id AND status = 'ACTIVE'
   AND CAST(:event_type AS text) = ANY(event_types) AND created_at <= :occurred_at
 ORDER BY id
   FOR SHARE
"""
).bindparams(
    sa.bindparam("tenant_id", type_=sa.Uuid()),
    sa.bindparam("event_type", type_=sa.Text()),
    sa.bindparam("occurred_at", type_=sa.DateTime(timezone=True)),
)

# §22.7 S1(a): an 8th attempt whose lease expired unrecorded never gets a 9th (F-122).
_SWEEP_EXPIRED_FINAL_LEASES = sa.text(
    """
UPDATE agentpay.webhook_deliveries
   SET status = 'DEAD', next_attempt_at = NULL, completed_at = :now
 WHERE status = 'PENDING' AND attempt_count = :max_attempts AND next_attempt_at <= :now
"""
).bindparams(
    sa.bindparam("now", type_=sa.DateTime(timezone=True)),
    sa.bindparam("max_attempts", type_=sa.SmallInteger()),
)

# §22.7 S1(b), verbatim but for the bound attempt limit.
_CLAIM = sa.text(
    """
WITH due AS (
  SELECT id FROM agentpay.webhook_deliveries
   WHERE status = 'PENDING' AND next_attempt_at <= :now AND attempt_count < :max_attempts
   ORDER BY next_attempt_at, id LIMIT :batch
     FOR UPDATE SKIP LOCKED)
UPDATE agentpay.webhook_deliveries d
   SET attempt_count = d.attempt_count + 1,
       next_attempt_at = :now + make_interval(secs => :lease),
       last_attempt_at = :now
  FROM due WHERE d.id = due.id
RETURNING d.id, d.tenant_id, d.endpoint_id, d.event_id, d.attempt_count, d.body
"""
).bindparams(
    sa.bindparam("now", type_=sa.DateTime(timezone=True)),
    sa.bindparam("max_attempts", type_=sa.SmallInteger()),
    sa.bindparam("batch", type_=sa.Integer()),
    sa.bindparam("lease", type_=sa.Integer()),
)


class SqlWebhookFanoutTransaction(SqlInboxTransaction):
    """Implements ``agentpay.application.handle_webhook_fanout.WebhookFanoutTransaction``."""

    def lock_subscribed_endpoints(
        self, *, tenant_id: uuid.UUID, event_type: EventType, occurred_at: datetime
    ) -> Sequence[uuid.UUID]:
        rows = self.connection.execute(
            _LOCK_SUBSCRIBED,
            {
                "tenant_id": tenant_id,
                "event_type": EventType(event_type).value,
                "occurred_at": occurred_at,
            },
        )
        return [row.id for row in rows]

    def insert_delivery(
        self,
        *,
        delivery_id: uuid.UUID,
        tenant_id: uuid.UUID,
        endpoint_id: uuid.UUID,
        event_id: uuid.UUID,
        event_type: EventType,
        body: str,
        now: datetime,
    ) -> bool:
        statement = (
            insert(webhook_deliveries)
            .values(
                id=delivery_id,
                tenant_id=tenant_id,
                endpoint_id=endpoint_id,
                event_id=event_id,
                event_type=EventType(event_type).value,
                body=body,
                status=DeliveryStatus.PENDING.value,
                attempt_count=0,
                next_attempt_at=now,
                created_at=now,
            )
            .on_conflict_do_nothing(constraint="webhook_deliveries_endpoint_event_key")
            .returning(webhook_deliveries.c.id)
        )
        return self.connection.execute(statement).first() is not None


class SqlWebhookFanoutStore(SqlInboxStore):
    """Implements ``InboxStore[SqlWebhookFanoutTransaction]``."""

    @contextmanager
    def transaction(self) -> Iterator[SqlWebhookFanoutTransaction]:
        with self._engine.begin() as connection:
            connection.execute(_SET_LOCK_TIMEOUT)
            yield SqlWebhookFanoutTransaction(connection)


def _sealed(
    secret_id: uuid.UUID | None, ciphertext: bytes | None, key_id: str | None
) -> SealedSigningSecret | None:
    if secret_id is None or ciphertext is None or key_id is None:
        return None
    return SealedSigningSecret(secret_id=secret_id, ciphertext=bytes(ciphertext), key_id=key_id)


class SqlWebhookDeliveryStore:
    """Implements ``agentpay.application.deliver_webhooks.WebhookDeliveryStore``."""

    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    def claim_due(self, *, now: datetime, lease_seconds: int, limit: int) -> ClaimBatch:
        with self._engine.begin() as connection:
            connection.execute(_SET_LOCK_TIMEOUT)
            swept = connection.execute(
                _SWEEP_EXPIRED_FINAL_LEASES, {"now": now, "max_attempts": MAX_ATTEMPTS}
            ).rowcount
            claimed = connection.execute(
                _CLAIM,
                {"now": now, "max_attempts": MAX_ATTEMPTS, "batch": limit, "lease": lease_seconds},
            ).all()
            endpoints = self._read_endpoints(
                connection, {(row.tenant_id, row.endpoint_id) for row in claimed}
            )
        batch: list[ClaimedDelivery] = []
        for row in sorted(claimed, key=lambda r: r.id):
            endpoint = endpoints[(row.tenant_id, row.endpoint_id)]
            batch.append(
                ClaimedDelivery(
                    delivery_id=row.id,
                    tenant_id=row.tenant_id,
                    endpoint_id=row.endpoint_id,
                    event_id=row.event_id,
                    attempt_count=int(row.attempt_count),
                    body=row.body,
                    endpoint=endpoint,
                )
            )
        return ClaimBatch(expired_final_leases=int(swept or 0), claimed=tuple(batch))

    @staticmethod
    def _read_endpoints(
        connection: sa.Connection, keys: set[tuple[uuid.UUID, uuid.UUID]]
    ) -> dict[tuple[uuid.UUID, uuid.UUID], EndpointSnapshot]:
        if not keys:
            return {}
        e = webhook_endpoints.c
        rows = connection.execute(
            sa.select(
                e.tenant_id,
                e.id,
                e.url,
                e.status,
                e.secret_id,
                e.secret_ciphertext,
                e.secret_key_id,
                e.previous_secret_id,
                e.previous_secret_ciphertext,
                e.previous_secret_key_id,
                e.previous_secret_expires_at,
            ).where(sa.tuple_(e.tenant_id, e.id).in_(sorted(keys)))
        )
        return {
            (row.tenant_id, row.id): EndpointSnapshot(
                url=row.url,
                status=EndpointStatus(row.status),
                current=_sealed(row.secret_id, row.secret_ciphertext, row.secret_key_id),
                previous=_sealed(
                    row.previous_secret_id,
                    row.previous_secret_ciphertext,
                    row.previous_secret_key_id,
                ),
                previous_expires_at=row.previous_secret_expires_at,
            )
            for row in rows
        }

    def record_attempt(self, record: AttemptRecord) -> RecordResult:
        d = webhook_deliveries.c
        fence = sa.and_(d.id == record.delivery_id, d.attempt_count == record.claimed_attempt_count)
        outcome = {
            "last_response_status": record.response_status,
            "last_failure": None if record.failure is None else record.failure.value,
        }
        if record.status is DeliveryStatus.PENDING:
            if record.next_attempt_at is None or record.claimed_attempt_count >= MAX_ATTEMPTS:
                raise ValueError("a retry needs a due time and an attempt below the last")
            values: dict[str, object] = {**outcome, "next_attempt_at": record.next_attempt_at}
            pending_fence = sa.and_(fence, d.attempt_count < MAX_ATTEMPTS)
        elif record.status in (DeliveryStatus.SUCCEEDED, DeliveryStatus.DEAD):
            values = {
                **outcome,
                "status": record.status.value,
                "next_attempt_at": None,
                "completed_at": record.recorded_at,
            }
            pending_fence = fence
        else:
            raise ValueError("an attempt records SUCCEEDED, PENDING or DEAD")
        with self._engine.begin() as connection:
            connection.execute(_SET_LOCK_TIMEOUT)
            updated = connection.execute(
                sa.update(webhook_deliveries)
                .where(pending_fence, d.status == DeliveryStatus.PENDING.value)
                .values(**values)
            ).rowcount
            if updated:
                return RecordResult.RECORDED
            # API_SPEC §21.5.1: the endpoint was disabled mid-send; the result lands in last_*
            # and the row stays CANCELLED.
            updated = connection.execute(
                sa.update(webhook_deliveries)
                .where(fence, d.status == DeliveryStatus.CANCELLED.value)
                .values(**outcome)
            ).rowcount
        return RecordResult.RECORDED_ON_CANCELLED if updated else RecordResult.FENCED

    def pending_backlog(self, *, now: datetime) -> tuple[int, float]:
        d = webhook_deliveries.c
        with self._engine.begin() as connection:
            row = connection.execute(
                sa.select(sa.func.count(), sa.func.min(d.created_at)).where(
                    d.status == DeliveryStatus.PENDING.value
                )
            ).one()
        count = int(row[0])
        oldest: datetime | None = row[1]
        if not count or oldest is None:
            return 0, 0.0
        return count, max(0.0, (now - oldest).total_seconds())
