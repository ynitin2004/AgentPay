"""The webhook attempt loop: claim, sign and send, record (ADR-186; DATA_MODEL §22.7 S1 to S3;
API_SPEC §21.8.2).

- **S1** ``WebhookDeliveryStore.claim_due``: one transaction that first marks ``DEAD`` every 8th
  attempt whose lease expired unrecorded, then claims due ``PENDING`` rows ``FOR UPDATE SKIP
  LOCKED`` (``attempt_count + 1``, the lease in ``next_attempt_at``) and reads their endpoints.
- **S2** ``WebhookDeliverer.attempt``: no transaction and no connection held. Opens the current
  secret (and the previous one while the overlap lasts) through ``WebhookSecretOpener``, signs
  with a fresh timestamp and sends through ``WebhookSender``. The plaintext secrets live only in
  local variables of ``_sign`` and are never logged.
- **S3** ``WebhookDeliveryStore.record_attempt``: one short transaction fenced on
  ``status = 'PENDING' AND attempt_count = :claimed``, with the ``CANCELLED`` record form when an
  endpoint was disabled mid-send; zero rows means another worker re-claimed the row after the
  lease, and the late result changes nothing (F-123).

``WebhookAttemptLoop`` runs S2 and S3 for each claimed row on a bounded executor and claims only
as many rows as it has free send slots, so a claimed row starts its attempt at once: with the
10 s send timeout and the 30 s lease no live attempt is re-claimed, and one slow receiver holds one
slot, never the others' deliveries (F-119).
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Executor, Future
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final, Protocol

from agentpay.application.ports import Clock
from agentpay.domain.secret import Secret
from agentpay.events.backoff import RandomSource
from agentpay.events.webhook_delivery import (
    DeliveryFailure,
    DeliveryStatus,
    EndpointStatus,
    resolve_attempt,
)
from agentpay.events.webhooks import delivery_headers, signature_header

logger = logging.getLogger(__name__)

CLAIM_BATCH_LIMIT: Final = 20
"""At most this many rows per S1 claim (DATA_MODEL §22.7 ``LIMIT :batch``)."""
LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""``SET LOCAL lock_timeout`` in every sender transaction."""
ATTEMPT_SUCCEEDED: Final = "succeeded"
"""The ``agentpay_webhook_attempts_total`` result of a ``2xx``; failures use their code."""


@dataclass(frozen=True, slots=True)
class SealedSigningSecret:
    """One secret as the endpoint row stores it: ID, ``nonce || ciphertext || tag``, key ID."""

    secret_id: uuid.UUID
    ciphertext: bytes
    key_id: str

    def __repr__(self) -> str:
        return f"SealedSigningSecret(secret_id={self.secret_id}, key_id={self.key_id!r})"


@dataclass(frozen=True, slots=True)
class EndpointSnapshot:
    """The endpoint as S1 read it (no lock). ``current`` is ``None`` only for a ``DISABLED``
    endpoint (``webhook_endpoints_secret_iff_active``)."""

    url: str
    status: EndpointStatus
    current: SealedSigningSecret | None
    previous: SealedSigningSecret | None
    previous_expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class ClaimedDelivery:
    """A row S1 leased. ``attempt_count`` is the value the claim set: the S3 fence."""

    delivery_id: uuid.UUID
    tenant_id: uuid.UUID
    endpoint_id: uuid.UUID
    event_id: uuid.UUID
    attempt_count: int
    body: str
    endpoint: EndpointSnapshot


@dataclass(frozen=True, slots=True)
class ClaimBatch:
    expired_final_leases: int
    """Rows S1(a) marked ``DEAD`` (their 8th attempt's lease expired unrecorded, F-122)."""
    claimed: tuple[ClaimedDelivery, ...]


class RecordResult(StrEnum):
    RECORDED = "recorded"
    RECORDED_ON_CANCELLED = "recorded_on_cancelled"
    FENCED = "fenced"


@dataclass(frozen=True, slots=True)
class AttemptRecord:
    """What S3 writes. ``status`` is ``SUCCEEDED``, ``PENDING`` (retry at ``next_attempt_at``)
    or ``DEAD``."""

    delivery_id: uuid.UUID
    claimed_attempt_count: int
    status: DeliveryStatus
    response_status: int | None
    failure: DeliveryFailure | None
    next_attempt_at: datetime | None
    recorded_at: datetime


@dataclass(frozen=True, slots=True)
class SendResult:
    """One attempt's outcome. ``failure`` is ``None`` exactly for a ``2xx``; ``response_status``
    is the HTTP status when a response arrived."""

    failure: DeliveryFailure | None
    response_status: int | None


class WebhookDeliveryStore(Protocol):
    """``infrastructure.db.webhook_delivery_store.SqlWebhookDeliveryStore``."""

    def claim_due(self, *, now: datetime, lease_seconds: int, limit: int) -> ClaimBatch: ...

    def record_attempt(self, record: AttemptRecord) -> RecordResult: ...

    def pending_backlog(self, *, now: datetime) -> tuple[int, float]:
        """``PENDING`` row count and the oldest one's age in seconds (0 when none)."""
        ...


class WebhookSender(Protocol):
    """``infrastructure.webhook_client.HttpWebhookSender``: resolve, check, pinned ``POST``."""

    def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult: ...


class WebhookSecretUnavailable(Exception):
    """The secret cannot be opened: its key ID is not loaded, or the ciphertext does not
    authenticate for this row (F-130). The message never holds secret material."""


class WebhookSecretOpener(Protocol):
    def open(
        self, *, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, sealed: SealedSigningSecret
    ) -> Secret:
        """The plaintext ``whsec_`` secret, or ``WebhookSecretUnavailable``."""
        ...


class WebhookDeliveryCounter(Protocol):
    """``observability.metrics.WebhookSenderMetrics`` satisfies this structurally."""

    def record_attempt(self, result: str) -> None: ...

    def record_completed(self, status: str, count: int = 1) -> None: ...

    def set_backlog(self, *, pending: int, oldest_age_seconds: float) -> None: ...


class WebhookDeliverer:
    """S1 to S3 for one process. Thread-safe: ``attempt`` runs on many executor threads; the
    store opens one transaction per call and the sender builds one connection per attempt."""

    def __init__(
        self,
        *,
        store: WebhookDeliveryStore,
        sender: WebhookSender,
        secrets: WebhookSecretOpener,
        clock: Clock,
        rng: RandomSource,
        metrics: WebhookDeliveryCounter,
        lease_seconds: int,
    ) -> None:
        if type(lease_seconds) is not int or lease_seconds < 1:
            raise ValueError("lease_seconds must be a positive integer")
        self._store = store
        self._sender = sender
        self._secrets = secrets
        self._clock = clock
        self._rng = rng
        self._metrics = metrics
        self._lease_seconds = lease_seconds

    def claim(self, limit: int) -> tuple[ClaimedDelivery, ...]:
        """S1: the expired-final-lease sweep and the claim, in one transaction."""
        if type(limit) is not int or not 1 <= limit <= CLAIM_BATCH_LIMIT:
            raise ValueError(f"limit must be an integer from 1 to {CLAIM_BATCH_LIMIT}")
        batch = self._store.claim_due(
            now=self._clock.now(), lease_seconds=self._lease_seconds, limit=limit
        )
        if batch.expired_final_leases:
            self._metrics.record_completed(DeliveryStatus.DEAD.value, batch.expired_final_leases)
            logger.warning(
                "webhook.final_lease_expired",
                extra={"dead_deliveries": batch.expired_final_leases},
            )
        return batch.claimed

    def attempt(self, claimed: ClaimedDelivery) -> RecordResult | None:
        """S2 then S3 for one claimed row. ``None`` when nothing was sent or recorded (the
        endpoint read showed it disabled)."""
        endpoint = claimed.endpoint
        current = endpoint.current
        if endpoint.status is EndpointStatus.DISABLED or current is None:
            # The disable cancels PENDING rows in the transaction that disables the endpoint,
            # and this row was locked by the claim, so the row is CANCELLED: send nothing.
            logger.info(
                "webhook.endpoint_disabled_skip", extra={"delivery_id": str(claimed.delivery_id)}
            )
            return None
        body = claimed.body.encode("ascii")
        try:
            headers = self._sign(claimed, current, endpoint, body)
        except WebhookSecretUnavailable:
            result = SendResult(failure=DeliveryFailure.SECRET_UNAVAILABLE, response_status=None)
        else:
            result = self._sender.send(endpoint.url, body, headers)
        self._metrics.record_attempt(
            ATTEMPT_SUCCEEDED if result.failure is None else result.failure.value
        )
        resolution = resolve_attempt(
            claimed.attempt_count, result.failure, self._rng.uniform(0.0, 1.0)
        )
        now = self._clock.now()
        next_attempt_at = (
            None
            if resolution.retry_after_seconds is None
            else now + timedelta(seconds=resolution.retry_after_seconds)
        )
        recorded = self._store.record_attempt(
            AttemptRecord(
                delivery_id=claimed.delivery_id,
                claimed_attempt_count=claimed.attempt_count,
                status=resolution.status,
                response_status=result.response_status,
                failure=result.failure,
                next_attempt_at=next_attempt_at,
                recorded_at=now,
            )
        )
        if recorded is RecordResult.FENCED:
            logger.warning("webhook.record_fenced", extra={"delivery_id": str(claimed.delivery_id)})
        elif recorded is RecordResult.RECORDED and resolution.status is not DeliveryStatus.PENDING:
            self._metrics.record_completed(resolution.status.value)
        return recorded

    def _sign(
        self,
        claimed: ClaimedDelivery,
        current: SealedSigningSecret,
        endpoint: EndpointSnapshot,
        body: bytes,
    ) -> dict[str, str]:
        now = self._clock.now()
        sealed = [current]
        if (
            endpoint.previous is not None
            and endpoint.previous_expires_at is not None
            and endpoint.previous_expires_at > now
        ):
            sealed.append(endpoint.previous)
        opened: Sequence[Secret] = [
            self._secrets.open(
                tenant_id=claimed.tenant_id, endpoint_id=claimed.endpoint_id, sealed=secret
            )
            for secret in sealed
        ]
        timestamp = int(now.timestamp())
        return delivery_headers(
            event_id=claimed.event_id,
            timestamp=timestamp,
            signature=signature_header(opened, timestamp, body),
        )

    def refresh_backlog(self) -> None:
        pending, oldest_age = self._store.pending_backlog(now=self._clock.now())
        self._metrics.set_backlog(pending=pending, oldest_age_seconds=oldest_age)


class WebhookAttemptLoop:
    """Claims due rows up to the free send slots and runs each attempt on ``executor``.
    ``concurrency`` must not exceed the executor's workers. Any exception from S1 (database
    unavailable) is logged by class name and the loop waits one poll interval; an attempt that
    raises leaves its row leased, so it is re-claimed after the lease (F-132)."""

    def __init__(
        self,
        deliverer: WebhookDeliverer,
        executor: Executor,
        stop: threading.Event,
        *,
        concurrency: int,
        poll_interval_seconds: float,
    ) -> None:
        if type(concurrency) is not int or concurrency < 1:
            raise ValueError("concurrency must be a positive integer")
        self._deliverer = deliverer
        self._executor = executor
        self._stop = stop
        self._concurrency = concurrency
        self._poll_interval = poll_interval_seconds
        self._slots = threading.Condition()
        self._in_flight = 0

    @property
    def in_flight(self) -> int:
        with self._slots:
            return self._in_flight

    def step(self) -> int:
        """One claim for the free slots; returns how many rows were claimed and submitted."""
        with self._slots:
            free = self._concurrency - self._in_flight
        if free <= 0:
            return 0
        claimed = self._deliverer.claim(min(CLAIM_BATCH_LIMIT, free))
        for row in claimed:
            with self._slots:
                self._in_flight += 1
            future = self._executor.submit(self._attempt, row)
            future.add_done_callback(self._release)
        return len(claimed)

    def _attempt(self, row: ClaimedDelivery) -> None:
        try:
            self._deliverer.attempt(row)
        except Exception as error:  # the row stays leased and is re-claimed after the lease
            logger.warning(
                "webhook.attempt_failed",
                extra={"delivery_id": str(row.delivery_id), "error_class": type(error).__name__},
            )

    def _release(self, _future: Future[None]) -> None:
        with self._slots:
            self._in_flight -= 1
            self._slots.notify_all()

    def wait_idle(self, timeout_seconds: float) -> bool:
        """Wait until no attempt is in flight; ``True`` if that happened in time."""
        with self._slots:
            return self._slots.wait_for(lambda: self._in_flight == 0, timeout_seconds)

    def run(self, housekeeping: Callable[[], None] = lambda: None) -> None:
        """Steps until ``stop`` is set."""
        while not self._stop.is_set():
            housekeeping()
            try:
                claimed = self.step()
            except Exception as error:  # S1 failed (database down): try again after a wait
                logger.warning("webhook.claim_failed", extra={"error_class": type(error).__name__})
                claimed = 0
            if claimed:
                continue
            with self._slots:
                if self._in_flight >= self._concurrency:
                    # All slots busy: wake when one frees, or after one poll interval.
                    self._slots.wait(self._poll_interval)
                    continue
            self._stop.wait(self._poll_interval)
