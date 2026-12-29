"""The webhook sender process: ``python -m apps.worker webhooks`` (task M8-06c; ADR-182, ADR-186,
ADR-187; DATA_MODEL §22.7). Compose service ``webhook-sender``.

Two loops in one process, as the execution worker runs its consumer and its poll (ADR-143):

- the ``webhook-fanout`` consumer (consumer base, ADR-142) on this thread: it creates delivery
  rows from committed events. The broker consumer is opened in the background and retried, so a
  broker outage only delays delivery creation (F-125); the attempt loop keeps running;
- the attempt loop (``WebhookAttemptLoop``) on its own thread with a bounded send pool of
  ``AGENTPAY_WEBHOOK_SEND_CONCURRENCY`` threads. It needs PostgreSQL only.

This is the only process that opens webhook signing secrets (ADR-179): it refuses to start when
``AGENTPAY_WEBHOOK_ENCRYPTION_KEY`` or its ID is missing or malformed (or, in ``hosted``, equal to
the local literal, the credential pepper or the grant key). SIGTERM and SIGINT stop both loops;
attempts in flight finish (each at most 10 s) and are recorded before exit.
"""

from __future__ import annotations

import logging
import random
import signal
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from types import FrameType
from typing import Final

import sqlalchemy as sa
from prometheus_client import CollectorRegistry

from agentpay.application.consume_event import ConsumeOutcome, EventConsumer
from agentpay.application.deliver_webhooks import (
    SealedSigningSecret,
    WebhookAttemptLoop,
    WebhookDeliverer,
    WebhookSecretUnavailable,
)
from agentpay.application.handle_webhook_fanout import (
    WEBHOOK_FANOUT_CONSUMER,
    WEBHOOK_FANOUT_TOPICS,
    WebhookFanoutHandler,
)
from agentpay.domain.secret import Secret
from agentpay.infrastructure.broker.consumer import BrokerConsumer
from agentpay.infrastructure.broker.dlq import DlqWriter
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.webhook_delivery_store import (
    SqlWebhookDeliveryStore,
    SqlWebhookFanoutStore,
    SqlWebhookFanoutTransaction,
)
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.settings import LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY, Settings
from agentpay.infrastructure.webhook_client import HttpWebhookSender
from agentpay.infrastructure.webhook_secret_box import (
    WebhookSecretBox,
    WebhookSecretKeyUnavailable,
    WebhookSecretUnreadable,
    webhook_secret_box_from_values,
)
from agentpay.observability.logging import configure_logging
from agentpay.observability.metrics import ConsumerMetrics, WebhookSenderMetrics, serve_metrics
from apps.worker.main import BackgroundOpener, Periodic

logger = logging.getLogger("agentpay.worker.webhooks")

BACKLOG_REFRESH_SECONDS: Final = 15.0
CONSUMER_LAG_REFRESH_SECONDS: Final = 30.0
CONSUMER_OPEN_RETRY_SECONDS: Final = 30.0
CONSUMER_POLL_TIMEOUT_SECONDS: Final = 1.0
SHUTDOWN_WAIT_SECONDS: Final = 12.0
"""How long the process waits at stop for attempts in flight (each ends within 10 s)."""


class BoxSecretOpener:
    """Adapts ``WebhookSecretBox`` to the use case's ``WebhookSecretOpener`` port: both of the
    box's refusals (key ID not loaded, ciphertext not authentic for this row) become
    ``WebhookSecretUnavailable`` (``last_failure: secret_unavailable``, F-130)."""

    def __init__(self, box: WebhookSecretBox) -> None:
        self._box = box

    def open(
        self, *, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, sealed: SealedSigningSecret
    ) -> Secret:
        try:
            return self._box.open(
                tenant_id=tenant_id,
                endpoint_id=endpoint_id,
                secret_id=sealed.secret_id,
                ciphertext=sealed.ciphertext,
                key_id=sealed.key_id,
            )
        except (WebhookSecretKeyUnavailable, WebhookSecretUnreadable):
            raise WebhookSecretUnavailable("the webhook signing secret cannot be opened") from None


def _secret_bytes(value: object) -> bytes | None:
    reveal = getattr(value, "get_secret_value", None)
    if reveal is None:
        return None
    text = reveal()
    return text.encode("utf-8") if isinstance(text, str) else None


def secret_box_from_settings(settings: Settings) -> WebhookSecretBox:
    """The box, or ``WebhookKeyConfigurationError`` (the process must not start, F-129)."""
    key = settings.webhook_encryption_key
    refused: dict[str, bytes] = {
        "the local-only literal": LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY.encode("ascii")
    }
    for description, value in (
        ("the credential pepper", settings.credential_pepper),
        ("the grant hash key", settings.grant_hash_key),
    ):
        raw = _secret_bytes(value)
        if raw is not None:
            refused[description] = raw
    return webhook_secret_box_from_values(
        None if key is None else Secret(key.get_secret_value()),
        settings.webhook_encryption_key_id,
        hosted=settings.environment == "hosted",
        refused_when_hosted=refused,
    )


@dataclass(frozen=True)
class WebhookFanoutEvents:
    """The ``webhook-fanout`` consumer over the broker, with the handler whose count the loop
    reads after each ``PROCESSED`` message."""

    consumer: EventConsumer[SqlWebhookFanoutTransaction]
    handler: WebhookFanoutHandler
    broker: BrokerConsumer
    dead_letters: DlqWriter

    def poll_once(self, timeout_seconds: float) -> tuple[ConsumeOutcome | None, int]:
        outcome = self.consumer.poll_once(timeout_seconds)
        created = self.handler.take_created()
        return outcome, created if outcome is ConsumeOutcome.PROCESSED else 0

    def close(self) -> None:
        self.broker.close()
        self.dead_letters.close()


def open_fanout_events(
    settings: Settings,
    engine: sa.Engine,
    consumer_metrics: ConsumerMetrics,
    stop: threading.Event,
) -> WebhookFanoutEvents:
    """Creates the topics if missing and joins the ``webhook-fanout`` group. Raises when the
    broker cannot be reached (``BackgroundOpener`` retries)."""
    broker = BrokerConsumer.open(settings, WEBHOOK_FANOUT_CONSUMER, WEBHOOK_FANOUT_TOPICS)
    handler = WebhookFanoutHandler(clock=SystemClock(), ids=UuidV7Generator())
    dead_letters = DlqWriter.from_settings(settings)

    def wait(seconds: float) -> None:
        # A retry or DLQ backoff ends early on SIGTERM; the consumer then returns STOPPED.
        stop.wait(seconds)

    consumer = EventConsumer(
        consumer_name=WEBHOOK_FANOUT_CONSUMER,
        handler=handler,
        store=SqlWebhookFanoutStore(engine),
        source=broker,
        dead_letters=dead_letters,
        metrics=consumer_metrics,
        clock=SystemClock(),
        rng=random.SystemRandom(),
        sleep=wait,
        max_attempts=settings.consumer_max_attempts,
        should_stop=stop.is_set,
    )
    return WebhookFanoutEvents(
        consumer=consumer, handler=handler, broker=broker, dead_letters=dead_letters
    )


def run_fanout(
    opener: BackgroundOpener[WebhookFanoutEvents],
    metrics: WebhookSenderMetrics,
    stop: threading.Event,
    housekeeping: Periodic,
) -> None:
    """The fan-out loop on the calling thread until ``stop`` is set."""
    while not stop.is_set():
        housekeeping()
        events = opener.get()
        if events is None:
            stop.wait(CONSUMER_POLL_TIMEOUT_SECONDS)
            continue
        _outcome, created = events.poll_once(CONSUMER_POLL_TIMEOUT_SECONDS)
        if created:
            metrics.record_created(created)


def main_webhooks() -> None:
    settings = Settings()
    configure_logging(settings.log_level)
    # Fail closed before any work: no usable encryption key, or no app-role password.
    box = secret_box_from_settings(settings)
    engine = create_app_engine(settings)
    registry = CollectorRegistry()
    metrics = WebhookSenderMetrics(registry)
    consumer_metrics = ConsumerMetrics(
        registry, {WEBHOOK_FANOUT_CONSUMER: [topic.value for topic in WEBHOOK_FANOUT_TOPICS]}
    )
    stop = threading.Event()

    def request_stop(signum: int, _frame: FrameType | None) -> None:
        logger.info("webhook_sender.stop_requested", extra={"signal": signal.Signals(signum).name})
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    deliverer = WebhookDeliverer(
        store=SqlWebhookDeliveryStore(engine),
        sender=HttpWebhookSender(local_hosts=settings.webhook_local_host_names),
        secrets=BoxSecretOpener(box),
        clock=SystemClock(),
        rng=random.SystemRandom(),
        metrics=metrics,
        lease_seconds=settings.webhook_lease_seconds,
    )
    executor = ThreadPoolExecutor(
        max_workers=settings.webhook_send_concurrency, thread_name_prefix="webhook-send"
    )
    attempts = WebhookAttemptLoop(
        deliverer,
        executor,
        stop,
        concurrency=settings.webhook_send_concurrency,
        poll_interval_seconds=settings.webhook_poll_interval_seconds,
    )
    refresh_backlog = Periodic(
        BACKLOG_REFRESH_SECONDS,
        deliverer.refresh_backlog,
        failure_log="webhook_sender.backlog_refresh_failed",
    )
    attempt_thread = threading.Thread(
        target=attempts.run, args=(refresh_backlog,), name="webhook-attempts", daemon=True
    )
    opener: BackgroundOpener[WebhookFanoutEvents] = BackgroundOpener(
        lambda: open_fanout_events(settings, engine, consumer_metrics, stop),
        stop,
        retry_seconds=CONSUMER_OPEN_RETRY_SECONDS,
        close=lambda events: events.close(),
        failure_log="webhook_sender.consumer_unavailable",
    )

    def refresh_lag() -> None:
        events = opener.get()
        if events is not None:
            events.broker.refresh_lag(consumer_metrics)

    if settings.metrics_port is not None:
        serve_metrics(registry, settings.metrics_port, settings.metrics_host)
        logger.info("metrics.listening", extra={"port": settings.metrics_port})
    logger.info(
        "webhook_sender.started",
        extra={
            "poll_interval_seconds": settings.webhook_poll_interval_seconds,
            "lease_seconds": settings.webhook_lease_seconds,
            "send_concurrency": settings.webhook_send_concurrency,
            "key_id": box.key_id,
        },
    )
    try:
        attempt_thread.start()
        opener.start()
        run_fanout(
            opener,
            metrics,
            stop,
            Periodic(
                CONSUMER_LAG_REFRESH_SECONDS,
                refresh_lag,
                failure_log="webhook_sender.consumer_lag_failed",
            ),
        )
    finally:
        stop.set()
        attempt_thread.join(SHUTDOWN_WAIT_SECONDS)
        idle = attempts.wait_idle(SHUTDOWN_WAIT_SECONDS)
        executor.shutdown(wait=idle, cancel_futures=True)
        opener.close()
        engine.dispose()
        logger.info("webhook_sender.stopped", extra={"attempts_in_flight": attempts.in_flight})


if __name__ == "__main__":
    main_webhooks()
