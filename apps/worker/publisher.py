"""The outbox publisher process: ``python -m apps.worker publisher`` (task M6-03; ADR-141;
DATA_MODEL §20.6). Compose service ``outbox-publisher`` (M6-15).

Connects to PostgreSQL as ``agentpay_app`` and to Redpanda with the ADR-141 producer. Before the
first batch it makes sure the four topics exist (``ensure_topics``, ADR-139); while the broker is
unreachable that check is retried with the loop backoff and the backlog gauges keep refreshing.
SIGTERM and SIGINT stop the loop after the current batch; the producer is then flushed (bounded)
and closed. Metrics are served on ``AGENTPAY_METRICS_PORT`` when it is set.
"""

from __future__ import annotations

import logging
import random
import signal
import threading
import time
from collections.abc import Callable, Sequence
from types import FrameType

from prometheus_client import CollectorRegistry

from agentpay.application.publish_outbox import (
    DeliveryResult,
    OutboundMessage,
    OutboxPublisher,
    run_publisher,
)
from agentpay.infrastructure.broker.producer import BrokerProducer, OutgoingMessage
from agentpay.infrastructure.broker.topics import (
    TopicSetupError,
    build_admin_client,
    ensure_topics,
    topic_specs,
)
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.outbox_store import SqlOutboxStore
from agentpay.infrastructure.settings import Settings
from agentpay.observability.logging import configure_logging
from agentpay.observability.metrics import OutboxPublisherMetrics, serve_metrics

logger = logging.getLogger("agentpay.worker.publisher")


class BrokerEventProducer:
    """Adapts ``BrokerProducer`` (infrastructure message type) to the use case's
    ``EventProducer`` port (application message type)."""

    def __init__(self, producer: BrokerProducer) -> None:
        self._producer = producer

    def send_batch(self, messages: Sequence[OutboundMessage]) -> Sequence[DeliveryResult]:
        return self._producer.send_batch(
            [
                OutgoingMessage(
                    topic=message.topic,
                    key=message.key,
                    value=message.value,
                    headers=message.headers,
                )
                for message in messages
            ]
        )

    def close(self) -> int:
        return self._producer.close()


def topic_check(settings: Settings) -> Callable[[], bool]:
    """``prepare`` for ``run_publisher``: ``True`` once every topic exists."""

    def prepare() -> bool:
        try:
            created = ensure_topics(build_admin_client(settings), topic_specs(settings))
        except TopicSetupError as error:
            # The message holds topic names, partition counts and librdkafka code names only.
            logger.warning("publisher.topics_unavailable", extra={"reason": str(error)})
            return False
        logger.info("publisher.topics_ready", extra={"topics_created": [t.value for t in created]})
        return True

    return prepare


def main_publisher() -> None:
    settings = Settings()
    configure_logging(settings.log_level)
    registry = CollectorRegistry()
    metrics = OutboxPublisherMetrics(registry)
    # Fails closed before any work without the application-role password.
    engine = create_app_engine(settings)
    stop = threading.Event()

    def request_stop(signum: int, _frame: FrameType | None) -> None:
        logger.info("publisher.stop_requested", extra={"signal": signal.Signals(signum).name})
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    rng = random.SystemRandom()
    publisher = OutboxPublisher(
        store=SqlOutboxStore(engine),
        producer_factory=lambda: BrokerEventProducer(BrokerProducer.from_settings(settings)),
        clock=SystemClock(),
        rng=rng,
        metrics=metrics,
        lease_seconds=settings.outbox_lease_seconds,
    )
    if settings.metrics_port is not None:
        serve_metrics(registry, settings.metrics_port, settings.metrics_host)
        logger.info("metrics.listening", extra={"port": settings.metrics_port})
    logger.info(
        "publisher.started",
        extra={
            "poll_interval_seconds": settings.outbox_poll_interval_seconds,
            "lease_seconds": settings.outbox_lease_seconds,
        },
    )
    try:
        run_publisher(
            publisher,
            poll_interval_seconds=settings.outbox_poll_interval_seconds,
            stop=stop,
            rng=rng,
            monotonic=time.monotonic,
            prepare=topic_check(settings),
        )
    finally:
        undelivered = publisher.close()
        engine.dispose()
        logger.info("publisher.stopped", extra={"undelivered_at_close": undelivered})
