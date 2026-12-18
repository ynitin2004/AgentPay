"""Worker process entrypoint: the janitor loop (DATA_MODEL §16.11, §17.8, §18.9; ADR-087,
ADR-109).

Connects as ``agentpay_app`` and, every ``AGENTPAY_JANITOR_INTERVAL_SECONDS``, runs one
idempotency purge pass and then one expiry pass over due open purchase requests and their
holds. Each batch or request is its own short transaction and no network call happens inside
one. SIGTERM and SIGINT stop the loop after the current batch or request. The expiry pass keeps
its M3 log names (``reservation_janitor.pass_*``).
"""

from __future__ import annotations

import logging
import signal
import threading
from collections.abc import Callable
from types import FrameType

from sqlalchemy.exc import DBAPIError

from agentpay.application.expire_purchase_requests import (
    ExpiryResult,
    expire_purchase_requests,
)
from agentpay.application.purge_idempotency_records import (
    PurgeResult,
    purge_idempotency_records,
)
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.idempotency_janitor import SqlExpiredIdempotencyRecords
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.settings import Settings
from agentpay.observability.correlation import new_correlation_id
from agentpay.observability.logging import configure_logging

logger = logging.getLogger("agentpay.worker.janitor")

PurgePass = Callable[[Callable[[], bool]], PurgeResult]
"""One purge pass, given the stop check it consults between batches."""

ExpiryPass = Callable[[Callable[[], bool]], ExpiryResult]
"""One request expiry pass, given the stop check it consults between requests."""


def run_janitor(
    purge: PurgePass,
    interval_seconds: float,
    stop: threading.Event,
    *,
    expire: ExpiryPass | None = None,
) -> None:
    """Run ticks until ``stop`` is set; each tick runs the purge, then the expiry.

    A database error ends only that job's current pass: neither job is relied on for
    correctness (API_SPEC §5.2; DATA_MODEL §17.8), so the next tick simply tries again, and a
    failing purge never holds back budget release or the reverse. Any other exception is a bug
    and ends the process.
    """
    while not stop.is_set():
        try:
            purged = purge(stop.is_set)
        except DBAPIError:
            logger.exception("janitor.pass_failed")
        else:
            logger.info(
                "janitor.pass_completed",
                extra={
                    "deleted": purged.deleted,
                    "batches": purged.batches,
                    "stopped_early": purged.stopped_early,
                },
            )
        if expire is not None and not stop.is_set():
            try:
                expired = expire(stop.is_set)
            except DBAPIError:
                logger.exception("reservation_janitor.pass_failed")
            else:
                logger.info(
                    "reservation_janitor.pass_completed",
                    extra={
                        "expired": expired.expired,
                        "skipped": expired.skipped,
                        "busy": expired.busy,
                        "failed": expired.failed,
                        "batches": expired.batches,
                        "stopped_early": expired.stopped_early,
                    },
                )
        stop.wait(interval_seconds)


def main() -> None:
    settings = Settings()
    configure_logging(settings.log_level)
    # Fails closed: without the application-role password this raises
    # MissingDatabaseCredentialError and the process exits before any pass.
    engine = create_app_engine(settings)
    records = SqlExpiredIdempotencyRecords(engine)
    requests = SqlPurchaseRequestExpiryStore(engine)
    clock = SystemClock()
    ids = UuidV7Generator()
    stop = threading.Event()

    def request_stop(signum: int, _frame: FrameType | None) -> None:
        logger.info("janitor.stop_requested", extra={"signal": signal.Signals(signum).name})
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    def purge(should_stop: Callable[[], bool]) -> PurgeResult:
        return purge_idempotency_records(records, clock, should_stop=should_stop)

    def expire(should_stop: Callable[[], bool]) -> ExpiryResult:
        # One correlation ID per pass ties its expiry audit rows together.
        return expire_purchase_requests(
            requests,
            clock,
            ids,
            correlation_id=new_correlation_id(),
            should_stop=should_stop,
        )

    logger.info("janitor.started", extra={"interval_seconds": settings.janitor_interval_seconds})
    try:
        run_janitor(purge, settings.janitor_interval_seconds, stop, expire=expire)
    finally:
        engine.dispose()
        logger.info("janitor.stopped")


if __name__ == "__main__":
    main()
