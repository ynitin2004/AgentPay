"""Worker process entrypoint: the idempotency janitor loop (DATA_MODEL §16.11, ADR-087).

Connects as ``agentpay_app`` and runs one purge pass every ``AGENTPAY_JANITOR_INTERVAL_SECONDS``.
Each batch is its own short transaction and no network call happens inside one. SIGTERM and
SIGINT stop the loop after the current batch.
"""

from __future__ import annotations

import logging
import signal
import threading
from collections.abc import Callable
from types import FrameType

from sqlalchemy.exc import DBAPIError

from agentpay.application.purge_idempotency_records import (
    PurgeResult,
    purge_idempotency_records,
)
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.idempotency_janitor import SqlExpiredIdempotencyRecords
from agentpay.infrastructure.settings import Settings
from agentpay.observability.logging import configure_logging

logger = logging.getLogger("agentpay.worker.janitor")

PurgePass = Callable[[Callable[[], bool]], PurgeResult]
"""One purge pass, given the stop check it consults between batches."""


def run_janitor(purge: PurgePass, interval_seconds: float, stop: threading.Event) -> None:
    """Run passes until ``stop`` is set.

    A database error ends only the current pass: the job is retention housekeeping and the
    create path never relies on it (API_SPEC §5.2), so the next pass simply tries again. Any
    other exception is a bug and ends the process.
    """
    while not stop.is_set():
        try:
            result = purge(stop.is_set)
        except DBAPIError:
            logger.exception("janitor.pass_failed")
        else:
            logger.info(
                "janitor.pass_completed",
                extra={
                    "deleted": result.deleted,
                    "batches": result.batches,
                    "stopped_early": result.stopped_early,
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
    clock = SystemClock()
    stop = threading.Event()

    def request_stop(signum: int, _frame: FrameType | None) -> None:
        logger.info("janitor.stop_requested", extra={"signal": signal.Signals(signum).name})
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    def purge(should_stop: Callable[[], bool]) -> PurgeResult:
        return purge_idempotency_records(records, clock, should_stop=should_stop)

    logger.info("janitor.started", extra={"interval_seconds": settings.janitor_interval_seconds})
    try:
        run_janitor(purge, settings.janitor_interval_seconds, stop)
    finally:
        engine.dispose()
        logger.info("janitor.stopped")


if __name__ == "__main__":
    main()
