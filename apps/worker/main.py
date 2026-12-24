"""Worker process entrypoints: the janitor loop (DATA_MODEL §16.11, §17.8, §18.9; ADR-087,
ADR-109) and, from M5, the execution loop (``main_execution``, DATA_MODEL §19.10; ADR-130), a
separate process (Compose service ``execution-worker``).

Connects as ``agentpay_app`` and, every ``AGENTPAY_JANITOR_INTERVAL_SECONDS``, runs one
idempotency purge pass and then one expiry pass over due open purchase requests and their
holds. Each batch or request is its own short transaction and no network call happens inside
one. From M6 each tick also runs the outbox and inbox retention (DATA_MODEL §20.10) and, every
``AGENTPAY_RECONCILIATION_INTERVAL_SECONDS``, the reconciliation checks that set
``agentpay_reconciliation_discrepancies{check}`` (ADR-146). SIGTERM and SIGINT stop the loop
after the current batch or request. The expiry pass keeps its M3 log names
(``reservation_janitor.pass_*``). The outbox publisher is ``apps/worker/publisher.py``.
"""

from __future__ import annotations

import logging
import random
import signal
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from types import FrameType
from typing import Final, Protocol

from prometheus_client import CollectorRegistry
from sqlalchemy.exc import DBAPIError

from agentpay.application.check_reconciliation import (
    DEFAULT_STALE,
    CheckReconciliation,
    ReconciliationReport,
)
from agentpay.application.dispatch_executions import (
    DispatchOutcome,
    DispatchPolicy,
    ExecutionDispatcher,
)
from agentpay.application.expire_purchase_requests import (
    ExpiryResult,
    expire_purchase_requests,
)
from agentpay.application.purge_delivery_records import (
    DeliveryPurgeResult,
    purge_delivery_records,
)
from agentpay.application.purge_idempotency_records import (
    PurgeResult,
    purge_idempotency_records,
)
from agentpay.execution.backoff import RetryPolicy
from agentpay.execution.outcome import AnswerKind
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.delivery_retention import SqlDeliveryRecordRetention
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore
from agentpay.infrastructure.db.idempotency_janitor import SqlExpiredIdempotencyRecords
from agentpay.infrastructure.db.observed_unit_of_work import (
    ObservedSqlUnitOfWork,
    business_metric_catalogue,
)
from agentpay.infrastructure.db.reconciliation import read_only_reconciliation
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.settings import Settings
from agentpay.infrastructure.simulator_client import simulator_client_from_settings
from agentpay.observability.correlation import new_correlation_id
from agentpay.observability.logging import configure_logging
from agentpay.observability.metrics import (
    BusinessMetrics,
    ExecutionWorkerMetrics,
    ReconciliationDiscrepancyMetrics,
    ReconciliationRequiredMetrics,
    serve_metrics,
)
from agentpay.observability.tracing import (
    configure_tracing,
    mark_idle,
    set_attributes,
    shutdown_tracing,
    start_span,
)

logger = logging.getLogger("agentpay.worker.janitor")
execution_logger = logging.getLogger("agentpay.worker.execution")

PurgePass = Callable[[Callable[[], bool]], PurgeResult]
"""One purge pass, given the stop check it consults between batches."""

ExpiryPass = Callable[[Callable[[], bool]], ExpiryResult]
"""One request expiry pass, given the stop check it consults between requests."""


DeliveryPurgePass = Callable[[Callable[[], bool]], DeliveryPurgeResult]
"""One outbox/inbox retention pass (DATA_MODEL §20.10), given the stop check."""

ReconciliationPass = Callable[[], ReconciliationReport]
"""One reconciliation run that also sets the discrepancy gauge (ADR-146)."""


def run_janitor(
    purge: PurgePass,
    interval_seconds: float,
    stop: threading.Event,
    *,
    expire: ExpiryPass | None = None,
    purge_delivery: DeliveryPurgePass | None = None,
    reconcile: ReconciliationPass | None = None,
    reconciliation_interval_seconds: float = 900,
    monotonic: Callable[[], float] = time.monotonic,
) -> None:
    """Run ticks until ``stop`` is set; each tick runs the purge, then the expiry, then (M6)
    the outbox/inbox retention, and the reconciliation check when it is due.

    A database error ends only that job's current pass: no job is relied on for correctness
    (API_SPEC §5.2; DATA_MODEL §17.8, §20.10; reconciliation only reports), so the next tick
    simply tries again, and a failing job never holds back another. The reconciliation runs on
    the first tick and then on the first tick at least ``reconciliation_interval_seconds``
    after the previous run started, so its period is that interval rounded up to a tick. Any
    other exception is a bug and ends the process.
    """
    next_reconciliation_at: float | None = None
    while not stop.is_set():
        _janitor_tick(purge, stop, expire, purge_delivery)
        if reconcile is not None and not stop.is_set():
            now = monotonic()
            if next_reconciliation_at is None or now >= next_reconciliation_at:
                next_reconciliation_at = now + reconciliation_interval_seconds
                _reconciliation_pass(reconcile)
        stop.wait(interval_seconds)


RECONCILIATION_SINCE: Final = datetime(1970, 1, 1, tzinfo=UTC)
"""Query (b)'s cutoff for the periodic check: the ``scripts/reconcile.py`` default (ADR-155),
so the gauge and the operator command count the same rows."""


class DiscrepancyGauge(Protocol):
    def set(self, check: str, count: int) -> None: ...


def reconciliation_gauge_pass(
    check: CheckReconciliation, gauge: DiscrepancyGauge
) -> ReconciliationPass:
    """One ADR-146 run with the command's defaults; sets the five invariant gauge values. The
    reports (f) and (g) are logged with the counts, not exported (the gauge's label set is the
    invariants only; the backlog gauges cover (g))."""

    def run() -> ReconciliationReport:
        report = check(since=RECONCILIATION_SINCE, stale=DEFAULT_STALE)
        for name, count in report.invariant_counts().items():
            gauge.set(name, count)
        return report

    return run


def _reconciliation_pass(reconcile: ReconciliationPass) -> None:
    try:
        report = reconcile()
    except DBAPIError:
        logger.exception("janitor.reconciliation_failed")
        return
    logger.info(
        "janitor.reconciliation_completed",
        extra={"outcome": report.outcome.value, "counts": report.counts()},
    )


def _janitor_tick(
    purge: PurgePass,
    stop: threading.Event,
    expire: ExpiryPass | None,
    purge_delivery: DeliveryPurgePass | None,
) -> None:
    if not stop.is_set():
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
        if purge_delivery is not None and not stop.is_set():
            try:
                delivered = purge_delivery(stop.is_set)
            except DBAPIError:
                logger.exception("delivery_retention.pass_failed")
            else:
                logger.info(
                    "delivery_retention.pass_completed",
                    extra={
                        "outbox_deleted": delivered.outbox_deleted,
                        "inbox_deleted": delivered.inbox_deleted,
                        "batches": delivered.batches,
                        "stopped_early": delivered.stopped_early,
                    },
                )


def main() -> None:
    settings = Settings()
    configure_logging(settings.log_level)
    # Fails closed: without the application-role password this raises
    # MissingDatabaseCredentialError and the process exits before any pass.
    engine = create_app_engine(settings)
    # M6-07: committed expiries (reservations, grants) are counted from their audit records
    # and served on AGENTPAY_METRICS_PORT when set. The janitor is not traced: it serves no
    # request and calls nothing over the network.
    registry = CollectorRegistry()
    business = BusinessMetrics(registry, business_metric_catalogue())
    records = SqlExpiredIdempotencyRecords(engine)
    requests = SqlPurchaseRequestExpiryStore(
        engine, unit_of_work=lambda bound: ObservedSqlUnitOfWork(bound, business)
    )
    delivery_records = SqlDeliveryRecordRetention(engine)
    discrepancies = ReconciliationDiscrepancyMetrics(registry)
    _start_metrics(registry, settings, logger)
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

    def purge_delivery(should_stop: Callable[[], bool]) -> DeliveryPurgeResult:
        return purge_delivery_records(
            delivery_records,
            clock,
            outbox_retention_days=settings.outbox_retention_days,
            inbox_retention_days=settings.inbox_retention_days,
            should_stop=should_stop,
        )

    reconcile = reconciliation_gauge_pass(
        CheckReconciliation(lambda: read_only_reconciliation(engine), clock), discrepancies
    )

    logger.info("janitor.started", extra={"interval_seconds": settings.janitor_interval_seconds})
    try:
        run_janitor(
            purge,
            settings.janitor_interval_seconds,
            stop,
            expire=expire,
            purge_delivery=purge_delivery,
            reconcile=reconcile,
            reconciliation_interval_seconds=settings.reconciliation_interval_seconds,
        )
    finally:
        engine.dispose()
        logger.info("janitor.stopped")


DispatchIteration = Callable[[], bool]
"""One execution-worker iteration; ``True`` when it dispatched, so the next runs at once."""


def run_execution_worker(
    iteration: DispatchIteration, poll_interval_seconds: float, stop: threading.Event
) -> None:
    """Run iterations until ``stop`` is set, waiting one poll interval after an idle one.

    Database errors are handled inside the use case (logged; the lease protects the row, W10).
    Any exception that reaches here is a bug and ends the process.
    """
    while not stop.is_set():
        if not iteration():
            stop.wait(poll_interval_seconds)


def execution_iteration(
    dispatcher: ExecutionDispatcher,
    stop: threading.Event,
    metrics: ExecutionWorkerMetrics | None = None,
) -> bool:
    """Finalize scan, then one dispatch (DATA_MODEL §19.10). The startup probe gates only the
    dispatch: the finalize scan makes no simulator call.

    M6-07: the dispatch runs in the root span ``execution.dispatch`` (its children are the
    claim and settle transactions and the ``simulator.execute`` call), and a dispatch that
    claimed a row is counted by outcome with its duration. Idle polls and empty finalize scans
    are marked idle and never exported."""
    dispatcher.finalize_exhausted(stop.is_set)
    if stop.is_set() or not dispatcher.simulator_ready():
        return False
    started = time.perf_counter()
    with start_span("execution.dispatch") as span:
        outcome = dispatcher.dispatch_one()
        if outcome is None:
            # Nothing was due: the exporter drops this trace (one per idle poll otherwise).
            mark_idle(span)
        else:
            set_attributes(span, {"agentpay.dispatch.outcome": outcome.value})
    if outcome is not None and metrics is not None:
        metrics.observe_dispatch(outcome.value, time.perf_counter() - started)
    return outcome is not None


def _start_metrics(registry: CollectorRegistry, settings: Settings, log: logging.Logger) -> None:
    port = settings.metrics_port
    if port is None:
        return
    serve_metrics(registry, port, settings.metrics_host)
    log.info("metrics.listening", extra={"port": port})


def main_execution() -> None:
    settings = Settings()
    configure_logging(settings.log_level)
    provider = configure_tracing("agentpay-execution-worker")
    # One registry for this process (M6-07), served on AGENTPAY_METRICS_PORT when set.
    registry = CollectorRegistry()
    worker_metrics = ExecutionWorkerMetrics(
        registry,
        dispatch_outcomes=[outcome.value for outcome in DispatchOutcome],
        simulator_answers=[kind.value for kind in AnswerKind],
    )
    business = BusinessMetrics(registry, business_metric_catalogue())
    # Both fail closed before any work: no app-role password, or no simulator URL/token.
    simulator = simulator_client_from_settings(settings, metrics=worker_metrics)
    engine = create_app_engine(settings)
    stop = threading.Event()

    def request_stop(signum: int, _frame: FrameType | None) -> None:
        execution_logger.info(
            "execution_worker.stop_requested", extra={"signal": signal.Signals(signum).name}
        )
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    dispatcher = ExecutionDispatcher(
        store=SqlExecutionDispatchStore(
            engine,
            unit_of_work=lambda bound: ObservedSqlUnitOfWork(
                bound, business, name_worker_spans=True
            ),
        ),
        simulator=simulator,
        clock=SystemClock(),
        ids=UuidV7Generator(),
        rng=random.SystemRandom(),
        policy=DispatchPolicy(
            max_attempts=settings.execution_max_attempts,
            lease_seconds=settings.execution_lease_seconds,
            retry=RetryPolicy(
                base_seconds=settings.execution_retry_base_seconds,
                max_seconds=settings.execution_retry_max_seconds,
            ),
        ),
        reconciliation_counter=ReconciliationRequiredMetrics(registry),
        new_correlation_id=new_correlation_id,
        sleep=time.sleep,
    )
    _start_metrics(registry, settings, execution_logger)
    execution_logger.info(
        "execution_worker.started",
        extra={"poll_interval_seconds": settings.execution_poll_interval_seconds},
    )
    try:
        run_execution_worker(
            lambda: execution_iteration(dispatcher, stop, worker_metrics),
            settings.execution_poll_interval_seconds,
            stop,
        )
    finally:
        simulator.close()
        engine.dispose()
        if provider is not None:
            shutdown_tracing(provider)
        execution_logger.info("execution_worker.stopped")


if __name__ == "__main__":
    main()
