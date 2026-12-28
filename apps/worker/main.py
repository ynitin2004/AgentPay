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
from dataclasses import dataclass
from datetime import UTC, datetime
from types import FrameType
from typing import Final, Protocol

import sqlalchemy as sa
from prometheus_client import CollectorRegistry
from sqlalchemy.exc import DBAPIError

from agentpay.application.check_reconciliation import (
    DEFAULT_STALE,
    CheckReconciliation,
    ReconciliationReport,
)
from agentpay.application.consume_event import ConsumeOutcome, EventConsumer
from agentpay.application.dispatch_executions import (
    DispatchDatabaseError,
    DispatchOutcome,
    DispatchPolicy,
    ExecutionDispatcher,
)
from agentpay.application.expire_purchase_requests import (
    ExpiryResult,
    expire_purchase_requests,
)
from agentpay.application.handle_execution_requested import (
    EXECUTION_DISPATCH_CONSUMER,
    ExecutionRequestedHandler,
)
from agentpay.application.purge_delivery_records import (
    DeliveryPurgeResult,
    purge_delivery_records,
)
from agentpay.application.purge_idempotency_records import (
    PurgeResult,
    purge_idempotency_records,
)
from agentpay.application.repositories import DispatchedExecution
from agentpay.events.catalogue import Topic
from agentpay.execution.backoff import RetryPolicy
from agentpay.execution.outcome import AnswerKind
from agentpay.infrastructure.broker.consumer import BrokerConsumer
from agentpay.infrastructure.broker.dlq import DlqWriter
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.delivery_retention import SqlDeliveryRecordRetention
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.execution_dispatch import (
    SqlExecutionClaimTransaction,
    SqlExecutionDispatchStore,
    SqlExecutionInboxStore,
)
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
    ConsumerMetrics,
    ExecutionsAwaitingReconciliationGauge,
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
    return _observed_dispatch(dispatcher.dispatch_one, metrics) is not None


def _observed_dispatch(
    dispatch: Callable[[], DispatchOutcome | None], metrics: ExecutionWorkerMetrics | None
) -> DispatchOutcome | None:
    started = time.perf_counter()
    with start_span("execution.dispatch") as span:
        outcome = dispatch()
        if outcome is None:
            # Nothing was due: the exporter drops this trace (one per idle poll otherwise).
            mark_idle(span)
        else:
            set_attributes(span, {"agentpay.dispatch.outcome": outcome.value})
    if outcome is not None and metrics is not None:
        metrics.observe_dispatch(outcome.value, time.perf_counter() - started)
    return outcome


# ---- M6-05: execution dispatch on the event path (ADR-143; DATA_MODEL §20.8) ----------------

AWAITING_RECONCILIATION_REFRESH_SECONDS: Final = 30.0
"""ADR-144 (5): the awaiting-reconciliation gauge is refreshed at most this often."""
CONSUMER_LAG_REFRESH_SECONDS: Final = 30.0
CONSUMER_OPEN_RETRY_SECONDS: Final = 30.0
"""While the broker cannot be reached at start, the consumer is opened again this often, in a
background thread, so the poll path never waits for it (F-108)."""


class ExecutionEventSource(Protocol):
    """The ``execution-dispatch`` consumer as the loop sees it."""

    def poll_once(self, timeout_seconds: float) -> ConsumeOutcome | None: ...

    def take_claimed(self) -> DispatchedExecution | None: ...


@dataclass(frozen=True)
class ExecutionDispatchEvents:
    """The consumer base over the broker, with the handler whose claim the loop dispatches."""

    consumer: EventConsumer[SqlExecutionClaimTransaction]
    handler: ExecutionRequestedHandler
    broker: BrokerConsumer
    dead_letters: DlqWriter

    def poll_once(self, timeout_seconds: float) -> ConsumeOutcome | None:
        return self.consumer.poll_once(timeout_seconds)

    def take_claimed(self) -> DispatchedExecution | None:
        return self.handler.take_claimed()

    def close(self) -> None:
        """Leave the group (no commit) and flush the DLQ producer."""
        self.broker.close()
        self.dead_letters.close()


class ExecutionEventLoop:
    """The execution-worker loop with the event path (ADR-143). Each ``step``:

    - no consumer yet, or the startup probe has not accepted: one M5 iteration, then one poll
      interval of waiting when it was idle (exactly ``run_execution_worker``);
    - otherwise ``poll(timeout = poll interval)``, or ``0`` right after any work, as M5 runs
      again at once after a dispatch. A ``PROCESSED`` event whose inbox transaction leased a row
      → the call and settle for that row (the offset is already committed). No message → one M5
      iteration. Any other outcome dispatches nothing.

    The M5 iteration also runs whenever one poll interval has passed without one, so a steady
    stream of messages never starves the poll: TX-R retries and rows whose event was lost are
    dispatched only by it, and PostgreSQL stays the source of truth (ADR-051)."""

    def __init__(
        self,
        dispatcher: ExecutionDispatcher,
        events: Callable[[], ExecutionEventSource | None],
        stop: threading.Event,
        *,
        poll_interval_seconds: float,
        metrics: ExecutionWorkerMetrics | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._dispatcher = dispatcher
        self._events = events
        self._stop = stop
        self._poll_interval = poll_interval_seconds
        self._metrics = metrics
        self._monotonic = monotonic
        self._last_poll_iteration = monotonic()
        self._worked = False

    def _poll_iteration(self) -> bool:
        self._last_poll_iteration = self._monotonic()
        return execution_iteration(self._dispatcher, self._stop, self._metrics)

    def step(self) -> None:
        events = self._events()
        if events is None or not self._dispatcher.simulator_accepted:
            self._worked = self._poll_iteration()
            if not self._worked:
                self._stop.wait(self._poll_interval)
            return
        outcome = events.poll_once(0.0 if self._worked else self._poll_interval)
        claimed = events.take_claimed()
        if outcome is None:
            self._worked = self._poll_iteration()
            return
        if outcome is ConsumeOutcome.PROCESSED and claimed is not None:
            _observed_dispatch(lambda: self._dispatcher.dispatch_claimed(claimed), self._metrics)
        self._worked = True
        if self._monotonic() - self._last_poll_iteration >= self._poll_interval:
            self._poll_iteration()

    def run(self, housekeeping: Callable[[], None] = lambda: None) -> None:
        """Steps until ``stop`` is set. Any exception that reaches here is a bug and ends the
        process, as in ``run_execution_worker``."""
        while not self._stop.is_set():
            housekeeping()
            self.step()


class Periodic:
    """Runs ``action`` on the first call and then at most once per ``interval_seconds``. A
    failing action is logged by class name (never its message) and tried again next interval."""

    def __init__(
        self,
        interval_seconds: float,
        action: Callable[[], None],
        *,
        monotonic: Callable[[], float] = time.monotonic,
        failure_log: str = "execution_worker.periodic_failed",
    ) -> None:
        self._interval = interval_seconds
        self._action = action
        self._monotonic = monotonic
        self._failure_log = failure_log
        self._next: float | None = None

    def __call__(self) -> None:
        now = self._monotonic()
        if self._next is not None and now < self._next:
            return
        self._next = now + self._interval
        try:
            self._action()
        except Exception as error:  # observability only: never stops dispatch
            execution_logger.warning(self._failure_log, extra={"error_class": type(error).__name__})


class BackgroundOpener[T]:
    """Opens a resource (the broker consumer) in a daemon thread, retrying every
    ``retry_seconds`` until it opens or ``stop`` is set; ``get`` hands it to the loop thread.
    Only the loop thread uses the resource after that."""

    def __init__(
        self,
        open_resource: Callable[[], T],
        stop: threading.Event,
        *,
        retry_seconds: float,
        close: Callable[[T], None],
        failure_log: str,
    ) -> None:
        self._open = open_resource
        self._stop = stop
        self._retry_seconds = retry_seconds
        self._close = close
        self._failure_log = failure_log
        self._lock = threading.Lock()
        self._value: T | None = None
        self._thread = threading.Thread(target=self._run, name="background-opener", daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                value = self._open()
            except Exception as error:  # any failure to open is retried; the poll path runs
                execution_logger.warning(
                    self._failure_log, extra={"error_class": type(error).__name__}
                )
                self._stop.wait(self._retry_seconds)
                continue
            with self._lock:
                self._value = value
            return

    def start(self) -> None:
        self._thread.start()

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)

    def is_alive(self) -> bool:
        return self._thread.is_alive()

    def get(self) -> T | None:
        with self._lock:
            return self._value

    def close(self) -> None:
        """Close the resource if it opened. An open still in progress is abandoned (daemon)."""
        with self._lock:
            value, self._value = self._value, None
        if value is not None:
            self._close(value)


def open_execution_events(
    settings: Settings,
    dispatcher_policy: DispatchPolicy,
    engine: sa.Engine,
    consumer_metrics: ConsumerMetrics,
    stop: threading.Event,
) -> ExecutionDispatchEvents:
    """The ``execution-dispatch`` consumer: creates the topics if missing, joins the group.
    Raises when the broker cannot be reached (``BackgroundOpener`` retries)."""
    broker = BrokerConsumer.open(settings, EXECUTION_DISPATCH_CONSUMER, [Topic.EXECUTIONS])
    handler = ExecutionRequestedHandler(clock=SystemClock(), policy=dispatcher_policy)
    dead_letters = DlqWriter.from_settings(settings)

    def wait(seconds: float) -> None:
        # A retry or DLQ backoff ends early on SIGTERM; the consumer then returns STOPPED.
        stop.wait(seconds)

    consumer = EventConsumer(
        consumer_name=EXECUTION_DISPATCH_CONSUMER,
        handler=handler,
        store=SqlExecutionInboxStore(engine),
        source=broker,
        dead_letters=dead_letters,
        metrics=consumer_metrics,
        clock=SystemClock(),
        rng=random.SystemRandom(),
        sleep=wait,
        max_attempts=settings.consumer_max_attempts,
        should_stop=stop.is_set,
    )
    return ExecutionDispatchEvents(
        consumer=consumer, handler=handler, broker=broker, dead_letters=dead_letters
    )


def _refresh_awaiting_reconciliation(
    store: SqlExecutionDispatchStore, gauge: ExecutionsAwaitingReconciliationGauge
) -> None:
    try:
        gauge.set(store.count_awaiting_reconciliation())
    except DispatchDatabaseError as error:
        # The previous value stays; the next refresh tries again.
        execution_logger.warning(
            "execution_worker.awaiting_reconciliation_unavailable",
            extra={"sqlstate": error.sqlstate},
        )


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

    store = SqlExecutionDispatchStore(
        engine,
        unit_of_work=lambda bound: ObservedSqlUnitOfWork(bound, business, name_worker_spans=True),
    )
    policy = DispatchPolicy(
        max_attempts=settings.execution_max_attempts,
        lease_seconds=settings.execution_lease_seconds,
        retry=RetryPolicy(
            base_seconds=settings.execution_retry_base_seconds,
            max_seconds=settings.execution_retry_max_seconds,
        ),
    )
    dispatcher = ExecutionDispatcher(
        store=store,
        simulator=simulator,
        clock=SystemClock(),
        ids=UuidV7Generator(),
        rng=random.SystemRandom(),
        policy=policy,
        reconciliation_counter=ReconciliationRequiredMetrics(registry),
        new_correlation_id=new_correlation_id,
        sleep=time.sleep,
    )
    # M6-05: ADR-144 (5) gauge in both modes; the consumer and its lag only with events on.
    awaiting = ExecutionsAwaitingReconciliationGauge(registry)
    refresh_awaiting = Periodic(
        AWAITING_RECONCILIATION_REFRESH_SECONDS,
        lambda: _refresh_awaiting_reconciliation(store, awaiting),
    )
    opener: BackgroundOpener[ExecutionDispatchEvents] | None = None
    if settings.execution_consume_events:
        consumer_metrics = ConsumerMetrics(
            registry, {EXECUTION_DISPATCH_CONSUMER: [Topic.EXECUTIONS.value]}
        )
        opener = BackgroundOpener(
            lambda: open_execution_events(settings, policy, engine, consumer_metrics, stop),
            stop,
            retry_seconds=CONSUMER_OPEN_RETRY_SECONDS,
            close=lambda events: events.close(),
            failure_log="execution_worker.consumer_unavailable",
        )
    _start_metrics(registry, settings, execution_logger)
    execution_logger.info(
        "execution_worker.started",
        extra={
            "poll_interval_seconds": settings.execution_poll_interval_seconds,
            "consume_events": settings.execution_consume_events,
        },
    )
    try:
        if opener is None:
            # EXECUTION_CONSUME_EVENTS=false: the M5 loop, plus the gauge refresh.
            def iteration() -> bool:
                refresh_awaiting()
                return execution_iteration(dispatcher, stop, worker_metrics)

            run_execution_worker(iteration, settings.execution_poll_interval_seconds, stop)
        else:
            events_opener = opener
            opener.start()

            def refresh_lag() -> None:
                events = events_opener.get()
                if events is not None:
                    events.broker.refresh_lag(consumer_metrics)

            refresh_consumer_lag = Periodic(
                CONSUMER_LAG_REFRESH_SECONDS,
                refresh_lag,
                failure_log="execution_worker.consumer_lag_failed",
            )

            def housekeeping() -> None:
                refresh_awaiting()
                refresh_consumer_lag()

            ExecutionEventLoop(
                dispatcher,
                events_opener.get,
                stop,
                poll_interval_seconds=settings.execution_poll_interval_seconds,
                metrics=worker_metrics,
            ).run(housekeeping)
    finally:
        if opener is not None:
            opener.close()
        simulator.close()
        engine.dispose()
        if provider is not None:
            shutdown_tracing(provider)
        execution_logger.info("execution_worker.stopped")


if __name__ == "__main__":
    main()
