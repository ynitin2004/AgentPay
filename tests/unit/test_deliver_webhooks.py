"""The attempt use case over fakes (task M8-06c; DATA_MODEL §22.7 S2/S3; API_SPEC §21.6.3, §21.8.2).

Signing (current only, both during the overlap, current only after it), the secret-unavailable
path (no request sent, F-130), the outcome each attempt records, the metric each one counts, the
skip for a disabled endpoint, and the loop's rule of claiming no more rows than free send slots.
The SQL store and the real client are covered by the integration and client tests.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from agentpay.application.deliver_webhooks import (
    AttemptRecord,
    ClaimBatch,
    ClaimedDelivery,
    EndpointSnapshot,
    RecordResult,
    SealedSigningSecret,
    SendResult,
    WebhookAttemptLoop,
    WebhookDeliverer,
    WebhookSecretUnavailable,
)
from agentpay.domain.secret import Secret
from agentpay.events.webhook_delivery import DeliveryFailure, DeliveryStatus, EndpointStatus
from agentpay.events.webhooks import (
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    HEADER_WEBHOOK_ID,
    presented_signatures,
    verify_signature,
)

NOW = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
CURRENT = Secret("whsec_" + "A" * 43)
PREVIOUS = Secret("whsec_" + "B" * 43)
CURRENT_ID = uuid.uuid4()
PREVIOUS_ID = uuid.uuid4()
BODY = '{"webhook_schema_version":1,"event_id":"x"}'


class FixedClock:
    def __init__(self, now: datetime = NOW) -> None:
        self.value = now

    def now(self) -> datetime:
        return self.value


class MidRandom:
    def uniform(self, a: float, b: float) -> float:
        return (a + b) / 2


class FakeOpener:
    def __init__(self, unavailable: frozenset[uuid.UUID] = frozenset()) -> None:
        self.unavailable = unavailable
        self.opened: list[uuid.UUID] = []

    def open(
        self, *, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, sealed: SealedSigningSecret
    ) -> Secret:
        self.opened.append(sealed.secret_id)
        if sealed.secret_id in self.unavailable:
            raise WebhookSecretUnavailable("not loaded")
        return CURRENT if sealed.secret_id == CURRENT_ID else PREVIOUS


class FakeSender:
    def __init__(self, result: SendResult) -> None:
        self.result = result
        self.sent: list[tuple[str, bytes, Mapping[str, str]]] = []

    def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult:
        self.sent.append((url, body, dict(headers)))
        return self.result


class FakeStore:
    def __init__(self, result: RecordResult = RecordResult.RECORDED) -> None:
        self.result = result
        self.records: list[AttemptRecord] = []
        self.batches: list[ClaimBatch] = []
        self.limits: list[int] = []

    def claim_due(self, *, now: datetime, lease_seconds: int, limit: int) -> ClaimBatch:
        self.limits.append(limit)
        return self.batches.pop(0) if self.batches else ClaimBatch(0, ())

    def record_attempt(self, record: AttemptRecord) -> RecordResult:
        self.records.append(record)
        return self.result

    def pending_backlog(self, *, now: datetime) -> tuple[int, float]:
        return 3, 42.0


class FakeMetrics:
    def __init__(self) -> None:
        self.attempts: list[str] = []
        self.completed: list[tuple[str, int]] = []
        self.backlog: tuple[int, float] | None = None

    def record_attempt(self, result: str) -> None:
        self.attempts.append(result)

    def record_completed(self, status: str, count: int = 1) -> None:
        self.completed.append((status, count))

    def set_backlog(self, *, pending: int, oldest_age_seconds: float) -> None:
        self.backlog = (pending, oldest_age_seconds)


def _endpoint(
    *,
    previous_expires_at: datetime | None = None,
    status: EndpointStatus = EndpointStatus.ACTIVE,
) -> EndpointSnapshot:
    current = (
        None
        if status is EndpointStatus.DISABLED
        else SealedSigningSecret(CURRENT_ID, b"c" * 77, "local")
    )
    previous = (
        None
        if previous_expires_at is None
        else SealedSigningSecret(PREVIOUS_ID, b"p" * 77, "local")
    )
    return EndpointSnapshot(
        url="https://hooks.example.com/in",
        status=status,
        current=current,
        previous=previous,
        previous_expires_at=previous_expires_at,
    )


def _claimed(attempt_count: int = 1, endpoint: EndpointSnapshot | None = None) -> ClaimedDelivery:
    return ClaimedDelivery(
        delivery_id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        endpoint_id=uuid.uuid4(),
        event_id=uuid.uuid4(),
        attempt_count=attempt_count,
        body=BODY,
        endpoint=endpoint if endpoint is not None else _endpoint(),
    )


def _deliverer(
    sender: FakeSender,
    store: FakeStore | None = None,
    opener: FakeOpener | None = None,
    metrics: FakeMetrics | None = None,
) -> WebhookDeliverer:
    return WebhookDeliverer(
        store=store if store is not None else FakeStore(),
        sender=sender,
        secrets=opener if opener is not None else FakeOpener(),
        clock=FixedClock(),
        rng=MidRandom(),
        metrics=metrics if metrics is not None else FakeMetrics(),
        lease_seconds=30,
    )


OK = SendResult(failure=None, response_status=200)
REFUSED = SendResult(failure=DeliveryFailure.CONNECTION_FAILED, response_status=None)


def _verifies(headers: Mapping[str, str], secret: Secret) -> bool:
    return verify_signature(
        [secret],
        timestamp=headers[HEADER_TIMESTAMP],
        signature=headers[HEADER_SIGNATURE],
        raw_body=BODY.encode(),
        now=int(NOW.timestamp()),
    )


def test_success_signs_with_current_secret_and_records_succeeded() -> None:
    sender, store, metrics = FakeSender(OK), FakeStore(), FakeMetrics()
    claimed = _claimed()
    assert _deliverer(sender, store, metrics=metrics).attempt(claimed) is RecordResult.RECORDED
    [(url, body, headers)] = sender.sent
    assert url == "https://hooks.example.com/in"
    assert body == BODY.encode()
    assert headers[HEADER_WEBHOOK_ID] == str(claimed.event_id)
    assert headers[HEADER_TIMESTAMP] == str(int(NOW.timestamp()))
    assert len(presented_signatures(headers[HEADER_SIGNATURE])) == 1
    assert _verifies(headers, CURRENT)
    [record] = store.records
    assert record.status is DeliveryStatus.SUCCEEDED
    assert record.claimed_attempt_count == 1
    assert record.response_status == 200
    assert record.failure is None
    assert record.next_attempt_at is None
    assert metrics.attempts == ["succeeded"]
    assert metrics.completed == [("SUCCEEDED", 1)]


def test_overlap_signs_with_both_secrets_current_first() -> None:
    sender = FakeSender(OK)
    claimed = _claimed(endpoint=_endpoint(previous_expires_at=NOW + timedelta(minutes=5)))
    _deliverer(sender).attempt(claimed)
    headers = sender.sent[0][2]
    assert len(presented_signatures(headers[HEADER_SIGNATURE])) == 2
    assert _verifies(headers, CURRENT)
    assert _verifies(headers, PREVIOUS)


def test_expired_previous_secret_no_longer_signs() -> None:
    sender, opener = FakeSender(OK), FakeOpener()
    claimed = _claimed(endpoint=_endpoint(previous_expires_at=NOW))
    _deliverer(sender, opener=opener).attempt(claimed)
    headers = sender.sent[0][2]
    assert len(presented_signatures(headers[HEADER_SIGNATURE])) == 1
    assert not _verifies(headers, PREVIOUS)
    assert opener.opened == [CURRENT_ID]


@pytest.mark.parametrize("unavailable", [CURRENT_ID, PREVIOUS_ID])
def test_secret_unavailable_sends_nothing_and_counts_as_a_failed_attempt(
    unavailable: uuid.UUID,
) -> None:
    sender, store, metrics = FakeSender(OK), FakeStore(), FakeMetrics()
    claimed = _claimed(endpoint=_endpoint(previous_expires_at=NOW + timedelta(minutes=1)))
    opener = FakeOpener(frozenset({unavailable}))
    _deliverer(sender, store, opener, metrics).attempt(claimed)
    assert sender.sent == []
    [record] = store.records
    assert record.status is DeliveryStatus.PENDING
    assert record.failure is DeliveryFailure.SECRET_UNAVAILABLE
    assert record.response_status is None
    assert metrics.attempts == ["secret_unavailable"]


@pytest.mark.parametrize(
    ("attempt", "delay"),
    [(1, 30), (2, 120), (3, 600), (4, 1_800), (5, 3_600), (6, 10_800), (7, 21_600)],
)
def test_failed_attempt_schedules_the_contract_delay(attempt: int, delay: int) -> None:
    store, metrics = FakeStore(), FakeMetrics()
    _deliverer(FakeSender(REFUSED), store, metrics=metrics).attempt(_claimed(attempt))
    [record] = store.records
    assert record.status is DeliveryStatus.PENDING
    assert record.failure is DeliveryFailure.CONNECTION_FAILED
    # MidRandom gives the jitter band's centre, factor 1.0.
    assert record.next_attempt_at == NOW + timedelta(seconds=delay)
    assert metrics.completed == []


def test_eighth_failure_is_dead() -> None:
    store, metrics = FakeStore(), FakeMetrics()
    _deliverer(FakeSender(REFUSED), store, metrics=metrics).attempt(_claimed(8))
    [record] = store.records
    assert record.status is DeliveryStatus.DEAD
    assert record.next_attempt_at is None
    assert metrics.completed == [("DEAD", 1)]


@pytest.mark.parametrize("result", [RecordResult.FENCED, RecordResult.RECORDED_ON_CANCELLED])
def test_late_or_cancelled_record_counts_no_completion(result: RecordResult) -> None:
    metrics = FakeMetrics()
    outcome = _deliverer(FakeSender(OK), FakeStore(result), metrics=metrics).attempt(_claimed())
    assert outcome is result
    assert metrics.attempts == ["succeeded"]
    assert metrics.completed == []


def test_disabled_endpoint_is_skipped_without_send_or_record() -> None:
    sender, store = FakeSender(OK), FakeStore()
    claimed = _claimed(endpoint=_endpoint(status=EndpointStatus.DISABLED))
    assert _deliverer(sender, store).attempt(claimed) is None
    assert sender.sent == []
    assert store.records == []


def test_claim_counts_swept_final_leases_as_dead() -> None:
    store, metrics = FakeStore(), FakeMetrics()
    store.batches.append(ClaimBatch(expired_final_leases=2, claimed=()))
    assert _deliverer(FakeSender(OK), store, metrics=metrics).claim(5) == ()
    assert store.limits == [5]
    assert metrics.completed == [("DEAD", 2)]


def test_refresh_backlog_sets_the_gauges() -> None:
    metrics = FakeMetrics()
    _deliverer(FakeSender(OK), metrics=metrics).refresh_backlog()
    assert metrics.backlog == (3, 42.0)


class BlockingSender:
    def __init__(self) -> None:
        self.release = threading.Event()
        self.started = threading.Semaphore(0)

    def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult:
        self.started.release()
        self.release.wait(5)
        return OK


def test_loop_claims_no_more_than_free_send_slots() -> None:
    store = FakeStore()
    store.batches.extend(
        [ClaimBatch(0, tuple(_claimed() for _ in range(2))), ClaimBatch(0, (_claimed(),))]
    )
    sender = BlockingSender()
    deliverer = WebhookDeliverer(
        store=store,
        sender=sender,
        secrets=FakeOpener(),
        clock=FixedClock(),
        rng=MidRandom(),
        metrics=FakeMetrics(),
        lease_seconds=30,
    )
    with ThreadPoolExecutor(max_workers=3) as executor:
        loop = WebhookAttemptLoop(
            deliverer, executor, threading.Event(), concurrency=3, poll_interval_seconds=0.01
        )
        assert loop.step() == 2
        assert loop.step() == 1
        assert loop.step() == 0  # every slot busy: no claim at all
        assert store.limits == [3, 1]
        sender.release.set()
        assert loop.wait_idle(5)
    assert len(store.records) == 3
