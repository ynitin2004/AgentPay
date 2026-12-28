"""Webhook delivery states, attempt outcomes and the retry schedule (API_SPEC §21.1, §21.8.2;
DATA_MODEL §22.4; M8-06d)."""

from __future__ import annotations

import pytest

from agentpay.events.webhook_delivery import (
    DELIVERY_TRANSITIONS,
    ENDPOINT_TRANSITIONS,
    MAX_ATTEMPTS,
    RETRY_DELAYS_SECONDS,
    TERMINAL_DELIVERY_STATUSES,
    DeliveryFailure,
    DeliveryStatus,
    EndpointStatus,
    can_transition,
    classify_response,
    resolve_attempt,
    retry_delay_seconds,
)


def test_failure_codes_equal_the_database_check() -> None:
    # webhook_deliveries_last_failure_valid (DATA_MODEL §22.3).
    assert {f.value for f in DeliveryFailure} == {
        "timeout", "dns_failed", "address_not_allowed", "connection_failed", "tls_failed",
        "redirect_not_followed", "non_2xx_response", "secret_unavailable",
    }  # fmt: skip


def test_statuses_equal_the_database_check() -> None:
    assert {s.value for s in DeliveryStatus} == {"PENDING", "SUCCEEDED", "DEAD", "CANCELLED"}
    assert {s.value for s in EndpointStatus} == {"ACTIVE", "DISABLED"}


@pytest.mark.parametrize("terminal", sorted(TERMINAL_DELIVERY_STATUSES))
def test_terminal_deliveries_never_reopen(terminal: DeliveryStatus) -> None:
    assert DELIVERY_TRANSITIONS[terminal] == frozenset()
    for target in DeliveryStatus:
        assert not can_transition(terminal, target)


def test_pending_moves_to_every_status() -> None:
    for target in DeliveryStatus:
        assert can_transition(DeliveryStatus.PENDING, target)


def test_disabled_endpoint_is_terminal() -> None:
    assert ENDPOINT_TRANSITIONS[EndpointStatus.DISABLED] == frozenset()
    assert ENDPOINT_TRANSITIONS[EndpointStatus.ACTIVE] == {EndpointStatus.DISABLED}


def test_the_published_schedule() -> None:
    assert MAX_ATTEMPTS == 8
    assert RETRY_DELAYS_SECONDS == (30, 120, 600, 1800, 3600, 10800, 21600)
    # About 10 h 42 min in total at the midpoint (§21.7 note).
    assert sum(RETRY_DELAYS_SECONDS) == 38_550


@pytest.mark.parametrize("attempt", range(1, 8))
def test_jitter_band_is_plus_or_minus_ten_percent(attempt: int) -> None:
    base = RETRY_DELAYS_SECONDS[attempt - 1]
    assert retry_delay_seconds(attempt, 0.0) == pytest.approx(base * 0.9)
    assert retry_delay_seconds(attempt, 0.5) == pytest.approx(base)
    assert retry_delay_seconds(attempt, 1.0) == pytest.approx(base * 1.1)


@pytest.mark.parametrize("attempt", [0, 8, 9, -1, True])
def test_no_delay_after_the_eighth_or_before_the_first(attempt: int) -> None:
    with pytest.raises(ValueError, match="failed_attempt"):
        retry_delay_seconds(attempt, 0.5)


@pytest.mark.parametrize("value", [-0.01, 1.01, float("nan"), float("inf"), True, "0.5"])
def test_the_random_value_is_a_unit_number(value: object) -> None:
    with pytest.raises(ValueError, match="unit_random"):
        retry_delay_seconds(1, value)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("status", "failure"),
    [
        (200, None),
        (204, None),
        (299, None),
        (301, DeliveryFailure.REDIRECT_NOT_FOLLOWED),
        (302, DeliveryFailure.REDIRECT_NOT_FOLLOWED),
        (399, DeliveryFailure.REDIRECT_NOT_FOLLOWED),
        (100, DeliveryFailure.NON_2XX_RESPONSE),
        (400, DeliveryFailure.NON_2XX_RESPONSE),
        (410, DeliveryFailure.NON_2XX_RESPONSE),
        (500, DeliveryFailure.NON_2XX_RESPONSE),
        (599, DeliveryFailure.NON_2XX_RESPONSE),
    ],
)
def test_classify_response(status: int, failure: DeliveryFailure | None) -> None:
    assert classify_response(status) is failure


@pytest.mark.parametrize("status", [99, 600, 0, True])
def test_classify_response_refuses_non_statuses(status: int) -> None:
    with pytest.raises(ValueError):
        classify_response(status)


@pytest.mark.parametrize("attempt", range(1, 9))
def test_success_on_any_attempt_succeeds(attempt: int) -> None:
    resolution = resolve_attempt(attempt, None, 0.5)
    assert resolution.status is DeliveryStatus.SUCCEEDED
    assert resolution.retry_after_seconds is None


@pytest.mark.parametrize("attempt", range(1, 8))
def test_failure_before_the_eighth_schedules_a_retry(attempt: int) -> None:
    resolution = resolve_attempt(attempt, DeliveryFailure.TIMEOUT, 0.5)
    assert resolution.status is DeliveryStatus.PENDING
    assert resolution.retry_after_seconds == pytest.approx(RETRY_DELAYS_SECONDS[attempt - 1])


def test_the_eighth_failure_is_dead() -> None:
    resolution = resolve_attempt(8, DeliveryFailure.NON_2XX_RESPONSE, 0.5)
    assert resolution.status is DeliveryStatus.DEAD
    assert resolution.retry_after_seconds is None


@pytest.mark.parametrize("attempt", [0, 9])
def test_attempt_count_is_one_to_eight(attempt: int) -> None:
    with pytest.raises(ValueError):
        resolve_attempt(attempt, None, 0.5)


def test_an_unknown_failure_is_refused() -> None:
    with pytest.raises(ValueError):
        resolve_attempt(1, "boom", 0.5)  # type: ignore[arg-type]
