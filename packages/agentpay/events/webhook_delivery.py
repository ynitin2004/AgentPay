"""Webhook delivery states, the attempt contract and the retry schedule (API_SPEC §21.1, §21.8.2;
DATA_MODEL §22.4; ADR-186).

Pure: the sender (M8-06c) applies these rules inside its fenced updates; the database ``CHECK``s
and triggers of DATA_MODEL §22.3 are the backstop. The jitter is a pure function of a random
value the caller supplies, so the schedule is testable without a random source.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final


class EndpointStatus(StrEnum):
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"


class DeliveryStatus(StrEnum):
    PENDING = "PENDING"
    SUCCEEDED = "SUCCEEDED"
    DEAD = "DEAD"
    CANCELLED = "CANCELLED"


TERMINAL_DELIVERY_STATUSES: Final = frozenset(
    {DeliveryStatus.SUCCEEDED, DeliveryStatus.DEAD, DeliveryStatus.CANCELLED}
)

DELIVERY_TRANSITIONS: Final[Mapping[DeliveryStatus, frozenset[DeliveryStatus]]] = MappingProxyType(
    {
        # PENDING -> PENDING is a failed attempt with attempts left (retry scheduled).
        DeliveryStatus.PENDING: frozenset(
            {
                DeliveryStatus.PENDING,
                DeliveryStatus.SUCCEEDED,
                DeliveryStatus.DEAD,
                DeliveryStatus.CANCELLED,
            }
        ),
        DeliveryStatus.SUCCEEDED: frozenset(),
        DeliveryStatus.DEAD: frozenset(),
        DeliveryStatus.CANCELLED: frozenset(),
    }
)
"""§21.1: terminal deliveries are never reopened."""

ENDPOINT_TRANSITIONS: Final[Mapping[EndpointStatus, frozenset[EndpointStatus]]] = MappingProxyType(
    {
        EndpointStatus.ACTIVE: frozenset({EndpointStatus.DISABLED}),
        EndpointStatus.DISABLED: frozenset(),
    }
)


def can_transition(current: DeliveryStatus, target: DeliveryStatus) -> bool:
    return target in DELIVERY_TRANSITIONS[DeliveryStatus(current)]


class DeliveryFailure(StrEnum):
    """``last_failure`` values (API_SPEC §21.4.3; DATA_MODEL §22.3 ``last_failure_valid``)."""

    TIMEOUT = "timeout"
    DNS_FAILED = "dns_failed"
    ADDRESS_NOT_ALLOWED = "address_not_allowed"
    CONNECTION_FAILED = "connection_failed"
    TLS_FAILED = "tls_failed"
    REDIRECT_NOT_FOLLOWED = "redirect_not_followed"
    NON_2XX_RESPONSE = "non_2xx_response"
    # Worker-side: the row's encryption key ID is not loaded (DATA_MODEL §22.3).
    SECRET_UNAVAILABLE = "secret_unavailable"  # noqa: S105  # nosec B105 - a failure code, not a secret


MAX_ATTEMPTS: Final = 8
ATTEMPT_TIMEOUT_SECONDS: Final = 10
MAX_RESPONSE_READ_BYTES: Final = 1024
RETRY_DELAYS_SECONDS: Final = (30, 120, 600, 1_800, 3_600, 10_800, 21_600)
"""Wait after failed attempt n = 1..7 (§21.8.2); the 8th failure is ``DEAD``."""
JITTER_FRACTION: Final = 0.1


def _check_attempt(attempt_count: int) -> None:
    if type(attempt_count) is not int or not 1 <= attempt_count <= MAX_ATTEMPTS:
        raise ValueError(f"attempt_count must be an integer from 1 to {MAX_ATTEMPTS}")


def retry_delay_seconds(failed_attempt: int, unit_random: float) -> float:
    """The wait after failed attempt ``failed_attempt`` (1..7): the schedule entry times a
    factor ``0.9 + 0.2 * unit_random``, so ``unit_random`` in ``[0, 1]`` maps onto the
    ±10 % band. Seconds of wall time, never money."""
    if type(failed_attempt) is not int or not 1 <= failed_attempt < MAX_ATTEMPTS:
        raise ValueError(f"failed_attempt must be an integer from 1 to {MAX_ATTEMPTS - 1}")
    if (
        isinstance(unit_random, bool)
        or not isinstance(unit_random, int | float)
        or not math.isfinite(unit_random)
        or not 0.0 <= unit_random <= 1.0
    ):
        raise ValueError("unit_random must be a number from 0 to 1")
    factor = (1.0 - JITTER_FRACTION) + 2.0 * JITTER_FRACTION * float(unit_random)
    return RETRY_DELAYS_SECONDS[failed_attempt - 1] * factor


def classify_response(status_code: int) -> DeliveryFailure | None:
    """``None`` for a ``2xx``; a redirect is never followed (§21.8.2)."""
    if type(status_code) is not int or not 100 <= status_code <= 599:
        raise ValueError("status_code must be an HTTP status from 100 to 599")
    if 200 <= status_code <= 299:
        return None
    if 300 <= status_code <= 399:
        return DeliveryFailure.REDIRECT_NOT_FOLLOWED
    return DeliveryFailure.NON_2XX_RESPONSE


@dataclass(frozen=True, slots=True)
class AttemptResolution:
    """What S3 writes for a claimed attempt. ``retry_after_seconds`` is set only when the
    delivery stays ``PENDING``."""

    status: DeliveryStatus
    retry_after_seconds: float | None


def resolve_attempt(
    attempt_count: int, failure: DeliveryFailure | None, unit_random: float
) -> AttemptResolution:
    """The outcome of the attempt whose claim set ``attempt_count`` (1..8): success ends the
    delivery; a failure schedules a retry until the 8th, which makes it ``DEAD``."""
    _check_attempt(attempt_count)
    if failure is None:
        return AttemptResolution(DeliveryStatus.SUCCEEDED, None)
    DeliveryFailure(failure)
    if attempt_count == MAX_ATTEMPTS:
        return AttemptResolution(DeliveryStatus.DEAD, None)
    return AttemptResolution(
        DeliveryStatus.PENDING, retry_delay_seconds(attempt_count, unit_random)
    )
