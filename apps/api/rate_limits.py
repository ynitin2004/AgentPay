"""Per-principal rate limits on the ``/v1`` routes (ADR-145, API_SPEC §18, ARCHITECTURE §17).

The check is §1.6 step 3a: it runs in the authentication dependency right after a principal
is verified and before any access, media-type, idempotency, validation, lookup or state check,
and before the use case opens a transaction. So forbidden calls count, and a limited call
changes nothing: no key consumed, no audit or security-event row (one per ``429`` would
amplify the flood).

The class is a property of the matched route (method and path template), never of the body.
Limits and classes are code constants. ``check_route_classes`` refuses to build an app with a
``/v1`` route that has no class, so a route added later must be given one in the same change.

Counting goes through a ``FixedWindowCounter`` (built by the composition root from
``agentpay.infrastructure.rate_limit``). ``None`` from it means the limiter is unavailable:
``authority_grant`` then fails closed (``503 rate_limit_unavailable``) and the other classes
fail open with a counter and a WARNING at most once a minute per process (ADR-145 (4)).
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from enum import StrEnum
from typing import Final, Protocol

from fastapi.routing import APIRoute, iter_route_contexts
from starlette.routing import BaseRoute

from agentpay.application.context import RequestOrigin
from agentpay.domain.problem_details import ProblemCode, ProblemDetails
from agentpay.identity.principals import AgentPrincipal, HumanPrincipal
from agentpay.observability.metrics import RateLimitMetrics
from apps.api.errors import ProblemError

logger = logging.getLogger("agentpay.api.rate_limit")


class RateLimitClass(StrEnum):
    AUTHORITY_GRANT = "authority_grant"
    AUTHORITY_REMOVAL = "authority_removal"
    PURCHASE_CREATE = "purchase_create"
    READ = "read"


LIMITS: Final[Mapping[RateLimitClass, int]] = {
    RateLimitClass.AUTHORITY_GRANT: 60,
    RateLimitClass.AUTHORITY_REMOVAL: 60,
    RateLimitClass.PURCHASE_CREATE: 60,
    RateLimitClass.READ: 600,
}
"""Calls per principal per 60 s window (ADR-145 (2), accepted by the user)."""

FAILS_CLOSED: Final = frozenset({RateLimitClass.AUTHORITY_GRANT})
"""An outage must not become a way to hand out authority without a limit (ADR-145 (4))."""

PRINCIPAL_TYPES: Final = ("agent", "human")
LIMITED_PREFIX: Final = "/v1"

_GRANT = RateLimitClass.AUTHORITY_GRANT
_REMOVAL = RateLimitClass.AUTHORITY_REMOVAL
_READ = RateLimitClass.READ

ROUTE_CLASSES: Final[Mapping[tuple[str, str], RateLimitClass]] = {
    # authority_grant (7 before M8; 8 with the webhook create below)
    ("POST", "/v1/tenants"): _GRANT,
    ("POST", "/v1/agents"): _GRANT,
    ("PATCH", "/v1/agents/{agent_id}"): _GRANT,
    ("PUT", "/v1/agents/{agent_id}/policies"): _GRANT,
    ("POST", "/v1/purchase-requests/{request_id}/approve"): _GRANT,
    ("POST", "/v1/purchase-requests/{request_id}/authorization"): _GRANT,
    ("POST", "/v1/authorizations/{grant_id}/execute"): _GRANT,
    # authority_removal (4 before M8; 6 with the webhook disable and rotate below)
    ("POST", "/v1/purchase-requests/{request_id}/deny"): _REMOVAL,
    ("POST", "/v1/authorizations/{grant_id}/revoke"): _REMOVAL,
    ("POST", "/v1/agents/{agent_id}/revoke"): _REMOVAL,
    ("POST", "/v1/agents/{agent_id}/credentials/rotate"): _REMOVAL,
    # purchase_create (1)
    ("POST", "/v1/purchase-requests"): RateLimitClass.PURCHASE_CREATE,
    # read (12 before M8; 15 with the webhook reads below)
    ("GET", "/v1/agents"): _READ,
    ("GET", "/v1/agents/me"): _READ,
    ("GET", "/v1/agents/{agent_id}"): _READ,
    ("GET", "/v1/agents/{agent_id}/policies/current"): _READ,
    ("GET", "/v1/agents/{agent_id}/policies/versions"): _READ,
    ("GET", "/v1/purchase-requests"): _READ,
    ("GET", "/v1/purchase-requests/{request_id}"): _READ,
    ("GET", "/v1/approvals"): _READ,
    ("GET", "/v1/executions/{execution_id}"): _READ,
    # M7 (API_SPEC §19.6).
    ("GET", "/v1/audit-events"): _READ,
    ("GET", "/v1/humans/me"): _READ,
    # M8 (API_SPEC §20.4).
    ("GET", "/v1/agents/me/allowed-merchants"): _READ,
    # M8 webhook endpoints (API_SPEC §21.11.3, ADR-181 (3)). Create fails closed: it opens a
    # channel that carries tenant data out; disable and rotate stay possible during an outage.
    ("POST", "/v1/webhook-endpoints"): _GRANT,
    ("POST", "/v1/webhook-endpoints/{webhook_endpoint_id}/disable"): _REMOVAL,
    ("POST", "/v1/webhook-endpoints/{webhook_endpoint_id}/rotate-secret"): _REMOVAL,
    ("GET", "/v1/webhook-endpoints"): _READ,
    ("GET", "/v1/webhook-endpoints/{webhook_endpoint_id}"): _READ,
    ("GET", "/v1/webhook-endpoints/{webhook_endpoint_id}/deliveries"): _READ,
}
"""API_SPEC §18.2, §19.6, §20.4 and §21.11.3: eight + six + one + fifteen = the 30 ``/v1``
routes."""

RATE_LIMITED_DETAIL: Final = (
    "Too many requests. Retry after the number of seconds in the Retry-After header."
)
RATE_LIMIT_UNAVAILABLE_DETAIL: Final = (
    "Rate limiting is temporarily unavailable. "
    "Retry after the number of seconds in the Retry-After header."
)
UNAVAILABLE_RETRY_AFTER: Final = "1"
WARNING_INTERVAL_SECONDS: Final = 60.0


class WindowCountView(Protocol):
    @property
    def count(self) -> int: ...

    @property
    def retry_after_seconds(self) -> int: ...


class FixedWindowCounter(Protocol):
    """``agentpay.infrastructure.rate_limit.RedisWindowCounter`` or ``MemoryWindowCounter``."""

    def increment(
        self, limit_class: str, principal_kind: str, principal_id: uuid.UUID
    ) -> WindowCountView | None: ...


def is_limited_path(path: str) -> bool:
    return path == LIMITED_PREFIX or path.startswith(LIMITED_PREFIX + "/")


def route_class(method: str, path_template: str) -> RateLimitClass:
    """The class of a matched ``/v1`` route. ``LookupError`` for a route with none: a
    programming error that ``check_route_classes`` keeps out of a built app."""
    try:
        return ROUTE_CLASSES[(method.upper(), path_template)]
    except KeyError:
        raise LookupError("this /v1 route has no rate-limit class") from None


def route_methods(routes: Iterable[BaseRoute]) -> list[tuple[str, str]]:
    """Every ``(method, path template)`` an app serves under ``/v1``, one entry per method."""
    found: list[tuple[str, str]] = []
    # FastAPI keeps included routers as branches; iter_route_contexts flattens them into the
    # effective routes with their full paths, as matching sees them.
    for context in iter_route_contexts(list(routes)):
        path = context.path
        if not isinstance(path, str) or not is_limited_path(path):
            continue
        if not isinstance(context.original_route, APIRoute):
            raise ValueError(f"{path} is not an API route, so it has no rate-limit class")
        found.extend((method, path) for method in sorted(context.methods or ()))
    return found


def check_route_classes(routes: Iterable[BaseRoute]) -> None:
    """Refuse an app whose ``/v1`` routes and ``ROUTE_CLASSES`` differ in either direction
    (API_SPEC §18.2: every route is in exactly one class)."""
    served = route_methods(routes)
    duplicated = sorted({entry for entry in served if served.count(entry) > 1})
    missing = sorted(set(served) - ROUTE_CLASSES.keys())
    stale = sorted(ROUTE_CLASSES.keys() - set(served))
    if duplicated or missing or stale:
        raise ValueError(
            "rate-limit classes do not match the /v1 routes: "
            f"served twice {duplicated}, no class {missing}, no route {stale}"
        )


def _counted_identity(principal: AgentPrincipal | HumanPrincipal) -> tuple[str, uuid.UUID] | None:
    """The bucket owner from the verified principal only (ADR-145 (1), T-23): the agent ID,
    never the credential ID, so rotation does not reset the count; or the human principal ID.
    A verified human with no principal row holds no role, so every limited route refuses it
    with ``403``; it has no ID to count by and is not limited (API_SPEC §18 has no reading
    for it; reported with M6-06)."""
    if isinstance(principal, AgentPrincipal):
        return "agent", principal.agent_id
    if principal.human_principal_id is None:
        return None
    return "human", principal.human_principal_id


class RateLimiter:
    """§1.6 step 3a. ``counter`` ``None`` is the ``disabled`` backend: the step is skipped."""

    def __init__(
        self,
        counter: FixedWindowCounter | None,
        metrics: RateLimitMetrics,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._counter = counter
        self._metrics = metrics
        self._monotonic = monotonic
        self._warning_lock = threading.Lock()
        self._last_warning: float | None = None

    @property
    def enabled(self) -> bool:
        return self._counter is not None

    def check(
        self,
        method: str,
        path_template: str,
        principal: AgentPrincipal | HumanPrincipal,
        origin: RequestOrigin,
    ) -> None:
        """Return to let the call continue, or raise ``ProblemError`` (``429`` or ``503``)."""
        if self._counter is None:
            return
        limit_class = route_class(method, path_template)
        identity = _counted_identity(principal)
        if identity is None:
            return
        kind, principal_id = identity
        counted = self._counter.increment(limit_class.value, kind, principal_id)
        if counted is None:
            self._unavailable(limit_class, origin)
            return
        if counted.count > LIMITS[limit_class]:
            self._metrics.record_limited(limit_class.value, kind)
            raise _problem(
                ProblemCode.RATE_LIMITED,
                429,
                RATE_LIMITED_DETAIL,
                origin,
                str(counted.retry_after_seconds),
            )

    def _unavailable(self, limit_class: RateLimitClass, origin: RequestOrigin) -> None:
        refused = limit_class in FAILS_CLOSED
        self._metrics.record_unavailable(limit_class.value, "refused" if refused else "allowed")
        self._warn(limit_class)
        if refused:
            raise _problem(
                ProblemCode.RATE_LIMIT_UNAVAILABLE,
                503,
                RATE_LIMIT_UNAVAILABLE_DETAIL,
                origin,
                UNAVAILABLE_RETRY_AFTER,
            )

    def _warn(self, limit_class: RateLimitClass) -> None:
        now = self._monotonic()
        with self._warning_lock:
            last = self._last_warning
            if last is not None and now - last < WARNING_INTERVAL_SECONDS:
                return
            self._last_warning = now
        logger.warning(
            "rate_limit.unavailable",
            extra={
                "rate_limit_class": limit_class.value,
                "outcome": "refused" if limit_class in FAILS_CLOSED else "allowed",
            },
        )


def _problem(
    code: ProblemCode, status: int, detail: str, origin: RequestOrigin, retry_after: str
) -> ProblemError:
    # Only the §2.1 members: no limit, count, class, window or principal (API_SPEC §18.4).
    return ProblemError(
        ProblemDetails(
            code=code, status=status, detail=detail, correlation_id=origin.correlation_id
        ),
        headers={"Retry-After": retry_after},
    )
