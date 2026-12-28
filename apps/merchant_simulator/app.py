"""The simulator's HTTP API (API_SPEC §17.12).

Every ``/v1`` route passes one guard before FastAPI sees the request: route match (unknown
routes fall through to ``404``/``405``), body size, bearer token and per-route principal, then
media type. Doing this ahead of FastAPI's body parsing means an unauthenticated caller gets
``401`` rather than a ``422`` describing its body.
"""

from __future__ import annotations

import asyncio
import hmac
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from fastapi import FastAPI, Path, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import BaseRoute, Match, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from apps.merchant_simulator.settings import SimulatorSettings
from apps.merchant_simulator.store import (
    DEFAULT_TIMEOUT_DELAY_MS,
    Answered,
    Binding,
    BindingMismatch,
    ExecutionRecord,
    Scenario,
    ScenarioOutcome,
    Store,
    Unavailable,
)
from apps.merchant_simulator.tracing import NATIVE_TELEMETRY_OFF, ServerSpans

PROBLEM_MEDIA_TYPE = "application/problem+json"
PROBLEM_TYPE_PREFIX = "urn:agentpay-simulator:problem:"
MAX_BODY_BYTES = 64 * 1024
MAX_AUTHORIZATION_LENGTH = 1024
MAX_AMOUNT_MINOR = 2**53 - 1
MERCHANT_ID_PATTERN = r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"
_WWW_AUTHENTICATE = {"WWW-Authenticate": 'Bearer realm="agentpay-simulator"'}

_TITLES = {
    "unauthenticated": "Unauthenticated",
    "invalid_credential": "Invalid credential",
    "forbidden": "Forbidden",
    "not_found": "Not found",
    "method_not_allowed": "Method not allowed",
    "execution_binding_mismatch": "Execution binding mismatch",
    "payload_too_large": "Payload too large",
    "unsupported_media_type": "Unsupported media type",
    "validation_error": "Validation error",
    "temporarily_unavailable": "Temporarily unavailable",
    "http_error": "HTTP error",
    "internal_error": "Internal error",
}


class Principal(StrEnum):
    SERVICE = "service"
    ADMIN = "admin"


def problem_response(
    status: int,
    code: str,
    detail: str,
    *,
    headers: Mapping[str, str] | None = None,
    extensions: Mapping[str, Any] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = dict(extensions or {})
    body.update(
        {
            "type": PROBLEM_TYPE_PREFIX + code.replace("_", "-"),
            "title": _TITLES.get(code, "Error"),
            "status": status,
            "detail": detail,
            "code": code,
        }
    )
    return JSONResponse(body, status_code=status, media_type=PROBLEM_MEDIA_TYPE, headers=headers)


# ---- transport schemas --------------------------------------------------------------------

MerchantId = Annotated[StrictStr, Field(min_length=1, max_length=64, pattern=MERCHANT_ID_PATTERN)]


class ExecutionCall(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_id: uuid.UUID
    merchant_id: MerchantId
    amount_minor: Annotated[StrictInt, Field(ge=1, le=MAX_AMOUNT_MINOR)]
    currency: Literal["INR", "USD"]


class ScenarioBody(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    outcome: Literal["SUCCESS", "TRANSIENT", "PERMANENT", "TIMEOUT"]
    times: Annotated[StrictInt, Field(ge=1, le=1000)] | None = None
    delay_ms: Annotated[StrictInt, Field(ge=1000, le=120_000)] | None = None

    @model_validator(mode="after")
    def _delay_only_with_timeout(self) -> ScenarioBody:
        if self.delay_ms is not None and self.outcome != "TIMEOUT":
            raise ValueError("delay_ms is accepted only with outcome TIMEOUT")
        return self


def _timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _call_body(record: ExecutionRecord, replayed: bool) -> dict[str, Any]:
    return {
        "execution_id": str(record.execution_id),
        "outcome": None if record.outcome is None else record.outcome.value,
        "simulator_reference": record.simulator_reference,
        "decline_code": record.decline_code,
        "merchant_id": record.binding.merchant_id,
        "amount_minor": record.binding.amount_minor,
        "currency": record.binding.currency,
        "recorded_at": _timestamp(record.recorded_at),
        "replayed": replayed,
    }


def _record_body(record: ExecutionRecord) -> dict[str, Any]:
    return {
        "execution_id": str(record.execution_id),
        "merchant_id": record.binding.merchant_id,
        "amount_minor": record.binding.amount_minor,
        "currency": record.binding.currency,
        "outcome": None if record.outcome is None else record.outcome.value,
        "simulator_reference": record.simulator_reference,
        "decline_code": record.decline_code,
        "effect_count": record.effect_count,
        "request_count": record.request_count,
        "first_seen_at": _timestamp(record.first_seen_at),
        "recorded_at": _timestamp(record.recorded_at),
    }


def _scenario_body(scenario: Scenario) -> dict[str, Any]:
    # `times` is the number of consulting calls the scenario still applies to.
    return {
        "merchant_id": scenario.merchant_id,
        "outcome": scenario.outcome.value,
        "times": scenario.remaining_calls,
        "delay_ms": scenario.delay_ms,
        "updated_at": _timestamp(scenario.updated_at),
    }


# ---- authentication and request guard -------------------------------------------------------


class Tokens:
    """The two operator tokens, compared in constant time (ADR-121)."""

    def __init__(self, service: str, admin: str) -> None:
        self._service = service.encode("utf-8")
        self._admin = admin.encode("utf-8")

    def identify(self, header_value: str) -> Principal | None:
        scheme, _, token = header_value.partition(" ")
        if scheme.lower() != "bearer" or not token or len(header_value) > MAX_AUTHORIZATION_LENGTH:
            return None
        presented = token.encode("utf-8", "replace")
        # Both comparisons always run, so timing does not say which token was close.
        is_service = hmac.compare_digest(presented, self._service)
        is_admin = hmac.compare_digest(presented, self._admin)
        if is_service:
            return Principal.SERVICE
        if is_admin:
            return Principal.ADMIN
        return None


_BOTH = frozenset({Principal.SERVICE, Principal.ADMIN})
_SERVICE_ONLY = frozenset({Principal.SERVICE})
_ADMIN_ONLY = frozenset({Principal.ADMIN})

ROUTE_PRINCIPALS: Mapping[tuple[str, str], frozenset[Principal]] = {
    ("POST", "/v1/executions"): _SERVICE_ONLY,
    ("GET", "/v1/executions/{execution_id}"): _BOTH,
    ("PUT", "/v1/admin/scenarios/{merchant_id}"): _ADMIN_ONLY,
    ("GET", "/v1/admin/scenarios"): _ADMIN_ONLY,
    ("DELETE", "/v1/admin/scenarios/{merchant_id}"): _ADMIN_ONLY,
}


def _matched_route(routes: list[BaseRoute], scope: Scope) -> Route | None:
    for route in routes:
        match, _ = route.matches(scope)
        if match is Match.FULL and isinstance(route, Route):
            return route
    return None


def _declared_length(headers: Headers) -> int | None:
    value = headers.get("content-length")
    if value is None or not value.isdigit():
        return None
    return int(value)


class RequestGuard:
    def __init__(self, app: ASGIApp, *, routes: list[BaseRoute], tokens: Tokens) -> None:
        self.app = app
        self.routes = routes
        self.tokens = tokens

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        route = _matched_route(self.routes, scope)
        if route is None or not route.path.startswith("/v1/"):
            # Unknown routes fall through to 404/405; outside /v1 is only the OpenAPI document.
            await self.app(scope, receive, send)
            return
        # Starlette answers HEAD on GET routes; it must pass the same guard. A /v1 route missing
        # from ROUTE_PRINCIPALS opens to nobody (fail closed).
        method = "GET" if scope["method"] == "HEAD" else scope["method"]
        allowed = ROUTE_PRINCIPALS.get((method, route.path), frozenset())

        headers = Headers(scope=scope)
        declared = _declared_length(headers)
        if declared is not None and declared > MAX_BODY_BYTES:
            await self._too_large(scope, receive, send)
            return

        authorizations = headers.getlist("authorization")
        if not authorizations:
            response = problem_response(
                401,
                "unauthenticated",
                "An Authorization header is required.",
                headers=_WWW_AUTHENTICATE,
            )
            await response(scope, receive, send)
            return
        principal = self.tokens.identify(authorizations[0]) if len(authorizations) == 1 else None
        if principal is None:
            response = problem_response(
                401,
                "invalid_credential",
                "The credential is not valid.",
                headers=_WWW_AUTHENTICATE,
            )
            await response(scope, receive, send)
            return
        if principal not in allowed:
            response = problem_response(
                403, "forbidden", "This credential does not open this route."
            )
            await response(scope, receive, send)
            return

        if scope["method"] in ("POST", "PUT"):
            media_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                response = problem_response(
                    415, "unsupported_media_type", "The body must be application/json."
                )
                await response(scope, receive, send)
                return

        chunks: list[bytes] = []
        received = 0
        final: Message | None = None
        while True:
            message = await receive()
            if message["type"] != "http.request":
                final = message
                break
            chunk = message.get("body", b"")
            received += len(chunk)
            if received > MAX_BODY_BYTES:
                await self._too_large(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        replay: list[Message] = [{"type": "http.request", "body": b"".join(chunks)}]
        if final is not None:
            replay[0]["more_body"] = True
            replay.append(final)

        async def receive_buffered() -> Message:
            if replay:
                return replay.pop(0)
            return await receive()

        await self.app(scope, receive_buffered, send)

    @staticmethod
    async def _too_large(scope: Scope, receive: Receive, send: Send) -> None:
        response = problem_response(
            413,
            "payload_too_large",
            f"The request body exceeds the limit of {MAX_BODY_BYTES} bytes.",
            extensions={"max_bytes": MAX_BODY_BYTES},
        )
        await response(scope, receive, send)


# ---- error handlers --------------------------------------------------------------------------


async def _validation_error(_: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)  # noqa: S101 -- registered for this type  # nosec B101
    errors = [
        {
            "location": [str(part) for part in item.get("loc", ())],
            "message": str(item.get("msg", "")),
            "type": str(item.get("type", "")),
        }
        for item in exc.errors()
    ]
    return problem_response(
        422,
        "validation_error",
        "The request does not match the schema.",
        extensions={"errors": errors},
    )


async def _http_error(_: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)  # noqa: S101 -- registered for this type  # nosec B101
    if exc.status_code == 404:
        return problem_response(404, "not_found", "No such resource.")
    if exc.status_code == 405:
        return problem_response(405, "method_not_allowed", "The method is not allowed here.")
    if exc.status_code >= 500:
        return problem_response(500, "internal_error", "An unexpected error occurred.")
    return problem_response(exc.status_code, "http_error", "The request was refused.")


async def _internal_error(_: Request, __: Exception) -> JSONResponse:
    return problem_response(500, "internal_error", "An unexpected error occurred.")


# ---- application -----------------------------------------------------------------------------


def create_app(settings: SimulatorSettings, store: Store) -> FastAPI:
    app = FastAPI(
        title="AgentPay merchant simulator",
        description="Synthetic merchant for AgentPay Gateway. Simulation only; no money moves.",
        version="1",
        docs_url=None,
        redoc_url=None,
        # FastAPI's native OpenTelemetry is on by default and records the raw path, exception
        # messages and stack traces; ServerSpans below is the only instrumentation (M6-07).
        telemetry=NATIVE_TELEMETRY_OFF,
    )
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(Exception, _internal_error)

    @app.post("/v1/executions")
    async def perform_execution(call: ExecutionCall) -> Response:
        result = await run_in_threadpool(
            store.record_call,
            call.execution_id,
            Binding(call.merchant_id, call.amount_minor, call.currency),
        )
        if isinstance(result, BindingMismatch):
            return problem_response(
                409,
                "execution_binding_mismatch",
                "This execution_id is recorded with a different merchant, amount or currency.",
            )
        if isinstance(result, Unavailable):
            return problem_response(
                503,
                "temporarily_unavailable",
                "The simulated merchant is temporarily unavailable.",
                headers={"Retry-After": "1"},
            )
        assert isinstance(result, Answered)  # noqa: S101 -- CallResult is a closed union  # nosec B101
        if result.delay_ms is not None:
            # The outcome is already committed: this is the lost-response case (ADR-052).
            await asyncio.sleep(result.delay_ms / 1000)
        return JSONResponse(_call_body(result.record, result.replayed))

    @app.get("/v1/executions/{execution_id}")
    async def read_execution(execution_id: uuid.UUID) -> Response:
        record = await run_in_threadpool(store.get_execution, execution_id)
        if record is None:
            return problem_response(404, "not_found", "No such execution.")
        return JSONResponse(_record_body(record))

    @app.put("/v1/admin/scenarios/{merchant_id}")
    async def put_scenario(
        merchant_id: Annotated[str, Path(min_length=1, max_length=64, pattern=MERCHANT_ID_PATTERN)],
        body: ScenarioBody,
    ) -> Response:
        outcome = ScenarioOutcome(body.outcome)
        delay_ms = body.delay_ms
        if outcome is ScenarioOutcome.TIMEOUT and delay_ms is None:
            delay_ms = DEFAULT_TIMEOUT_DELAY_MS
        scenario = await run_in_threadpool(
            store.put_scenario, merchant_id, outcome, body.times, delay_ms
        )
        return JSONResponse(_scenario_body(scenario))

    @app.get("/v1/admin/scenarios")
    async def list_scenarios() -> Response:
        scenarios = await run_in_threadpool(store.list_scenarios)
        return JSONResponse({"data": [_scenario_body(item) for item in scenarios]})

    @app.delete("/v1/admin/scenarios/{merchant_id}", status_code=204)
    async def delete_scenario(
        merchant_id: Annotated[str, Path(min_length=1, max_length=64, pattern=MERCHANT_ID_PATTERN)],
    ) -> Response:
        await run_in_threadpool(store.delete_scenario, merchant_id)
        return Response(status_code=204)

    tokens = Tokens(
        settings.service_token.get_secret_value(), settings.admin_token.get_secret_value()
    )
    app.add_middleware(RequestGuard, routes=app.router.routes, tokens=tokens)
    # Outermost (M6-07): a guard refusal is traced too. No-op unless tracing is configured.
    app.add_middleware(ServerSpans)
    return app
