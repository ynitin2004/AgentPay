"""Map every error the API can raise to an ``application/problem+json`` response."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from agentpay.domain.problem_details import PROBLEM_MEDIA_TYPE, ProblemCode, ProblemDetails
from agentpay.observability.correlation import current_correlation_id

INTERNAL_ERROR_DETAIL = "An unexpected error occurred. Quote the correlation ID when reporting it."

_CODES_BY_STATUS = {
    404: ProblemCode.NOT_FOUND,
    405: ProblemCode.METHOD_NOT_ALLOWED,
}


class ProblemError(Exception):
    """Raised by a dependency or route to answer with ``problem`` (and ``headers``)."""

    def __init__(self, problem: ProblemDetails, headers: dict[str, str] | None = None) -> None:
        super().__init__(problem.code.value)
        self.problem = problem
        self.headers = headers


def problem_response(
    problem: ProblemDetails, headers: dict[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        problem.to_dict(),
        status_code=problem.status,
        media_type=PROBLEM_MEDIA_TYPE,
        headers=headers,
    )


def internal_error_problem(correlation_id: str | None) -> ProblemDetails:
    return ProblemDetails(
        code=ProblemCode.INTERNAL_ERROR,
        status=500,
        detail=INTERNAL_ERROR_DETAIL,
        correlation_id=correlation_id,
    )


def _correlation_id(request: Request) -> str | None:
    value = getattr(request.state, "correlation_id", None)
    return value if isinstance(value, str) else current_correlation_id()


async def _http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = _CODES_BY_STATUS.get(exc.status_code, ProblemCode.HTTP_ERROR)
    if exc.status_code >= 500:
        problem = internal_error_problem(_correlation_id(request))
    else:
        problem = ProblemDetails(
            code=code,
            status=exc.status_code,
            detail=exc.detail if isinstance(exc.detail, str) else code.value,
            correlation_id=_correlation_id(request),
        )
    return problem_response(problem, headers=dict(exc.headers) if exc.headers else None)


def _describe_validation_error(error: Any) -> dict[str, Any]:
    # `input` and `ctx` are dropped on purpose: they echo caller data, which may be a secret.
    return {
        "location": [str(part) for part in error.get("loc", ())],
        "message": str(error.get("msg", "")),
        "type": str(error.get("type", "")),
    }


async def _validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    errors = [_describe_validation_error(e) for e in exc.errors()]
    problem = ProblemDetails(
        code=ProblemCode.VALIDATION_ERROR,
        status=422,
        detail=f"The request has {len(errors)} invalid field(s).",
        correlation_id=_correlation_id(request),
        extensions={"errors": errors},
    )
    return problem_response(problem)


async def _problem_error_handler(request: Request, exc: ProblemError) -> JSONResponse:
    return problem_response(exc.problem, headers=exc.headers)


def install_error_handlers(app: FastAPI) -> None:
    """Handled errors. Unhandled exceptions are converted by ``RequestContextMiddleware``."""
    app.exception_handler(StarletteHTTPException)(_http_exception_handler)
    app.exception_handler(RequestValidationError)(_validation_exception_handler)
    app.exception_handler(ProblemError)(_problem_error_handler)
