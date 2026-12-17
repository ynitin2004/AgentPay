"""Process entrypoint: ``uv run python -m apps.api.main`` from the repository root."""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI

from agentpay.infrastructure.settings import Settings
from agentpay.observability.logging import configure_logging
from apps.api.app import create_app


def build_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    configure_logging(settings.log_level)
    return create_app(settings)


def main() -> None:
    settings = Settings()
    # log_config=None keeps uvicorn from replacing the JSON handler; its access log is off
    # because RequestContextMiddleware writes one line per request with the correlation ID.
    uvicorn.run(
        build_app(settings),
        host=settings.api_host,
        port=settings.api_port,
        log_config=None,
        access_log=False,
    )


if __name__ == "__main__":
    main()
