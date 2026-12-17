"""Process entrypoint: ``uv run python -m apps.api.main`` from the repository root."""

from __future__ import annotations

import logging

import uvicorn
from fastapi import FastAPI

from agentpay.infrastructure.credential_keyring import credential_keyring_from_settings
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.settings import Settings
from agentpay.observability.logging import configure_logging
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
)

logger = logging.getLogger("agentpay.api.startup")


def build_app(settings: Settings | None = None) -> FastAPI:
    """Build the API process's application, or refuse to start.

    Fails closed before serving anything: a missing or unsafe credential pepper raises
    ``CredentialPepperConfigurationError`` (ADR-060, FAILURE_MATRIX F-30), and a missing
    application-role password raises ``MissingDatabaseCredentialError``.
    """
    settings = settings or Settings()
    configure_logging(settings.log_level)
    keyring = credential_keyring_from_settings(settings)
    engine = create_app_engine(settings)
    uow_factory = sql_unit_of_work_factory(engine)
    # One registry for the three authentication counters (ADR-070); /metrics is M6-07.
    metrics = authentication_metrics()
    # Human tokens have no verifier until M1-16, so every JWT request is answered 503
    # (DATA_MODEL §6, "Key missing"); agent authentication and /healthz are unaffected.
    logger.warning("startup.human_authentication_unavailable")
    return create_app(
        settings,
        agent_auth=agent_auth_services(
            uow_factory,
            keyring,
            metrics.security_events,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
        ),
        identity_admin=identity_admin_services(
            uow_factory, keyring, metrics.rejection_record_failures
        ),
    )


def main() -> None:
    settings = Settings()
    # log_config=None keeps uvicorn from replacing the JSON handler; its access log is off
    # because RequestContextMiddleware writes one line per request with the correlation ID.
    # proxy_headers=False: the socket peer is the only client address source until M9-02
    # decides proxy trust; uvicorn's default would let a local caller set it with
    # X-Forwarded-For (ADR-068).
    uvicorn.run(
        build_app(settings),
        host=settings.api_host,
        port=settings.api_port,
        log_config=None,
        access_log=False,
        proxy_headers=False,
    )


if __name__ == "__main__":
    main()
