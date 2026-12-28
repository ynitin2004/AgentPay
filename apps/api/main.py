"""Process entrypoint: ``uv run python -m apps.api.main`` from the repository root."""

from __future__ import annotations

import logging

import uvicorn
from fastapi import FastAPI

from agentpay.domain.secret import Secret
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import credential_keyring_from_settings
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.observed_unit_of_work import (
    business_metric_catalogue,
    observed_unit_of_work_factory,
)
from agentpay.infrastructure.db.repositories import SqlAuditEventReader
from agentpay.infrastructure.grant_keyring import grant_keyring_from_settings
from agentpay.infrastructure.jwt_verifier import (
    UnconfiguredTokenVerifier,
    human_token_verifier_from_settings,
)
from agentpay.infrastructure.settings import Settings
from agentpay.infrastructure.webhook_secret_box import (
    WebhookSecretBox,
    webhook_secret_box_from_values,
)
from agentpay.observability.logging import configure_logging
from agentpay.observability.metrics import BusinessMetrics, HttpMetrics
from agentpay.observability.tracing import configure_tracing, shutdown_tracing
from apps.api.app import (
    agent_auth_services,
    audit_services,
    authentication_metrics,
    create_app,
    grant_services,
    identity_admin_services,
    policy_services,
    purchase_services,
    rate_limiter,
    webhook_services,
)

logger = logging.getLogger("agentpay.api.startup")


def build_app(settings: Settings | None = None) -> FastAPI:
    """Build the API process's application, or refuse to start.

    Fails closed before serving anything: a missing or unsafe credential pepper raises
    ``CredentialPepperConfigurationError`` (ADR-060, FAILURE_MATRIX F-30); unusable human-token
    settings, or no key when hosted, raise ``HumanJwtConfigurationError`` (ADR-061,
    DATA_MODEL §6); a missing application-role password raises
    ``MissingDatabaseCredentialError``; and missing or unsafe grant hash keys raise
    ``GrantKeyConfigurationError`` (ADR-124, F-92); and a ``hosted`` environment with a
    rate-limit backend other than ``redis`` is refused by ``Settings`` and again by
    ``RateLimitConfigurationError`` (ADR-145 (5), F-110); and a missing or malformed webhook
    encryption key or key ID, or in ``hosted`` one equal to the local-only literal, the pepper
    or the grant key, raises ``WebhookKeyConfigurationError`` (ADR-179, F-129). Without a
    human-token key in ``local`` or ``test`` the process starts, logs a WARNING, and answers
    every JWT ``503`` (DATA_MODEL §6, "Key missing").
    """
    settings = settings or Settings()
    configure_logging(settings.log_level)
    keyring = credential_keyring_from_settings(settings)
    human_verifier = human_token_verifier_from_settings(settings, SystemClock())
    if isinstance(human_verifier, UnconfiguredTokenVerifier):
        # Agent authentication and /healthz are unaffected; operators look for this line.
        logger.warning("startup.human_authentication_unavailable")
    engine = create_app_engine(settings)
    # Missing or unsafe grant hash keys refuse to start (ADR-124, F-92). Checked after the
    # settings above so their refusals keep their order.
    grant_keyring = grant_keyring_from_settings(settings)
    # One registry per process (ADR-070): the authentication counters, then the M6-07 HTTP and
    # purchase-path families on the same registry, all exposed by GET /metrics.
    metrics = authentication_metrics()
    business = BusinessMetrics(metrics.registry, business_metric_catalogue())
    # Counts committed audit records by action (ADR-152); otherwise the plain unit of work.
    uow_factory = observed_unit_of_work_factory(engine, business)
    # ADR-179, F-129: a missing, malformed or (hosted) reused webhook encryption key refuses to
    # start. Checked after the grant keys so their refusals keep their order.
    webhook_box = webhook_secret_box(settings)
    # ADR-145: always built; the disabled backend skips step 3a. Redis is not contacted here,
    # so the API starts while it is down and each class then fails open or closed.
    limiter = rate_limiter(settings, metrics)
    if not limiter.enabled:
        logger.warning("startup.rate_limiting_disabled")
    return create_app(
        settings,
        agent_auth=agent_auth_services(
            uow_factory,
            keyring,
            metrics.security_events,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
            human_verifier=human_verifier,
        ),
        identity_admin=identity_admin_services(
            uow_factory, keyring, metrics.rejection_record_failures, metrics.security_events
        ),
        policies=policy_services(
            uow_factory, metrics.rejection_record_failures, metrics.security_events
        ),
        purchases=purchase_services(
            uow_factory,
            metrics.rejection_record_failures,
            metrics.security_events,
            reservation_ttl_seconds=settings.reservation_ttl_seconds,
        ),
        grants=grant_services(
            uow_factory,
            grant_keyring,
            metrics.rejection_record_failures,
            metrics.security_events,
            grant_ttl_seconds=settings.grant_ttl_seconds,
        ),
        http_metrics=HttpMetrics(metrics.registry),
        limiter=limiter,
        audits=audit_services(
            uow_factory,
            SqlAuditEventReader(engine),
            metrics.rejection_record_failures,
            metrics.security_events,
        ),
        webhooks=webhook_services(
            uow_factory,
            webhook_box,
            metrics.rejection_record_failures,
            metrics.security_events,
            local_hosts=settings.webhook_local_host_names,
        ),
    )


def webhook_secret_box(settings: Settings) -> WebhookSecretBox:
    """The sealing box, or ``WebhookKeyConfigurationError`` (ADR-179, DATA_MODEL §22.5). When
    hosted, the key must differ from the local-only literal (always refused by the box), the
    credential pepper and the grant hash key; the message names the setting, never a value."""
    refused: dict[str, bytes] = {}
    if settings.credential_pepper is not None:
        refused["the credential pepper"] = settings.credential_pepper.get_secret_value().encode()
    if settings.grant_hash_key is not None:
        refused["the grant hash key"] = settings.grant_hash_key.get_secret_value().encode()
    key = settings.webhook_encryption_key
    return webhook_secret_box_from_values(
        None if key is None else Secret(key.get_secret_value()),
        settings.webhook_encryption_key_id,
        hosted=settings.environment == "hosted",
        refused_when_hosted=refused,
    )


def main() -> None:
    settings = Settings()
    app = build_app(settings)
    # Off (no-op) unless OTEL_EXPORTER_OTLP_ENDPOINT is set (M6-07). After build_app, so the
    # JSON log handler exists; before serving, so the first request is traced.
    provider = configure_tracing("agentpay-api")
    # log_config=None keeps uvicorn from replacing the JSON handler; its access log is off
    # because RequestContextMiddleware writes one line per request with the correlation ID.
    # proxy_headers=False: the socket peer is the only client address source until M9-02
    # decides proxy trust; uvicorn's default would let a local caller set it with
    # X-Forwarded-For (ADR-068).
    try:
        uvicorn.run(
            app,
            host=settings.api_host,
            port=settings.api_port,
            log_config=None,
            access_log=False,
            proxy_headers=False,
        )
    finally:
        if provider is not None:
            shutdown_tracing(provider)


if __name__ == "__main__":
    main()
