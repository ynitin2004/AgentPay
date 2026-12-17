"""The application role's SQLAlchemy engine."""

from __future__ import annotations

import sqlalchemy as sa

from agentpay.infrastructure.settings import Settings


def create_app_engine(settings: Settings) -> sa.Engine:
    """Engine connecting as ``agentpay_app``. ``READ COMMITTED`` everywhere in M1: races are
    closed by row locks and conditional updates, never by isolation level (DATA_MODEL §1)."""
    return sa.create_engine(
        settings.app_database_url(),
        isolation_level="READ COMMITTED",
        pool_pre_ping=True,
    )
