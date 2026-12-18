"""The application role's SQLAlchemy engine."""

from __future__ import annotations

import sqlalchemy as sa

from agentpay.infrastructure.settings import Settings


def create_app_engine(settings: Settings) -> sa.Engine:
    """Engine connecting as ``agentpay_app``. ``READ COMMITTED`` everywhere in M1: races are
    closed by row locks and conditional updates, never by isolation level (DATA_MODEL §1).

    ``hide_parameters``: a database error's text would otherwise list every bound value of the
    statement, such as a ``credential_hash`` or a mistyped value from a request (QA-M1-18-2),
    and authentication logs those errors at ERROR.
    """
    return sa.create_engine(
        settings.app_database_url(),
        isolation_level="READ COMMITTED",
        pool_pre_ping=True,
        hide_parameters=True,
    )
