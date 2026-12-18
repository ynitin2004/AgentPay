"""Failure-injection tier: the same real, bootstrapped, migrated PostgreSQL as
``tests/integration`` (docs/TESTING.md §3), with the harness fixtures re-exported so this tier
needs no second harness. Run it in its own pytest process, like ``tests/concurrency``, so only
one PostgreSQL container runs at a time.
"""

from __future__ import annotations

from tests.integration.conftest import (
    _isolated_from_local_configuration,
    app,
    migrator,
    postgres,
    superuser,
)

__all__ = ["_isolated_from_local_configuration", "app", "migrator", "postgres", "superuser"]
