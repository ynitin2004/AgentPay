"""Concurrency tier: the same real, bootstrapped, migrated PostgreSQL as ``tests/integration``.

The fixtures are the integration harness's own (docs/TESTING.md §3), re-exported so this tier
needs no second harness. Running both tiers in one session starts one container per tier.
"""

from __future__ import annotations

from tests.integration.conftest import (
    _isolated_from_local_configuration,
    migrator,
    postgres,
)

__all__ = ["_isolated_from_local_configuration", "migrator", "postgres"]
