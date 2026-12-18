"""Tenant status (DATA_MODEL §8.3, API_SPEC §7.3): created ``ACTIVE``, no transitions in M1."""

from __future__ import annotations

from enum import StrEnum


class TenantStatus(StrEnum):
    ACTIVE = "ACTIVE"
    """The only M1 state, mirrored by ``tenants_status_valid``."""
