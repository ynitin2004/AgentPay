"""Which authority a human endpoint requires, and whether a human principal holds it.

API_SPEC §3.5 R14, R15 and §4.2. Authority is the server-side state on ``HumanPrincipal``
(membership roles, the ``platform_admin`` flag), never a token claim (ADR-056, ADR-057).
The platform-admin flag gives no tenant authority, and a tenant role gives no platform
authority (API_SPEC §3.1).

Principal-type checks (agent on a human endpoint, R12/R13) are not here: they belong to the
request-level access check, which calls ``check_human_authority`` once it has a human.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from agentpay.identity.principals import HumanPrincipal, Role

INSUFFICIENT_ROLE = "insufficient_role"


class HumanAuthority(StrEnum):
    TENANT_ADMIN = "tenant_admin"
    """Agent administration in the principal's own tenant (M1), policy administration (M2)."""
    APPROVER = "approver"
    """The approval queue in the principal's own tenant (M4)."""
    PLATFORM_ADMIN = "platform_admin"
    """``POST /v1/tenants`` and internal endpoints. No tenant's resources."""


_ROLE_FOR: dict[HumanAuthority, Role] = {
    HumanAuthority.TENANT_ADMIN: Role.TENANT_ADMIN,
    HumanAuthority.APPROVER: Role.APPROVER,
}


@dataclass(frozen=True, slots=True)
class HumanAccessDecision:
    required: HumanAuthority
    allowed: bool
    problem_code: str | None
    """``insufficient_role`` when refused (``403``); ``None`` when allowed."""


def check_human_authority(
    principal: HumanPrincipal, required: HumanAuthority
) -> HumanAccessDecision:
    if required is HumanAuthority.PLATFORM_ADMIN:
        allowed = principal.platform_admin
    else:
        allowed = principal.tenant_id is not None and _ROLE_FOR[required] in principal.roles
    return HumanAccessDecision(
        required=required, allowed=allowed, problem_code=None if allowed else INSUFFICIENT_ROLE
    )
