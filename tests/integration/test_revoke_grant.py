"""Grant revocation against real PostgreSQL as ``agentpay_app``, at use-case level (task M5-05a;
DATA_MODEL §19.9.3, §19.12; API_SPEC §17.6; ADR-115, ADR-123, ADR-134; F-12 revoke side, F-95).

Before the request deadline a revoke cancels the purchase and releases the hold once; at or past
it (ADR-134) the call applies the request expiry with step G1 and answers ``409
grant_not_revocable`` with both statuses ``EXPIRED`` — the outcome the expiry janitor gives when
it locks first. Each outcome is read back from the database.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.context import AgentContext
from agentpay.application.errors import GrantNotFoundError, GrantNotRevocableError
from agentpay.application.revoke_grant import RevokerContext
from agentpay.audit.records import audit_timestamp
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import PurchaseStatus
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore

from .test_approve_deny import DEADLINE
from .test_issue_grant import ISSUED_AT, SMALL, GrantWorld, engine, world
from .test_request_expiry import TenantStore, run_pass

__all__ = ["engine", "world"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

REVOKED_AT = ISSUED_AT + timedelta(minutes=1)


def _issued(world: GrantWorld) -> tuple[uuid.UUID, uuid.UUID]:
    request_id = world.approved()
    world.clock.current = ISSUED_AT
    grant_id = world.issue(request_id).view.grant_id
    return request_id, grant_id


def _human(world: GrantWorld, *roles: Role) -> RevokerContext:
    principal = HumanPrincipal(
        issuer="https://issuer.example.test",
        subject="revoker",
        human_principal_id=world.human_id,
        tenant_id=world.tenant_id,
        roles=frozenset(roles),
        platform_admin=False,
    )
    return RevokerContext.of_human(principal, "cid-human-revoke")


def _audit_count(world: GrantWorld) -> int:
    return len(world.all_audit_text().splitlines())


# ---- before the request deadline: CANCELLED + RELEASED once --------------------------------


def test_the_agent_revokes_cancels_and_releases_once_then_repeats_without_audit(
    world: GrantWorld,
) -> None:
    request_id, grant_id = _issued(world)
    reservation_id = world.reservation(request_id)["id"]
    assert world.reserved() == SMALL
    world.clock.current = REVOKED_AT

    view = world.revoke(grant_id)

    assert (view.grant_id, view.status) == (grant_id, GrantStatus.REVOKED)
    assert (view.request_id, view.amount_minor, view.currency) == (request_id, SMALL, "INR")
    row = world.grant(request_id)
    assert (row["status"], row["closed_at"], row["updated_at"]) == (
        "REVOKED",
        REVOKED_AT,
        REVOKED_AT,
    )
    request = world.request(request_id)
    assert (request["status"], request["updated_at"]) == ("CANCELLED", REVOKED_AT)
    reservation = world.reservation(request_id)
    assert (reservation["status"], reservation["closed_at"]) == ("RELEASED", REVOKED_AT)
    assert world.reserved() == 0
    [audit] = world.audit("grant.revoked")
    assert (audit["actor_type"], audit["actor_id"]) == ("agent", world.agent_id)
    assert (audit["resource_type"], audit["resource_id"]) == ("purchase_request", request_id)
    assert audit["metadata"] == {
        "grant_id": str(grant_id),
        "reservation_id": str(reservation_id),
        "reservation_status": "RELEASED",
        "request_status": "CANCELLED",
    }
    world.reconciled()
    count = _audit_count(world)
    world.clock.current = REVOKED_AT + timedelta(minutes=1)

    again = world.revoke(grant_id)  # naturally idempotent

    assert again.status is GrantStatus.REVOKED
    assert _audit_count(world) == count
    assert world.reserved() == 0
    assert world.grant(request_id)["closed_at"] == REVOKED_AT


@pytest.mark.parametrize("roles", [(Role.APPROVER,), (Role.TENANT_ADMIN,)], ids=str)
def test_a_human_approver_or_tenant_admin_revokes(
    world: GrantWorld, roles: tuple[Role, ...]
) -> None:
    request_id, grant_id = _issued(world)
    world.clock.current = REVOKED_AT

    world.revoke(grant_id, _human(world, *roles))

    assert world.request(request_id)["status"] == "CANCELLED"
    [audit] = world.audit("grant.revoked")
    assert (audit["actor_type"], audit["actor_id"]) == ("human", world.human_id)
    world.reconciled()


def test_a_human_without_either_role_cannot_build_a_revoker_context(world: GrantWorld) -> None:
    # A membership always has a role (tenant_memberships_has_role), so a human with neither
    # role is one with a principal row and no tenant.
    principal = HumanPrincipal(
        issuer="https://issuer.example.test",
        subject="revoker",
        human_principal_id=world.human_id,
        tenant_id=None,
        roles=frozenset(),
        platform_admin=False,
    )
    with pytest.raises(ValueError, match="tenant_admin or approver"):
        RevokerContext.of_human(principal, "cid-human-revoke")


def test_a_grant_past_its_own_ttl_but_before_the_deadline_is_still_revoked(
    world: GrantWorld,
) -> None:
    request_id, grant_id = _issued(world)
    world.clock.current = world.grant(request_id)["expires_at"] + timedelta(seconds=1)
    assert world.clock.current < DEADLINE

    view = world.revoke(grant_id)

    assert view.status is GrantStatus.REVOKED
    assert world.request(request_id)["status"] == "CANCELLED"
    assert world.reservation(request_id)["status"] == "RELEASED"
    assert world.reserved() == 0
    world.reconciled()


# ---- at or past the request deadline (ADR-134, F-95) ----------------------------------------


@pytest.mark.parametrize("after", [timedelta(0), timedelta(minutes=5)], ids=["at", "after"])
def test_a_late_revoke_expires_the_trio_and_answers_not_revocable(
    world: GrantWorld, after: timedelta
) -> None:
    request_id, grant_id = _issued(world)
    reservation_id = world.reservation(request_id)["id"]
    grant_expires_at = world.grant(request_id)["expires_at"]
    now = DEADLINE + after
    world.clock.current = now

    with pytest.raises(GrantNotRevocableError) as refused:
        world.revoke(grant_id)

    assert refused.value.code == "grant_not_revocable"
    assert refused.value.grant_status is GrantStatus.EXPIRED
    assert refused.value.request_status is PurchaseStatus.EXPIRED
    row = world.grant(request_id)
    assert (row["status"], row["closed_at"]) == ("EXPIRED", now)
    assert world.request(request_id)["status"] == "EXPIRED"
    reservation = world.reservation(request_id)
    assert (reservation["status"], reservation["closed_at"]) == ("EXPIRED", now)
    assert world.reserved() == 0
    assert world.audit("grant.revoked") == []
    rows = world.audit("grant.expired", "purchase_request.expired", "reservation.expired")
    by_action = {row["action"]: row for row in rows}
    assert sorted(by_action) == ["grant.expired", "purchase_request.expired", "reservation.expired"]
    assert all(row["actor_type"] == "system" for row in rows)
    assert by_action["grant.expired"]["metadata"] == {
        "grant_id": str(grant_id),
        "expires_at": audit_timestamp(grant_expires_at),
    }
    expired = by_action["purchase_request.expired"]["metadata"]
    assert expired == {
        "from_status": "AUTHORIZED",
        "expires_at": audit_timestamp(DEADLINE),
        "reservation_id": str(reservation_id),
        "reservation_status": "EXPIRED",
        "source": "revoke_call",
        "grant_id": str(grant_id),
    }
    world.reconciled()
    count = _audit_count(world)

    with pytest.raises(GrantNotRevocableError) as again:  # a retry writes nothing
        world.revoke(grant_id)

    assert (again.value.grant_status, again.value.request_status) == (
        GrantStatus.EXPIRED,
        PurchaseStatus.EXPIRED,
    )
    assert _audit_count(world) == count
    assert world.reserved() == 0


def test_janitor_first_then_revoke_gives_the_same_outcome(world: GrantWorld) -> None:
    request_id, grant_id = _issued(world)
    world.clock.current = DEADLINE
    store = TenantStore(SqlPurchaseRequestExpiryStore(world.engine), {world.tenant_id})
    assert run_pass(store, DEADLINE).expired == 1
    count = _audit_count(world)

    with pytest.raises(GrantNotRevocableError) as refused:
        world.revoke(grant_id)

    assert (refused.value.grant_status, refused.value.request_status) == (
        GrantStatus.EXPIRED,
        PurchaseStatus.EXPIRED,
    )
    assert _audit_count(world) == count
    assert world.grant(request_id)["status"] == "EXPIRED"
    assert world.reserved() == 0
    world.reconciled()


# ---- refusals that change nothing ------------------------------------------------------------


def test_a_claimed_grant_is_not_revocable_and_nothing_changes(world: GrantWorld) -> None:
    request_id, grant_id = _issued(world)
    claimed_at = ISSUED_AT + timedelta(seconds=5)
    world.conn.execute(
        "UPDATE agentpay.authorization_grants SET status = 'CLAIMED', claimed_at = %s,"
        " updated_at = %s WHERE id = %s",
        (claimed_at, claimed_at, grant_id),
    )
    world.conn.execute(
        "UPDATE agentpay.purchase_requests SET status = 'EXECUTING', updated_at = %s WHERE id = %s",
        (claimed_at, request_id),
    )
    before = (world.grant(request_id), world.request(request_id), world.reserved())
    world.clock.current = REVOKED_AT

    with pytest.raises(GrantNotRevocableError) as refused:
        world.revoke(grant_id)

    assert refused.value.grant_status is GrantStatus.CLAIMED
    assert refused.value.request_status is PurchaseStatus.EXECUTING
    assert (world.grant(request_id), world.request(request_id), world.reserved()) == before
    assert world.audit("grant.revoked") == []


def test_another_agents_grant_another_tenants_and_an_unknown_id_are_not_found(
    world: GrantWorld, engine: sa.Engine, app: psycopg.Connection
) -> None:
    request_id, grant_id = _issued(world)
    other = GrantWorld(engine, app)
    sibling = RevokerContext.of_agent(
        AgentContext(world.tenant_id, uuid.uuid4(), uuid.uuid4(), "cid-sibling")
    )
    world.clock.current = REVOKED_AT

    for context, target in (
        (sibling, grant_id),  # same tenant, not the bound agent
        (RevokerContext.of_agent(other.agent), grant_id),  # another tenant's agent
        (_human(other, Role.APPROVER), grant_id),  # another tenant's approver
        (RevokerContext.of_agent(world.agent), uuid.uuid4()),  # unknown
    ):
        with pytest.raises(GrantNotFoundError):
            world.revoke(target, context)

    assert world.grant(request_id)["status"] == "ISSUED"
    assert world.request(request_id)["status"] == "AUTHORIZED"
