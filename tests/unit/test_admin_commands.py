"""Admin CLI use cases against in-memory fakes (task M1-17; ADR-059 (2), ADR-064, ADR-065;
DATA_MODEL §9.10, §11).

``GrantRole`` and ``SetPlatformAdmin`` are what ``scripts/agentpay_admin.py`` runs. These tests
pin the rules: one transaction, idempotent re-runs with no second record, a second tenant
refused with nothing changed, the operator audit row and the platform-admin security event
exactly as DATA_MODEL §11 lists them, and a failed record write leaving nothing behind. The
row locks and ``ON CONFLICT`` behaviour are proved against PostgreSQL in
tests/integration/test_admin_cli.py.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from identity_fakes import FakeUnitOfWork, IdentityStore, MembershipRow

from agentpay.application.errors import (
    AdminCommandRefusedError,
    MembershipInOtherTenantError,
    TenantNotFoundError,
)
from agentpay.application.grant_role import GrantRole, RoleGrant
from agentpay.application.repositories import HumanPrincipalRow
from agentpay.application.set_platform_admin import PlatformAdminChange, SetPlatformAdmin
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import (
    SECURITY_EVENT_COLUMNS,
    Actor,
    AuditRecord,
    SecurityEventReason,
    SecurityEventRecord,
)
from agentpay.identity.human_tokens import InvalidHumanIdentifierError
from agentpay.identity.principals import Role

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
ISSUER = "https://issuer.agentpay.test"
SUBJECT = "operator-seeded-human"
TENANT_A = uuid.UUID("01930000-0000-7000-8000-00000000000a")
TENANT_B = uuid.UUID("01930000-0000-7000-8000-00000000000b")
CORRELATION_ID = "0b6f1d1e-cli-correlation"


class FixedClock:
    def now(self) -> datetime:
        return NOW


class SequentialIds:
    def __init__(self) -> None:
        self.issued: list[uuid.UUID] = []

    def new_id(self) -> uuid.UUID:
        value = uuid.UUID(int=0x0193_0000_0000_7000_8000_0000_0000_0000 + len(self.issued) + 1)
        self.issued.append(value)
        return value


class CountingCounter:
    def __init__(self) -> None:
        self.reasons: list[SecurityEventReason] = []

    def increment(self, reason: SecurityEventReason) -> None:
        self.reasons.append(reason)


@pytest.fixture
def store() -> IdentityStore:
    store = IdentityStore()
    store.state.seed_tenant(TENANT_A)
    store.state.seed_tenant(TENANT_B)
    return store


def _grant(store: IdentityStore, role: Role, tenant_id: uuid.UUID = TENANT_A) -> RoleGrant:
    use_case = GrantRole(store.factory, FixedClock(), SequentialIds())
    return use_case(
        tenant_id=tenant_id,
        issuer=ISSUER,
        subject=SUBJECT,
        role=role,
        correlation_id=CORRELATION_ID,
    )


def _set_admin(
    store: IdentityStore,
    platform_admin: bool,
    counter: CountingCounter | None = None,
    subject: str = SUBJECT,
) -> PlatformAdminChange:
    use_case = SetPlatformAdmin(
        store.factory, FixedClock(), SequentialIds(), counter or CountingCounter()
    )
    return use_case(
        issuer=ISSUER,
        subject=subject,
        platform_admin=platform_admin,
        correlation_id=CORRELATION_ID,
    )


def _only_principal(store: IdentityStore) -> HumanPrincipalRow:
    (principal,) = store.state.human_principals.values()
    return principal


def _only_membership(store: IdentityStore) -> MembershipRow:
    (membership,) = store.state.memberships.values()
    return membership


# --- grant-role ------------------------------------------------------------------------------


@pytest.mark.parametrize("role", list(Role))
def test_a_first_grant_creates_the_principal_and_membership_and_one_operator_audit_row(
    store: IdentityStore, role: Role
) -> None:
    outcome = _grant(store, role)

    principal = _only_principal(store)
    membership = _only_membership(store)
    assert (principal.issuer, principal.subject, principal.platform_admin) == (
        ISSUER,
        SUBJECT,
        False,
    )
    assert membership.tenant_id == TENANT_A
    assert membership.tenant_admin is (role is Role.TENANT_ADMIN)
    assert membership.approver is (role is Role.APPROVER)
    assert store.state.audit == [
        AuditRecord(
            id=store.state.audit[0].id,
            tenant_id=TENANT_A,
            created_at=NOW,
            actor=Actor.operator(),
            action=AuditAction.MEMBERSHIP_ROLE_GRANTED,
            resource_type=ResourceType.TENANT_MEMBERSHIP,
            resource_id=membership.id,
            correlation_id=CORRELATION_ID,
            metadata={"human_principal_id": str(principal.id), "role": role.value},
        )
    ]
    assert store.state.security_events == []
    assert outcome == RoleGrant(
        human_principal_id=principal.id,
        membership_id=membership.id,
        tenant_id=TENANT_A,
        role=role,
        changed=True,
    )
    assert store.commits == 1


@pytest.mark.parametrize("role", list(Role))
def test_running_grant_role_twice_changes_nothing_and_records_nothing_more(
    store: IdentityStore, role: Role
) -> None:
    first = _grant(store, role)
    before = store.state.copy()

    second = _grant(store, role)

    assert second == RoleGrant(
        human_principal_id=first.human_principal_id,
        membership_id=first.membership_id,
        tenant_id=TENANT_A,
        role=role,
        changed=False,
    )
    assert store.state.human_principals == before.human_principals
    assert store.state.memberships == before.memberships
    assert len(store.state.audit) == 1
    assert store.state.security_events == []


def test_granting_the_second_role_sets_its_flag_and_audits_it_once(store: IdentityStore) -> None:
    _grant(store, Role.TENANT_ADMIN)

    outcome = _grant(store, Role.APPROVER)
    _grant(store, Role.APPROVER)

    membership = _only_membership(store)
    assert (membership.tenant_admin, membership.approver) == (True, True)
    assert membership.updated_at == NOW
    assert outcome.changed is True
    assert [(r.action, dict(r.metadata)["role"]) for r in store.state.audit] == [
        (AuditAction.MEMBERSHIP_ROLE_GRANTED, "tenant_admin"),
        (AuditAction.MEMBERSHIP_ROLE_GRANTED, "approver"),
    ]
    assert {r.resource_id for r in store.state.audit} == {membership.id}


@pytest.mark.parametrize("role", list(Role))
def test_granting_in_a_second_tenant_is_refused_with_no_change(
    store: IdentityStore, role: Role
) -> None:
    _grant(store, Role.TENANT_ADMIN, TENANT_A)
    before = store.state.copy()
    commits = store.commits

    with pytest.raises(MembershipInOtherTenantError):
        _grant(store, role, TENANT_B)

    assert store.state == before
    assert store.commits == commits


def test_an_unknown_tenant_is_refused_and_not_even_the_principal_is_kept(
    store: IdentityStore,
) -> None:
    with pytest.raises(TenantNotFoundError):
        _grant(store, Role.TENANT_ADMIN, uuid.UUID("01930000-0000-7000-8000-0000000000ff"))

    assert store.state.human_principals == {}
    assert store.state.memberships == {}
    assert store.state.audit == []
    assert store.commits == 0


def test_grant_role_keeps_an_existing_platform_admin_flag(store: IdentityStore) -> None:
    _set_admin(store, True)

    _grant(store, Role.APPROVER)

    assert _only_principal(store).platform_admin is True


@pytest.mark.parametrize(
    ("issuer", "subject"),
    [
        ("", SUBJECT),
        (ISSUER, ""),
        (ISSUER, "x" * 256),
        ("i" * 256, SUBJECT),
        (ISSUER, "bad\x00subject"),
        (ISSUER, "bad\nsubject"),
        (ISSUER, "lone\ud800surrogate"),
        ("issuer\x85c1", SUBJECT),
    ],
)
def test_an_unstorable_issuer_or_subject_is_refused_before_any_transaction(
    store: IdentityStore, issuer: str, subject: str
) -> None:
    grant = GrantRole(store.factory, FixedClock(), SequentialIds())
    set_admin = SetPlatformAdmin(store.factory, FixedClock(), SequentialIds(), CountingCounter())

    with pytest.raises(InvalidHumanIdentifierError):
        grant(
            tenant_id=TENANT_A,
            issuer=issuer,
            subject=subject,
            role=Role.TENANT_ADMIN,
            correlation_id=CORRELATION_ID,
        )
    with pytest.raises(InvalidHumanIdentifierError):
        set_admin(
            issuer=issuer, subject=subject, platform_admin=True, correlation_id=CORRELATION_ID
        )

    assert store.units_opened == 0


def test_a_role_that_is_not_a_role_is_refused(store: IdentityStore) -> None:
    grant = GrantRole(store.factory, FixedClock(), SequentialIds())

    with pytest.raises(ValueError, match="role"):
        grant(
            tenant_id=TENANT_A,
            issuer=ISSUER,
            subject=SUBJECT,
            role="platform_admin",  # type: ignore[arg-type]
            correlation_id=CORRELATION_ID,
        )

    assert store.units_opened == 0


def test_a_failed_audit_write_leaves_nothing_behind(
    store: IdentityStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: object, record: AuditRecord) -> None:
        raise RuntimeError("audit insert failed")

    monkeypatch.setattr("identity_fakes.FakeAuditEvents.add", refuse)

    with pytest.raises(RuntimeError, match="audit insert failed"):
        _grant(store, Role.TENANT_ADMIN)

    assert store.state.human_principals == {}
    assert store.state.memberships == {}
    assert store.commits == 0


def test_a_failed_flag_update_after_the_lock_is_an_invariant_violation(
    store: IdentityStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    _grant(store, Role.TENANT_ADMIN)
    monkeypatch.setattr("identity_fakes.FakeTenantMemberships.grant", lambda *args, **kwargs: False)

    from agentpay.application.errors import InvariantViolationError

    with pytest.raises(InvariantViolationError):
        _grant(store, Role.APPROVER)
    assert _only_membership(store).approver is False
    assert len(store.state.audit) == 1


# --- set-platform-admin ----------------------------------------------------------------------


def _expected_event(reason: SecurityEventReason, event_id: uuid.UUID) -> SecurityEventRecord:
    return SecurityEventRecord(
        id=event_id,
        created_at=NOW,
        reason=reason,
        correlation_id=CORRELATION_ID,
        principal_type=SECURITY_EVENT_COLUMNS[reason].principal_type,
        human_issuer=ISSUER,
        human_subject=SUBJECT,
    )


def test_set_platform_admin_creates_the_principal_sets_the_flag_and_records_one_event(
    store: IdentityStore,
) -> None:
    counter = CountingCounter()

    outcome = _set_admin(store, True, counter)

    principal = _only_principal(store)
    assert principal.platform_admin is True
    assert store.state.memberships == {}
    assert store.state.audit == []
    (event,) = store.state.security_events
    assert event == _expected_event(SecurityEventReason.PLATFORM_ADMIN_GRANTED, event.id)
    assert (event.request_method, event.request_path, event.client_address) == (None, None, None)
    assert counter.reasons == [SecurityEventReason.PLATFORM_ADMIN_GRANTED]
    assert outcome == PlatformAdminChange(
        human_principal_id=principal.id, platform_admin=True, changed=True
    )
    assert store.commits == 1


def test_running_set_platform_admin_twice_records_one_event(store: IdentityStore) -> None:
    counter = CountingCounter()
    first = _set_admin(store, True, counter)

    second = _set_admin(store, True, counter)

    assert second == PlatformAdminChange(
        human_principal_id=first.human_principal_id, platform_admin=True, changed=False
    )
    assert len(store.state.human_principals) == 1
    assert len(store.state.security_events) == 1
    assert counter.reasons == [SecurityEventReason.PLATFORM_ADMIN_GRANTED]


def test_revoke_clears_the_flag_once_and_records_platform_admin_revoked(
    store: IdentityStore,
) -> None:
    counter = CountingCounter()
    _set_admin(store, True, counter)

    outcome = _set_admin(store, False, counter)
    again = _set_admin(store, False, counter)

    assert _only_principal(store).platform_admin is False
    assert _only_principal(store).updated_at == NOW
    assert outcome.changed is True
    assert again.changed is False
    reasons = [event.reason for event in store.state.security_events]
    assert reasons == [
        SecurityEventReason.PLATFORM_ADMIN_GRANTED,
        SecurityEventReason.PLATFORM_ADMIN_REVOKED,
    ]
    revoked = store.state.security_events[1]
    assert revoked == _expected_event(SecurityEventReason.PLATFORM_ADMIN_REVOKED, revoked.id)
    assert counter.reasons == reasons


def test_revoking_a_human_with_no_principal_is_refused_and_creates_nothing(
    store: IdentityStore,
) -> None:
    counter = CountingCounter()

    # ADR-074: a revoke locks an existing principal and never inserts one.
    with pytest.raises(AdminCommandRefusedError, match=r"^no human principal has that issuer"):
        _set_admin(store, False, counter)

    assert store.state.human_principals == {}
    assert store.state.security_events == []
    assert store.commits == 0
    assert counter.reasons == []


def test_revoking_a_known_human_who_never_held_the_flag_records_nothing(
    store: IdentityStore,
) -> None:
    _grant(store, Role.APPROVER)
    counter = CountingCounter()

    outcome = _set_admin(store, False, counter)

    assert _only_principal(store).platform_admin is False
    assert outcome.changed is False
    assert store.state.security_events == []
    assert counter.reasons == []


def test_set_platform_admin_keeps_an_existing_membership(store: IdentityStore) -> None:
    _grant(store, Role.TENANT_ADMIN)

    _set_admin(store, True)

    membership = _only_membership(store)
    assert (membership.tenant_id, membership.tenant_admin) == (TENANT_A, True)


def test_a_failed_security_event_write_leaves_the_flag_unchanged(
    store: IdentityStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: object, record: SecurityEventRecord) -> None:
        raise RuntimeError("security event insert failed")

    monkeypatch.setattr("identity_fakes.FakeSecurityEvents.add", refuse)
    counter = CountingCounter()

    with pytest.raises(RuntimeError, match="security event insert failed"):
        _set_admin(store, True, counter)

    assert store.state.human_principals == {}
    assert store.commits == 0
    # Counted when the decision is made, so the count survives the failed insert (§11.2).
    assert counter.reasons == [SecurityEventReason.PLATFORM_ADMIN_GRANTED]


def test_each_command_opens_exactly_one_unit_of_work(store: IdentityStore) -> None:
    opened: list[FakeUnitOfWork] = []
    original = store.factory

    def counting_factory() -> FakeUnitOfWork:
        unit = original()
        opened.append(unit)
        return unit

    GrantRole(counting_factory, FixedClock(), SequentialIds())(
        tenant_id=TENANT_A,
        issuer=ISSUER,
        subject=SUBJECT,
        role=Role.APPROVER,
        correlation_id=CORRELATION_ID,
    )
    SetPlatformAdmin(counting_factory, FixedClock(), SequentialIds(), CountingCounter())(
        issuer=ISSUER, subject=SUBJECT, platform_admin=True, correlation_id=CORRELATION_ID
    )

    assert len(opened) == 2
