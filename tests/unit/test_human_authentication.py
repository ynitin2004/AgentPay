"""Human authentication rules and use case (task M1-16; ADR-056, 057, 061; DATA_MODEL §6, §9.7).

The verifier is faked here: each test states what a verified token says, and checks what the
use case does with it. The real ES256 verifier is tested in test_jwt_verifier.py.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from identity_fakes import IdentityStore, MembershipRow

from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.repositories import HumanPrincipalRow
from agentpay.domain.secret import Secret
from agentpay.identity.human_access import HumanAuthority, check_human_authority
from agentpay.identity.human_tokens import (
    MAX_HUMAN_IDENTIFIER_LENGTH,
    HumanTokenRejection,
    HumanTokenRejectionReason,
    InvalidHumanIdentifierError,
    VerifiedHumanToken,
    check_human_identifier,
)
from agentpay.identity.principals import HumanPrincipal, Role

ISSUER = "https://issuer.agentpay.test"
NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
TENANT_A = uuid.UUID("01930000-0000-7000-8000-00000000000a")
TENANT_B = uuid.UUID("01930000-0000-7000-8000-00000000000b")


class StubVerifier:
    """Answers with a fixed outcome and records what it was asked to verify."""

    def __init__(self, outcome: VerifiedHumanToken | HumanTokenRejection) -> None:
        self.outcome = outcome
        self.calls = 0

    def verify(self, token: Secret) -> VerifiedHumanToken | HumanTokenRejection:
        assert isinstance(token, Secret)
        self.calls += 1
        return self.outcome


def _principal_row(subject: str, *, platform_admin: bool = False) -> HumanPrincipalRow:
    return HumanPrincipalRow(
        id=uuid.uuid4(),
        issuer=ISSUER,
        subject=subject,
        platform_admin=platform_admin,
        created_at=NOW,
        updated_at=NOW,
    )


def _seed(
    store: IdentityStore,
    subject: str,
    *,
    tenant_id: uuid.UUID | None = None,
    tenant_admin: bool = False,
    approver: bool = False,
    platform_admin: bool = False,
) -> HumanPrincipalRow:
    row = _principal_row(subject, platform_admin=platform_admin)
    store.state.human_principals[row.id] = row
    if tenant_id is not None:
        store.state.memberships[row.id] = MembershipRow(
            tenant_id=tenant_id, tenant_admin=tenant_admin, approver=approver
        )
    return row


def _authenticate(store: IdentityStore, subject: str) -> HumanPrincipal | HumanTokenRejection:
    verifier = StubVerifier(VerifiedHumanToken(issuer=ISSUER, subject=subject))
    return AuthenticateHuman(store.factory, verifier)(Secret("header.payload.signature"))


# --- human identifiers (QA-M1-18-1) -------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "user-1",
        "a",
        "x" * MAX_HUMAN_IDENTIFIER_LENGTH,
        "https://project.supabase.co/auth/v1",
        "名前-ü-😀",
        "with inner space",
    ],
)
def test_ordinary_issuer_and_subject_values_are_accepted(value: str) -> None:
    assert check_human_identifier(value, "sub") == value
    assert VerifiedHumanToken(issuer=value, subject=value).subject == value


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ("", "empty"),
        ("x" * (MAX_HUMAN_IDENTIFIER_LENGTH + 1), "too long"),
        ("user\x00", "NUL"),
        ("\x00", "NUL alone"),
        ("user\ud800", "lone high surrogate"),
        ("\udc00user", "lone low surrogate"),
        ("user\x1f", "C0 control"),
        ("user\x7f", "DEL"),
        ("user\x85", "C1 control (PostgreSQL [[:cntrl:]] in UTF-8)"),
        ("user\nnext", "newline"),
    ],
)
def test_identifiers_the_database_cannot_store_are_refused(value: str, why: str) -> None:
    with pytest.raises(InvalidHumanIdentifierError) as raised:
        check_human_identifier(value, "sub")
    assert value not in str(raised.value) or value == "", why


@pytest.mark.parametrize("bad", ["user\x00", "user\ud800"])
def test_a_verified_token_cannot_carry_nul_or_a_lone_surrogate(bad: str) -> None:
    with pytest.raises(InvalidHumanIdentifierError):
        VerifiedHumanToken(issuer=bad, subject="user-1")
    with pytest.raises(InvalidHumanIdentifierError):
        VerifiedHumanToken(issuer=ISSUER, subject=bad)


@pytest.mark.parametrize("value", [None, 7, b"user", ["user"]])
def test_identifiers_must_be_text(value: object) -> None:
    with pytest.raises(InvalidHumanIdentifierError):
        check_human_identifier(value, "sub")


# --- rejection reasons -------------------------------------------------------------------


def test_every_reason_matches_a_security_event_reason_and_a_problem_code() -> None:
    from agentpay.audit.records import SECURITY_EVENT_COLUMNS, SecurityEventReason

    jwt_reasons = {r for r in SecurityEventReason if r.value.startswith("jwt_")}
    assert {SecurityEventReason(r.value) for r in HumanTokenRejectionReason} == jwt_reasons
    for reason in HumanTokenRejectionReason:
        expected = (
            "credential_expired"
            if reason is HumanTokenRejectionReason.EXPIRED
            else "invalid_credential"
        )
        assert reason.problem_code == expected
        # The security-event row for a JWT rejection stores no issuer or subject.
        assert not SECURITY_EVENT_COLUMNS[SecurityEventReason(reason.value)].human


# --- principal invariants ----------------------------------------------------------------


def test_a_principal_without_a_row_holds_nothing() -> None:
    with pytest.raises(ValueError, match="no principal row"):
        HumanPrincipal(ISSUER, "s", None, TENANT_A, frozenset({Role.TENANT_ADMIN}), False)
    with pytest.raises(ValueError, match="no principal row"):
        HumanPrincipal(ISSUER, "s", None, None, frozenset(), True)


def test_roles_need_a_tenant_and_a_tenant_needs_a_role() -> None:
    principal_id = uuid.uuid4()
    with pytest.raises(ValueError, match="tenant"):
        HumanPrincipal(ISSUER, "s", principal_id, None, frozenset({Role.APPROVER}), False)
    with pytest.raises(ValueError, match="tenant"):
        HumanPrincipal(ISSUER, "s", principal_id, TENANT_A, frozenset(), False)


def test_principal_identifiers_follow_the_identifier_rule() -> None:
    with pytest.raises(InvalidHumanIdentifierError):
        HumanPrincipal(ISSUER, "s\x00", None, None, frozenset(), False)


# --- AuthenticateHuman -------------------------------------------------------------------


def test_a_rejected_token_never_opens_a_transaction() -> None:
    store = IdentityStore()
    rejection = HumanTokenRejection(HumanTokenRejectionReason.SIGNATURE)
    verifier = StubVerifier(rejection)

    outcome = AuthenticateHuman(store.factory, verifier)(Secret("a.b.c"))

    assert outcome == rejection
    assert store.units_opened == 0


def test_an_unknown_subject_is_authenticated_with_no_authority() -> None:
    store = IdentityStore()

    principal = _authenticate(store, "stranger")

    assert principal == HumanPrincipal(ISSUER, "stranger", None, None, frozenset(), False)
    assert store.units_opened == 1
    assert store.commits == 0, "no write on the authentication read (DATA_MODEL §9.7)"
    assert store.state.human_principals == {}, "no row is created at first login (ADR-061)"


def test_roles_and_tenant_come_from_the_membership_row() -> None:
    store = IdentityStore()
    row = _seed(store, "admin-a", tenant_id=TENANT_A, tenant_admin=True, approver=True)

    principal = _authenticate(store, "admin-a")

    assert principal == HumanPrincipal(
        ISSUER, "admin-a", row.id, TENANT_A, frozenset({Role.TENANT_ADMIN, Role.APPROVER}), False
    )


def test_the_platform_admin_flag_comes_from_the_principal_row() -> None:
    store = IdentityStore()
    row = _seed(store, "platform", platform_admin=True)

    principal = _authenticate(store, "platform")

    assert principal == HumanPrincipal(ISSUER, "platform", row.id, None, frozenset(), True)


def test_the_lookup_is_by_issuer_and_subject_together() -> None:
    store = IdentityStore()
    _seed(store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)
    verifier = StubVerifier(VerifiedHumanToken(issuer="https://other.test", subject="admin-a"))

    principal = AuthenticateHuman(store.factory, verifier)(Secret("a.b.c"))

    assert isinstance(principal, HumanPrincipal)
    assert principal.human_principal_id is None
    assert principal.roles == frozenset()


def test_roles_are_reread_on_every_request() -> None:
    store = IdentityStore()
    row = _seed(store, "approver", tenant_id=TENANT_A, approver=True)
    first = _authenticate(store, "approver")
    store.state.memberships[row.id] = MembershipRow(TENANT_A, tenant_admin=True, approver=True)

    second = _authenticate(store, "approver")

    assert isinstance(first, HumanPrincipal)
    assert isinstance(second, HumanPrincipal)
    assert first.roles == frozenset({Role.APPROVER})
    assert second.roles == frozenset({Role.APPROVER, Role.TENANT_ADMIN})


# --- role checks (identity.human_access) -------------------------------------------------


def _human(
    *, tenant_id: uuid.UUID | None = None, roles: frozenset[Role] = frozenset(), admin: bool = False
) -> HumanPrincipal:
    has_row = tenant_id is not None or admin
    return HumanPrincipal(ISSUER, "s", uuid.uuid4() if has_row else None, tenant_id, roles, admin)


@pytest.mark.parametrize(
    ("principal", "required", "allowed"),
    [
        (_human(tenant_id=TENANT_A, roles=frozenset({Role.TENANT_ADMIN})), "tenant_admin", True),
        (_human(tenant_id=TENANT_A, roles=frozenset({Role.APPROVER})), "tenant_admin", False),
        (_human(tenant_id=TENANT_A, roles=frozenset({Role.APPROVER})), "approver", True),
        (_human(tenant_id=TENANT_A, roles=frozenset({Role.TENANT_ADMIN})), "approver", False),
        (_human(tenant_id=TENANT_A, roles=frozenset({Role.TENANT_ADMIN})), "platform_admin", False),
        (_human(admin=True), "platform_admin", True),
        # The flag gives no tenant authority (API_SPEC §3.1).
        (_human(admin=True), "tenant_admin", False),
        (_human(admin=True), "approver", False),
        (_human(), "tenant_admin", False),
        (_human(), "approver", False),
        (_human(), "platform_admin", False),
    ],
)
def test_human_authority_is_checked_against_server_side_state(
    principal: HumanPrincipal, required: str, allowed: bool
) -> None:
    decision = check_human_authority(principal, HumanAuthority(required))

    assert decision.allowed is allowed
    assert decision.problem_code == (None if allowed else "insufficient_role")
    assert decision.required is HumanAuthority(required)


def test_both_roles_in_one_tenant_satisfy_either_requirement() -> None:
    principal = _human(tenant_id=TENANT_B, roles=frozenset({Role.TENANT_ADMIN, Role.APPROVER}))

    assert check_human_authority(principal, HumanAuthority.TENANT_ADMIN).allowed
    assert check_human_authority(principal, HumanAuthority.APPROVER).allowed


# --- M1-16 acceptance: claims in a valid token grant nothing ------------------------------


def test_role_tenant_scope_and_platform_admin_claims_gain_no_authority() -> None:
    """The verifier hands the use case only (iss, sub): there is no field through which a
    claim could arrive, and the database says this subject holds nothing."""
    store = IdentityStore()
    _seed(store, "admin-a", tenant_id=TENANT_A, tenant_admin=True)

    principal = _authenticate(store, "claims-everything")

    assert isinstance(principal, HumanPrincipal)
    for required in HumanAuthority:
        assert not check_human_authority(principal, required).allowed
    assert principal.tenant_id is None
    assert set(VerifiedHumanToken.__dataclass_fields__) == {"issuer", "subject"}
