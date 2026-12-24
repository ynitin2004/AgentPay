"""QA: human authentication against the migrated schema, as ``agentpay_app`` (task M1-16).

Independent of tests/integration/test_human_authentication.py. Covers tenant isolation between
two tenant admins, authority changes seen on the very next request (role flip, membership
removed, platform flag revoked), issuer scoping of a same-subject row, the database being
unreachable, and whether the Python identifier rule (``check_human_identifier``) and the
``human_principals_no_control_chars`` CHECK agree on which characters are storable.
Defects are strict xfails (docs/TESTING.md §4).
"""

from __future__ import annotations

import json
import socket
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import jwt
import psycopg
import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives.asymmetric import ec

from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.domain.secret import Secret
from agentpay.identity.human_access import HumanAuthority, check_human_authority
from agentpay.identity.human_tokens import InvalidHumanIdentifierError, check_human_identifier
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import Es256TokenVerifier

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

ISSUER = "https://issuer.qa.agentpay.test"
AUDIENCE = "agentpay-api"


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def signing_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _verifier(key: ec.EllipticCurvePrivateKey) -> Es256TokenVerifier:
    return Es256TokenVerifier(
        key.public_key(), issuer=ISSUER, audience=AUDIENCE, leeway_seconds=0, clock=SystemClock()
    )


@pytest.fixture
def authenticate(engine: sa.Engine, signing_key: ec.EllipticCurvePrivateKey) -> AuthenticateHuman:
    return AuthenticateHuman(sql_unit_of_work_factory(engine), _verifier(signing_key))


def _token(key: ec.EllipticCurvePrivateKey, subject: str, **extra: object) -> Secret:
    now = datetime.now(UTC)
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": subject, "exp": now + timedelta(minutes=5)}
    claims.update(extra)
    return Secret(jwt.encode(claims, key, algorithm="ES256"))


def _tenant(app: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"qa-tenant-{tenant_id}"),
    )
    return tenant_id


def _principal(
    app: psycopg.Connection,
    subject: str,
    *,
    issuer: str = ISSUER,
    platform_admin: bool = False,
) -> uuid.UUID:
    principal_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.human_principals"
        " (id, issuer, subject, platform_admin, created_at, updated_at)"
        " VALUES (%s, %s, %s, %s, now(), now())",
        (principal_id, issuer, subject, platform_admin),
    )
    return principal_id


def _membership(
    app: psycopg.Connection,
    principal_id: uuid.UUID,
    tenant_id: uuid.UUID,
    *,
    tenant_admin: bool = True,
    approver: bool = False,
) -> None:
    app.execute(
        "INSERT INTO agentpay.tenant_memberships"
        " (id, tenant_id, human_principal_id, tenant_admin, approver, created_at, updated_at)"
        " VALUES (%s, %s, %s, %s, %s, now(), now())",
        (uuid.uuid4(), tenant_id, principal_id, tenant_admin, approver),
    )


def _subject() -> str:
    return f"qa-{uuid.uuid4()}"


def _human(outcome: object) -> HumanPrincipal:
    assert isinstance(outcome, HumanPrincipal), outcome
    return outcome


def test_a_tenant_a_admin_is_resolved_only_into_tenant_a(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    tenant_a, tenant_b = _tenant(app), _tenant(app)
    alice, bob = _subject(), _subject()
    _membership(app, _principal(app, alice), tenant_a)
    _membership(app, _principal(app, bob), tenant_b)

    # Alice's token names tenant B every way a claim could.
    principal = _human(
        authenticate(
            _token(
                signing_key,
                alice,
                tenant_id=str(tenant_b),
                tenant=str(tenant_b),
                app_metadata={"tenant_id": str(tenant_b)},
            )
        )
    )

    assert principal.tenant_id == tenant_a
    assert principal.roles == frozenset({Role.TENANT_ADMIN})
    assert _human(authenticate(_token(signing_key, bob))).tenant_id == tenant_b


def test_a_role_change_applies_on_the_next_request(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    subject = _subject()
    tenant_id = _tenant(app)
    principal_id = _principal(app, subject)
    _membership(app, principal_id, tenant_id, tenant_admin=True, approver=False)
    token = _token(signing_key, subject)
    assert check_human_authority(_human(authenticate(token)), HumanAuthority.TENANT_ADMIN).allowed

    app.execute(
        "UPDATE agentpay.tenant_memberships SET tenant_admin = false, approver = true,"
        " updated_at = now() WHERE human_principal_id = %s",
        (principal_id,),
    )

    principal = _human(authenticate(token))  # the same token, re-presented
    assert principal.roles == frozenset({Role.APPROVER})
    assert not check_human_authority(principal, HumanAuthority.TENANT_ADMIN).allowed


def test_a_removed_membership_leaves_no_tenant_and_no_role(
    app: psycopg.Connection,
    superuser: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    subject = _subject()
    tenant_id = _tenant(app)
    principal_id = _principal(app, subject)
    _membership(app, principal_id, tenant_id, tenant_admin=True, approver=True)
    token = _token(signing_key, subject)
    assert _human(authenticate(token)).tenant_id == tenant_id

    # The application role has no DELETE (ID-10); removal is an operator action.
    superuser.execute(
        "DELETE FROM agentpay.tenant_memberships WHERE human_principal_id = %s", (principal_id,)
    )

    principal = _human(authenticate(token))
    assert principal == HumanPrincipal(ISSUER, subject, principal_id, None, frozenset(), False)
    for required in HumanAuthority:
        assert not check_human_authority(principal, required).allowed


def test_a_revoked_platform_admin_flag_applies_on_the_next_request(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    subject = _subject()
    principal_id = _principal(app, subject, platform_admin=True)
    token = _token(signing_key, subject, platform_admin=True)
    assert _human(authenticate(token)).platform_admin

    app.execute(
        "UPDATE agentpay.human_principals SET platform_admin = false, updated_at = now()"
        " WHERE id = %s",
        (principal_id,),
    )

    principal = _human(authenticate(token))
    assert not principal.platform_admin
    assert not check_human_authority(principal, HumanAuthority.PLATFORM_ADMIN).allowed


def test_a_same_subject_row_under_another_issuer_grants_nothing(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    subject = _subject()
    tenant_id = _tenant(app)
    foreign = _principal(app, subject, issuer="https://other-idp.test", platform_admin=True)
    _membership(app, foreign, tenant_id, tenant_admin=True, approver=True)

    principal = _human(authenticate(_token(signing_key, subject)))

    assert principal == HumanPrincipal(ISSUER, subject, None, None, frozenset(), False)


@pytest.mark.parametrize("variant", ["upper", "trailing-space", "nfd"])
def test_subject_matching_is_exact(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
    variant: str,
) -> None:
    e_acute = chr(0x00E9)
    subject = f"qa-caf{e_acute}-" + uuid.uuid4().hex
    _membership(app, _principal(app, subject, platform_admin=True), _tenant(app))
    presented = {
        "upper": subject.upper(),
        "trailing-space": subject + " ",
        "nfd": subject.replace(e_acute, "e" + chr(0x0301)),
    }[variant]

    principal = _human(authenticate(_token(signing_key, presented)))

    assert principal.human_principal_id is None and not principal.platform_admin


def test_an_unreachable_database_raises_instead_of_returning_a_principal(
    postgres: PostgresInstance, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
    down = create_app_engine(
        postgres.settings({"postgres_host": "127.0.0.1", "postgres_port": closed_port})
    )
    try:
        use_case = AuthenticateHuman(sql_unit_of_work_factory(down), _verifier(signing_key))
        with pytest.raises(sa.exc.OperationalError):
            use_case(_token(signing_key, _subject()))
    finally:
        down.dispose()


# --- Python identifier rule vs. human_principals_no_control_chars ------------------------

# Characters the two rules might classify differently: C1 controls, which PostgreSQL's
# [[:cntrl:]] may or may not match depending on the database's LC_CTYPE, and the Unicode
# line/paragraph separators, which glibc's iswcntrl() counts as cntrl but Unicode does not
# give category Cc.
_EDGE_CHARACTERS = {
    "U+0085": "\u0085",
    "U+009F": "\u009f",
    "U+00AD": chr(0x00AD),
    "U+200B": chr(0x200B),
    "U+2028": chr(0x2028),
    "U+2029": chr(0x2029),
    "U+FEFF": chr(0xFEFF),
    "U+FFFE": chr(0xFFFE),
}


def _python_accepts(value: str) -> bool:
    try:
        check_human_identifier(value, "sub")
    except InvalidHumanIdentifierError:
        return False
    return True


def _database_accepts(app: psycopg.Connection, value: str) -> bool:
    try:
        with app.transaction():
            _principal(app, value)
    except psycopg.errors.CheckViolation:
        return False
    return True


_PYTHON_REFUSES = {"U+0085", "U+009F", "U+2028", "U+2029"}
"""Unicode category Cc, plus U+2028/U+2029, which the shared validator refuses as a defensive
choice (ADR-120, DATA_MODEL §19.15). The rest pass the verifier."""


@pytest.mark.parametrize("name", list(_EDGE_CHARACTERS))
def test_a_sub_the_verifier_accepts_is_storable_in_human_principals(
    app: psycopg.Connection, name: str
) -> None:
    """QA-M1-18-1's rule: ``check_human_identifier`` must never admit a value the database
    refuses, or a verified subject would fail at the CLI's insert (M1-17). The reverse (Python
    stricter than the CHECK) is safe and is what C1 shows under a libc ``en_US.utf8`` ctype."""
    value = f"qa{_EDGE_CHARACTERS[name]}{uuid.uuid4().hex}"
    assert _python_accepts(value) is (name not in _PYTHON_REFUSES)
    if _python_accepts(value):
        assert _database_accepts(app, value), f"{name}: verified but not storable"


def test_the_database_ctype_is_what_the_parity_test_assumes(app: psycopg.Connection) -> None:
    row = app.execute(
        "SELECT datctype, datlocprovider FROM pg_database WHERE datname = current_database()"
    ).fetchone()
    assert row is not None
    # The parity results above were observed with this ctype; a different image or locale
    # must re-run them deliberately rather than pass by accident.
    assert json.dumps({"datctype": row[0], "datlocprovider": row[1]}) == json.dumps(
        {"datctype": "en_US.utf8", "datlocprovider": "c"}
    )
