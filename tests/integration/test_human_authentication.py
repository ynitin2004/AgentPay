"""Human authentication against the migrated schema, as ``agentpay_app`` (task M1-16).

The real ES256 verifier, the SQL Unit of Work and ``AuthenticateHuman`` together: roles,
tenant and the platform-admin flag come from ``human_principals`` and ``tenant_memberships``
(DATA_MODEL §9.7); a token's claims grant nothing; the authentication read writes nothing; and
a signed ``sub`` the database cannot store is refused before any query (QA-M1-18-1).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import psycopg
import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives.asymmetric import ec

from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.domain.secret import Secret
from agentpay.identity.human_access import HumanAuthority, check_human_authority
from agentpay.identity.human_tokens import HumanTokenRejection, HumanTokenRejectionReason
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import Es256TokenVerifier

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

ISSUER = "https://issuer.agentpay.test"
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


@pytest.fixture
def authenticate(engine: sa.Engine, signing_key: ec.EllipticCurvePrivateKey) -> AuthenticateHuman:
    verifier = Es256TokenVerifier(
        signing_key.public_key(),
        issuer=ISSUER,
        audience=AUDIENCE,
        leeway_seconds=0,
        clock=SystemClock(),
    )
    return AuthenticateHuman(sql_unit_of_work_factory(engine), verifier)


def _token(key: ec.EllipticCurvePrivateKey, subject: str, **extra: Any) -> Secret:
    now = datetime.now(UTC)
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        **extra,
    }
    return Secret(jwt.encode(claims, key, algorithm="ES256"))


def _subject() -> str:
    return f"user-{uuid.uuid4()}"


def _tenant(app: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"tenant-{tenant_id}"),
    )
    return tenant_id


def _principal(app: psycopg.Connection, subject: str, *, platform_admin: bool = False) -> uuid.UUID:
    principal_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.human_principals"
        " (id, issuer, subject, platform_admin, created_at, updated_at)"
        " VALUES (%s, %s, %s, %s, now(), now())",
        (principal_id, ISSUER, subject, platform_admin),
    )
    return principal_id


def _membership(
    app: psycopg.Connection,
    principal_id: uuid.UUID,
    tenant_id: uuid.UUID,
    *,
    tenant_admin: bool,
    approver: bool,
) -> None:
    app.execute(
        "INSERT INTO agentpay.tenant_memberships"
        " (id, tenant_id, human_principal_id, tenant_admin, approver, created_at, updated_at)"
        " VALUES (%s, %s, %s, %s, %s, now(), now())",
        (uuid.uuid4(), tenant_id, principal_id, tenant_admin, approver),
    )


def _row_counts(app: psycopg.Connection) -> tuple[int, int, int, int]:
    row = app.execute(
        "SELECT (SELECT count(*) FROM agentpay.human_principals),"
        " (SELECT count(*) FROM agentpay.tenant_memberships),"
        " (SELECT count(*) FROM agentpay.audit_events),"
        " (SELECT count(*) FROM agentpay.security_events)"
    ).fetchone()
    assert row is not None
    return (int(row[0]), int(row[1]), int(row[2]), int(row[3]))


def test_tenant_admin_and_approver_roles_come_from_the_membership(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    subject = _subject()
    tenant_id = _tenant(app)
    principal_id = _principal(app, subject)
    _membership(app, principal_id, tenant_id, tenant_admin=True, approver=True)

    principal = authenticate(_token(signing_key, subject))

    assert principal == HumanPrincipal(
        ISSUER,
        subject,
        principal_id,
        tenant_id,
        frozenset({Role.TENANT_ADMIN, Role.APPROVER}),
        False,
    )


def test_an_approver_only_membership_is_not_tenant_admin(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    subject = _subject()
    tenant_id = _tenant(app)
    principal_id = _principal(app, subject)
    _membership(app, principal_id, tenant_id, tenant_admin=False, approver=True)

    principal = authenticate(_token(signing_key, subject, role="tenant_admin"))

    assert isinstance(principal, HumanPrincipal)
    assert principal.roles == frozenset({Role.APPROVER})
    assert not check_human_authority(principal, HumanAuthority.TENANT_ADMIN).allowed


def test_the_platform_admin_flag_comes_from_the_principal_row(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    subject = _subject()
    principal_id = _principal(app, subject, platform_admin=True)

    principal = authenticate(_token(signing_key, subject))

    assert principal == HumanPrincipal(ISSUER, subject, principal_id, None, frozenset(), True)
    assert check_human_authority(principal, HumanAuthority.PLATFORM_ADMIN).allowed
    assert not check_human_authority(principal, HumanAuthority.TENANT_ADMIN).allowed


def test_claims_grant_nothing_and_no_row_is_created_at_login(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    other_tenant = _tenant(app)
    subject = _subject()
    before = _row_counts(app)
    token = _token(
        signing_key,
        subject,
        role="tenant_admin",
        roles=["tenant_admin", "approver"],
        tenant_id=str(other_tenant),
        scope="purchase:create",
        platform_admin=True,
        app_metadata={"platform_admin": True, "role": "tenant_admin"},
    )

    principal = authenticate(token)

    assert principal == HumanPrincipal(ISSUER, subject, None, None, frozenset(), False)
    for required in HumanAuthority:
        assert not check_human_authority(principal, required).allowed
    assert _row_counts(app) == before


def test_the_lookup_matches_issuer_and_subject_exactly(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
) -> None:
    subject = _subject()
    tenant_id = _tenant(app)
    principal_id = _principal(app, subject)
    _membership(app, principal_id, tenant_id, tenant_admin=True, approver=False)

    principal = authenticate(_token(signing_key, subject.upper()))

    assert isinstance(principal, HumanPrincipal)
    assert principal.human_principal_id is None


@pytest.mark.parametrize("escape", ["\\u0000", "\\ud800"])
def test_a_signed_sub_the_database_cannot_store_never_reaches_it(
    app: psycopg.Connection,
    authenticate: AuthenticateHuman,
    signing_key: ec.EllipticCurvePrivateKey,
    escape: str,
) -> None:
    """QA-M1-18-1: refused as ``jwt_claims`` by the verifier, so no query runs. Without the
    check, NUL would reach psycopg (which refuses it) and a lone surrogate would fail to encode."""
    from jwt.algorithms import ECAlgorithm

    def b64(data: bytes) -> str:
        return jwt.utils.base64url_encode(data).decode("ascii")

    now = int(datetime.now(UTC).timestamp())
    payload = json.dumps(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "__SUB__", "exp": now + 300}
    ).replace("__SUB__", "user" + escape)
    signing_input = (
        b64(json.dumps({"alg": "ES256", "typ": "JWT"}).encode()) + "." + b64(payload.encode())
    )
    signature = ECAlgorithm(ECAlgorithm.SHA256).sign(signing_input.encode(), signing_key)
    before = _row_counts(app)

    outcome = authenticate(Secret(signing_input + "." + b64(signature)))

    assert outcome == HumanTokenRejection(HumanTokenRejectionReason.CLAIMS)
    assert _row_counts(app) == before
