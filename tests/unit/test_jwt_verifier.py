"""ES256 human-token verifier (task M1-16; ADR-061; DATA_MODEL §6; API_SPEC §3.3, §3.5 R9-R11).

One test per rejection reason, plus the algorithm-confusion and key-confusion attacks, the
QA-M1-18-1 identifiers, the settings-built verifier, and the M1-16 acceptance case: a valid
token carrying role, tenant, scope and ``platform_admin`` claims gains no authority.

Each test session generates its own keypair; nothing here is a real key.
"""

from __future__ import annotations

import base64
import json
import logging
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from identity_fakes import IdentityStore, MembershipRow

from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.repositories import HumanPrincipalRow
from agentpay.domain.secret import Secret
from agentpay.identity.human_access import HumanAuthority, check_human_authority
from agentpay.identity.human_tokens import (
    MAX_TOKEN_BYTES,
    HumanTokenRejection,
    HumanTokenRejectionReason,
    VerifiedHumanToken,
)
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.jwt_verifier import (
    MAX_JSON_NESTING,
    Es256TokenVerifier,
    HumanJwtConfigurationError,
    UnconfiguredTokenVerifier,
    human_token_verifier_from_settings,
    load_public_key,
)
from agentpay.infrastructure.settings import Settings

R = HumanTokenRejectionReason
ISSUER = "https://issuer.agentpay.test"
AUDIENCE = "agentpay-api"
NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
LEEWAY = 30


class FixedClock:
    def __init__(self, now: datetime = NOW) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current


@pytest.fixture(scope="module")
def signing_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def other_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock()


@pytest.fixture
def verifier(signing_key: ec.EllipticCurvePrivateKey, clock: FixedClock) -> Es256TokenVerifier:
    return Es256TokenVerifier(
        signing_key.public_key(),
        issuer=ISSUER,
        audience=AUDIENCE,
        leeway_seconds=LEEWAY,
        clock=clock,
    )


def _timestamp(moment: datetime) -> int:
    return int(moment.timestamp())


def _claims(**overrides: Any) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-1",
        "exp": _timestamp(NOW + timedelta(minutes=15)),
        "iat": _timestamp(NOW),
    }
    for name, value in overrides.items():
        if value is _DROP:
            claims.pop(name, None)
        else:
            claims[name] = value
    return claims


_DROP = object()


def _sign(
    key: ec.EllipticCurvePrivateKey,
    claims: Mapping[str, Any],
    headers: Mapping[str, Any] | None = None,
) -> str:
    return jwt.encode(dict(claims), key, algorithm="ES256", headers=dict(headers or {}))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _raw_token(header: Mapping[str, Any], payload: str | bytes, signature: bytes = b"") -> str:
    body = payload.encode("utf-8") if isinstance(payload, str) else payload
    return ".".join([_b64(json.dumps(dict(header)).encode()), _b64(body), _b64(signature)])


def _es256_over(
    key: ec.EllipticCurvePrivateKey, header: Mapping[str, Any], payload_json: str
) -> str:
    """Sign an exact payload text (PyJWT's encoder cannot produce NaN, raw surrogates, ...)."""
    from jwt.algorithms import ECAlgorithm

    signing_input = (
        _b64(json.dumps(dict(header)).encode()) + "." + _b64(payload_json.encode("utf-8"))
    )
    signature = ECAlgorithm(ECAlgorithm.SHA256).sign(signing_input.encode("ascii"), key)
    return signing_input + "." + _b64(signature)


def _verify(verifier: Es256TokenVerifier, token: str) -> VerifiedHumanToken | HumanTokenRejection:
    return verifier.verify(Secret(token))


def _reason(verifier: Es256TokenVerifier, token: str) -> HumanTokenRejectionReason:
    outcome = _verify(verifier, token)
    assert isinstance(outcome, HumanTokenRejection), outcome
    return outcome.reason


# --- acceptance --------------------------------------------------------------------------


def test_a_valid_token_yields_only_issuer_and_subject(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    outcome = _verify(verifier, _sign(signing_key, _claims()))

    assert outcome == VerifiedHumanToken(issuer=ISSUER, subject="user-1")


def test_audience_may_be_a_list_that_contains_the_configured_one(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    token = _sign(signing_key, _claims(aud=["authenticated", AUDIENCE]))

    assert isinstance(_verify(verifier, token), VerifiedHumanToken)


FORGED_AUTHORITY_CLAIMS: dict[str, Any] = {
    "role": "tenant_admin",
    "roles": ["tenant_admin", "approver"],
    "tenant_id": str(uuid.uuid4()),
    "tenant": "tenant-a",
    "scope": "purchase:create purchase:read",
    "scopes": ["purchase:create"],
    "platform_admin": True,
    "is_admin": True,
    "app_metadata": {"role": "tenant_admin", "platform_admin": True},
    "user_metadata": {"roles": ["approver"]},
}


def test_a_valid_token_with_role_tenant_scope_and_admin_claims_gains_no_authority(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    """M1-16 acceptance (API_SPEC §3.3): every claim but ``iss`` and ``sub`` is ignored, and
    authority comes only from the database, where this subject has none."""
    store = IdentityStore()
    token = _sign(signing_key, _claims(sub="forger", **FORGED_AUTHORITY_CLAIMS))

    principal = AuthenticateHuman(store.factory, verifier)(Secret(token))

    assert principal == HumanPrincipal(ISSUER, "forger", None, None, frozenset(), False)
    for required in HumanAuthority:
        decision = check_human_authority(principal, required)
        assert not decision.allowed
        assert decision.problem_code == "insufficient_role"


def test_claims_cannot_widen_what_the_database_grants(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    """An approver of tenant A whose token claims tenant admin, another tenant, and the
    platform flag is still exactly an approver of tenant A."""
    store = IdentityStore()
    row = HumanPrincipalRow(uuid.uuid4(), ISSUER, "approver-a", False, NOW, NOW)
    tenant_a = uuid.uuid4()
    store.state.human_principals[row.id] = row
    store.state.memberships[row.id] = MembershipRow(tenant_a, tenant_admin=False, approver=True)
    token = _sign(signing_key, _claims(sub="approver-a", **FORGED_AUTHORITY_CLAIMS))

    principal = AuthenticateHuman(store.factory, verifier)(Secret(token))

    assert principal == HumanPrincipal(
        ISSUER, "approver-a", row.id, tenant_a, frozenset({Role.APPROVER}), False
    )
    assert not check_human_authority(principal, HumanAuthority.TENANT_ADMIN).allowed
    assert not check_human_authority(principal, HumanAuthority.PLATFORM_ADMIN).allowed


# --- jwt_malformed -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "token",
    [
        "",
        "not-a-jwt",
        "a.b",
        "a.b.c.d",
        "a..c",
        "..",
        "a.b.",
        "eyJ@.eyJ.c",
        "a b.c.d",
        "ünïcode.b.c",
    ],
)
def test_values_that_are_not_three_base64url_segments_are_malformed(
    verifier: Es256TokenVerifier, token: str
) -> None:
    assert _reason(verifier, token) is R.MALFORMED


def test_a_header_that_is_not_a_json_object_is_malformed(verifier: Es256TokenVerifier) -> None:
    token = _b64(b"[1,2]") + "." + _b64(b"{}") + "." + _b64(b"sig")
    assert _reason(verifier, token) is R.MALFORMED
    token = _b64(b"not json") + "." + _b64(b"{}") + "." + _b64(b"sig")
    assert _reason(verifier, token) is R.MALFORMED


def test_a_payload_that_is_not_a_json_object_is_malformed(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    token = _es256_over(signing_key, {"alg": "ES256", "typ": "JWT"}, "[1, 2, 3]")
    assert _reason(verifier, token) is R.MALFORMED


def _es256_raw(key: ec.EllipticCurvePrivateKey, header_json: str, payload_json: str) -> str:
    """Sign exact header and payload texts, so nesting in either is under the test's control."""
    from jwt.algorithms import ECAlgorithm

    signing_input = _b64(header_json.encode("utf-8")) + "." + _b64(payload_json.encode("utf-8"))
    signature = ECAlgorithm(ECAlgorithm.SHA256).sign(signing_input.encode("ascii"), key)
    return signing_input + "." + _b64(signature)


_HEADER = '{"alg": "ES256", "typ": "JWT"'


def _with_extra(base_json: str, extra_json: str) -> str:
    """Add ``"x": <extra_json>`` to a JSON object text whose closing brace is not yet written."""
    return base_json + ', "x": ' + extra_json + "}"


def _lists(depth: int) -> str:
    """``depth`` nested arrays; inside an object member this nests ``depth + 1`` deep."""
    return "[" * depth + "]" * depth


_CLAIMS = json.dumps(_claims())[:-1]
_LIMIT = MAX_JSON_NESTING
_TEXT_ONLY = [
    pytest.param(json.dumps("[" * 100 + "{" * 100), id="brackets-in-a-string"),
    pytest.param(json.dumps('\\" ' + "[" * 100), id="escaped-quote-then-brackets"),
    pytest.param(json.dumps("\\" + "[" * 100), id="escaped-backslash-then-brackets"),
]


def test_header_nesting_at_the_limit_is_accepted_and_one_more_is_malformed(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    payload = json.dumps(_claims())
    at_limit = _es256_raw(signing_key, _with_extra(_HEADER, _lists(_LIMIT - 1)), payload)
    assert isinstance(_verify(verifier, at_limit), VerifiedHumanToken)
    over = _es256_raw(signing_key, _with_extra(_HEADER, _lists(_LIMIT)), payload)
    assert _reason(verifier, over) is R.MALFORMED


def test_payload_nesting_at_the_limit_is_accepted_and_one_more_is_malformed(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    header = _HEADER + "}"
    at_limit = _es256_raw(signing_key, header, _with_extra(_CLAIMS, _lists(_LIMIT - 1)))
    assert isinstance(_verify(verifier, at_limit), VerifiedHumanToken)
    over = _es256_raw(signing_key, header, _with_extra(_CLAIMS, _lists(_LIMIT)))
    assert _reason(verifier, over) is R.MALFORMED


@pytest.mark.parametrize("text", _TEXT_ONLY)
def test_brackets_inside_header_strings_do_not_count(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, text: str
) -> None:
    token = _es256_raw(signing_key, _with_extra(_HEADER, text), json.dumps(_claims()))
    assert isinstance(_verify(verifier, token), VerifiedHumanToken)


@pytest.mark.parametrize("text", _TEXT_ONLY)
def test_brackets_inside_payload_strings_do_not_count(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, text: str
) -> None:
    token = _es256_raw(signing_key, _HEADER + "}", _with_extra(_CLAIMS, text))
    assert isinstance(_verify(verifier, token), VerifiedHumanToken)


def test_an_escaped_quote_does_not_end_the_string_for_the_depth_scan(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    # If ``\"`` ended the string, the scan would see the real nesting that follows as being
    # inside a string and miss it; the over-limit arrays must still be refused.
    extra = '["\\"", ' + _lists(_LIMIT) + "]"
    header = _es256_raw(signing_key, _with_extra(_HEADER, extra), json.dumps(_claims()))
    assert _reason(verifier, header) is R.MALFORMED
    payload = _es256_raw(signing_key, _HEADER + "}", _with_extra(_CLAIMS, extra))
    assert _reason(verifier, payload) is R.MALFORMED


def test_a_token_over_the_size_limit_is_refused_before_parsing(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    token = _sign(signing_key, _claims(padding="x" * MAX_TOKEN_BYTES))
    assert len(token) > MAX_TOKEN_BYTES

    assert _reason(verifier, token) is R.MALFORMED


def test_a_token_that_is_not_text_is_malformed(verifier: Es256TokenVerifier) -> None:
    assert verifier.verify(Secret(b"a.b.c")) == HumanTokenRejection(R.MALFORMED)


@pytest.mark.parametrize(
    "extra_header",
    [{"crit": ["exp"]}, {"crit": ["b64"], "b64": False}, {"b64": True}],
)
def test_critical_and_unencoded_payload_headers_are_refused(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, extra_header: Any
) -> None:
    header = {"alg": "ES256", "typ": "JWT", **extra_header}
    token = _es256_over(signing_key, header, json.dumps(_claims()))

    assert _reason(verifier, token) is R.MALFORMED


# --- jwt_algorithm -----------------------------------------------------------------------


def test_alg_none_is_refused(verifier: Es256TokenVerifier) -> None:
    token = _raw_token({"alg": "none", "typ": "JWT"}, json.dumps(_claims()))
    assert _reason(verifier, token) is R.ALGORITHM


def test_hs256_signed_with_the_public_key_bytes_is_refused(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    """Classic key confusion: the public PEM used as an HMAC secret."""
    import hashlib
    import hmac

    public_pem = signing_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    signing_input = (
        _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        + "."
        + _b64(json.dumps(_claims()).encode())
    )
    mac = hmac.new(public_pem, signing_input.encode(), hashlib.sha256).digest()

    assert _reason(verifier, signing_input + "." + _b64(mac)) is R.ALGORITHM


@pytest.mark.parametrize(
    "algorithm", ["HS256", "HS384", "HS512", "RS256", "PS256", "ES384", "ES512", "EdDSA"]
)
def test_every_other_algorithm_name_is_refused(
    verifier: Es256TokenVerifier, algorithm: str
) -> None:
    token = _raw_token({"alg": algorithm, "typ": "JWT"}, json.dumps(_claims()), b"x" * 64)
    assert _reason(verifier, token) is R.ALGORITHM


@pytest.mark.parametrize("alg", ["es256", "ES256 ", None, 256, ["ES256"]])
def test_alg_must_be_exactly_es256(verifier: Es256TokenVerifier, alg: Any) -> None:
    token = _raw_token({"alg": alg, "typ": "JWT"}, json.dumps(_claims()), b"x" * 64)
    assert _reason(verifier, token) is R.ALGORITHM


def test_a_header_without_alg_is_refused(verifier: Es256TokenVerifier) -> None:
    token = _raw_token({"typ": "JWT"}, json.dumps(_claims()), b"x" * 64)
    assert _reason(verifier, token) is R.ALGORITHM


def test_a_real_rs256_token_is_refused(verifier: Es256TokenVerifier) -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = jwt.encode(_claims(), rsa_key, algorithm="RS256")
    assert _reason(verifier, token) is R.ALGORITHM


# --- jwt_signature -----------------------------------------------------------------------


def test_a_token_signed_by_another_key_is_refused(
    verifier: Es256TokenVerifier, other_key: ec.EllipticCurvePrivateKey
) -> None:
    assert _reason(verifier, _sign(other_key, _claims())) is R.SIGNATURE


def test_kid_jwk_and_jku_headers_cannot_choose_the_key(
    verifier: Es256TokenVerifier, other_key: ec.EllipticCurvePrivateKey
) -> None:
    """The verifier has one configured key and never reads key material from the token."""
    attacker_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(other_key.public_key()))
    headers = {
        "kid": "agentpay-local",
        "jwk": attacker_jwk,
        "jku": "https://attacker.test/jwks.json",
        "x5u": "https://attacker.test/cert.pem",
    }
    assert _reason(verifier, _sign(other_key, _claims(), headers)) is R.SIGNATURE


def test_a_tampered_payload_is_refused(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    header, _, signature = _sign(signing_key, _claims()).split(".")
    forged = _b64(json.dumps(_claims(sub="someone-else")).encode())
    assert _reason(verifier, f"{header}.{forged}.{signature}") is R.SIGNATURE


def test_a_missing_or_truncated_signature_is_refused(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    header, payload, signature = _sign(signing_key, _claims()).split(".")
    assert _reason(verifier, f"{header}.{payload}.{signature[:20]}") is R.SIGNATURE
    assert _reason(verifier, f"{header}.{payload}.{_b64(b'x')}") is R.SIGNATURE


def test_a_der_encoded_signature_is_refused(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    """JWS ES256 is the raw 64-byte r||s; a DER signature over the same input is not valid."""
    from cryptography.hazmat.primitives import hashes

    header, payload, _ = _sign(signing_key, _claims()).split(".")
    der = signing_key.sign(f"{header}.{payload}".encode(), ec.ECDSA(hashes.SHA256()))
    assert _reason(verifier, f"{header}.{payload}.{_b64(der)}") is R.SIGNATURE


# --- jwt_issuer, jwt_audience ------------------------------------------------------------


@pytest.mark.parametrize(
    "issuer",
    [
        "https://evil.test",
        ISSUER + "/",
        ISSUER.upper(),
        " " + ISSUER,
        [ISSUER],
        7,
        None,
        "",
    ],
)
def test_iss_must_equal_the_configured_issuer_exactly(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, issuer: Any
) -> None:
    # PyJWT's encoder refuses a non-string iss, so the payload is signed directly.
    token = _es256_over(
        signing_key, {"alg": "ES256", "typ": "JWT"}, json.dumps(_claims(iss=issuer))
    )
    assert _reason(verifier, token) is R.ISSUER


@pytest.mark.parametrize(
    "audience",
    ["other-api", AUDIENCE.upper(), [], ["other"], [AUDIENCE, 7], 7, None, {"aud": AUDIENCE}],
)
def test_aud_must_contain_the_configured_audience(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, audience: Any
) -> None:
    assert _reason(verifier, _sign(signing_key, _claims(aud=audience))) is R.AUDIENCE


# --- jwt_claims --------------------------------------------------------------------------


@pytest.mark.parametrize("claim", ["exp", "iss", "aud", "sub"])
def test_each_required_claim_must_be_present(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, claim: str
) -> None:
    assert _reason(verifier, _sign(signing_key, _claims(**{claim: _DROP}))) is R.CLAIMS


@pytest.mark.parametrize(
    "subject", ["", 7, None, ["user-1"], {"id": "user-1"}, True, "x" * 256, "user\x01"]
)
def test_sub_must_be_a_storable_string(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, subject: Any
) -> None:
    assert _reason(verifier, _sign(signing_key, _claims(sub=subject))) is R.CLAIMS


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize("value", ["1893456000", True, None, [1], {"t": 1}])
def test_time_claims_must_be_numbers(
    verifier: Es256TokenVerifier,
    signing_key: ec.EllipticCurvePrivateKey,
    claim: str,
    value: Any,
) -> None:
    assert _reason(verifier, _sign(signing_key, _claims(**{claim: value}))) is R.CLAIMS


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity", "1e999"])
@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
def test_time_claims_must_be_finite(
    verifier: Es256TokenVerifier,
    signing_key: ec.EllipticCurvePrivateKey,
    claim: str,
    literal: str,
) -> None:
    """Python's JSON parser accepts NaN and Infinity; an infinite ``exp`` would never expire."""
    claims = _claims()
    claims[claim] = "__PLACEHOLDER__"
    payload = json.dumps(claims).replace('"__PLACEHOLDER__"', literal)
    token = _es256_over(signing_key, {"alg": "ES256", "typ": "JWT"}, payload)

    assert _reason(verifier, token) is R.CLAIMS


# --- QA-M1-18-1: NUL and lone surrogates in a verified iss or sub --------------------------


@pytest.mark.parametrize("escape", ["\\u0000", "\\ud800", "\\udfff"])
def test_a_signed_sub_with_nul_or_a_lone_surrogate_is_refused(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, escape: str
) -> None:
    claims = _claims(sub="__SUB__")
    payload = json.dumps(claims).replace("__SUB__", "user" + escape)
    token = _es256_over(signing_key, {"alg": "ES256", "typ": "JWT"}, payload)

    assert _reason(verifier, token) is R.CLAIMS


@pytest.mark.parametrize("escape", ["\\u0000", "\\ud800"])
def test_a_signed_iss_with_nul_or_a_lone_surrogate_is_refused(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, escape: str
) -> None:
    claims = _claims(iss="__ISS__")
    payload = json.dumps(claims).replace("__ISS__", ISSUER + escape)
    token = _es256_over(signing_key, {"alg": "ES256", "typ": "JWT"}, payload)

    assert _reason(verifier, token) is R.ISSUER


def test_a_refused_identifier_never_reaches_the_database(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    store = IdentityStore()
    payload = json.dumps(_claims(sub="__SUB__")).replace("__SUB__", "user\\u0000")
    token = _es256_over(signing_key, {"alg": "ES256", "typ": "JWT"}, payload)

    outcome = AuthenticateHuman(store.factory, verifier)(Secret(token))

    assert outcome == HumanTokenRejection(R.CLAIMS)
    assert store.units_opened == 0


# --- jwt_expired, jwt_not_yet_valid ------------------------------------------------------


def test_exp_inside_the_leeway_is_accepted_and_beyond_it_is_expired(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    just_inside = _timestamp(NOW) - LEEWAY + 1
    at_edge = _timestamp(NOW) - LEEWAY

    assert isinstance(
        _verify(verifier, _sign(signing_key, _claims(exp=just_inside))), VerifiedHumanToken
    )
    assert _reason(verifier, _sign(signing_key, _claims(exp=at_edge))) is R.EXPIRED
    assert _reason(verifier, _sign(signing_key, _claims(exp=0))) is R.EXPIRED


def test_expired_maps_to_credential_expired(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    outcome = _verify(verifier, _sign(signing_key, _claims(exp=_timestamp(NOW) - 3600)))
    assert isinstance(outcome, HumanTokenRejection)
    assert outcome.reason.problem_code == "credential_expired"


@pytest.mark.parametrize("claim", ["nbf", "iat"])
def test_nbf_and_iat_in_the_future_beyond_the_leeway_are_not_yet_valid(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, claim: str
) -> None:
    inside = _timestamp(NOW) + LEEWAY
    beyond = _timestamp(NOW) + LEEWAY + 1

    assert isinstance(
        _verify(verifier, _sign(signing_key, _claims(**{claim: inside}))), VerifiedHumanToken
    )
    assert _reason(verifier, _sign(signing_key, _claims(**{claim: beyond}))) is R.NOT_YET_VALID


def test_fractional_numeric_dates_are_accepted(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    token = _sign(signing_key, _claims(exp=NOW.timestamp() + 60.5, iat=NOW.timestamp() - 0.25))
    assert isinstance(_verify(verifier, token), VerifiedHumanToken)


def test_the_verifier_uses_the_injected_clock(
    verifier: Es256TokenVerifier, signing_key: ec.EllipticCurvePrivateKey, clock: FixedClock
) -> None:
    token = _sign(signing_key, _claims())
    clock.current = NOW + timedelta(hours=1)

    assert _reason(verifier, token) is R.EXPIRED


def test_a_bad_signature_is_reported_before_any_claim(
    verifier: Es256TokenVerifier, other_key: ec.EllipticCurvePrivateKey
) -> None:
    """Unauthenticated claims never decide the reason: an expired, wrong-issuer token from the
    wrong key is a signature failure."""
    token = _sign(other_key, _claims(iss="https://evil.test", exp=0, sub=""))
    assert _reason(verifier, token) is R.SIGNATURE


# --- no token in logs --------------------------------------------------------------------


def test_rejections_log_nothing_from_the_token(
    verifier: Es256TokenVerifier,
    other_key: ec.EllipticCurvePrivateKey,
    caplog: pytest.LogCaptureFixture,
) -> None:
    token = _sign(other_key, _claims(sub="secret-subject"))
    with caplog.at_level(logging.DEBUG):
        _verify(verifier, token)
        _verify(verifier, "garbage")

    for record in caplog.records:
        text = record.getMessage() + repr(record.__dict__)
        assert token not in text
        assert token.split(".")[1] not in text
        assert "secret-subject" not in text


# --- construction from settings ----------------------------------------------------------


def _write_public_key(path: Path, key: Any) -> Path:
    path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


def _settings(**values: Any) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


def test_settings_defaults() -> None:
    settings = _settings()
    assert settings.human_jwt_public_key_file is None
    assert settings.human_jwt_issuer is None
    assert settings.human_jwt_audience is None
    assert settings.human_jwt_algorithm == "ES256"
    assert settings.human_jwt_leeway_seconds == 30


@pytest.mark.parametrize("leeway", [-1, 61])
def test_leeway_is_bounded(leeway: int) -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        _settings(human_jwt_leeway_seconds=leeway)


def test_the_algorithm_setting_accepts_only_es256() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        _settings(human_jwt_algorithm="HS256")


@pytest.mark.parametrize("environment", ["local", "test"])
def test_without_a_key_local_processes_start_and_answer_unavailable(
    environment: str, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        verifier = human_token_verifier_from_settings(
            _settings(environment=environment), FixedClock()
        )

    assert isinstance(verifier, UnconfiguredTokenVerifier)
    assert any(r.levelno == logging.WARNING for r in caplog.records)
    with pytest.raises(AuthenticationUnavailableError):
        verifier.verify(Secret("a.b.c"))


def test_without_a_key_a_hosted_process_refuses_to_start() -> None:
    with pytest.raises(HumanJwtConfigurationError, match="HUMAN_JWT_PUBLIC_KEY_FILE"):
        human_token_verifier_from_settings(_settings(environment="hosted"), FixedClock())


def test_a_configured_key_builds_a_working_verifier(
    tmp_path: Path, signing_key: ec.EllipticCurvePrivateKey
) -> None:
    path = _write_public_key(tmp_path / "public.pem", signing_key)
    settings = _settings(
        human_jwt_public_key_file=path,
        human_jwt_issuer=ISSUER,
        human_jwt_audience=AUDIENCE,
        human_jwt_leeway_seconds=5,
    )

    verifier = human_token_verifier_from_settings(settings, FixedClock())

    assert isinstance(verifier, Es256TokenVerifier)
    assert verifier.verify(Secret(_sign(signing_key, _claims()))) == VerifiedHumanToken(
        ISSUER, "user-1"
    )


@pytest.mark.parametrize("missing", ["human_jwt_issuer", "human_jwt_audience"])
def test_issuer_and_audience_are_required_with_a_key(
    tmp_path: Path, signing_key: ec.EllipticCurvePrivateKey, missing: str
) -> None:
    values: dict[str, Any] = {
        "human_jwt_public_key_file": _write_public_key(tmp_path / "public.pem", signing_key),
        "human_jwt_issuer": ISSUER,
        "human_jwt_audience": AUDIENCE,
    }
    del values[missing]

    with pytest.raises(HumanJwtConfigurationError, match=missing.upper()):
        human_token_verifier_from_settings(_settings(**values), FixedClock())


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("human_jwt_issuer", ""),
        ("human_jwt_issuer", "iss\x00"),
        ("human_jwt_issuer", "x" * 256),
        ("human_jwt_audience", ""),
        ("human_jwt_audience", "aud\n"),
    ],
)
def test_issuer_and_audience_must_be_usable_values(
    tmp_path: Path, signing_key: ec.EllipticCurvePrivateKey, field: str, value: str
) -> None:
    values: dict[str, Any] = {
        "human_jwt_public_key_file": _write_public_key(tmp_path / "public.pem", signing_key),
        "human_jwt_issuer": ISSUER,
        "human_jwt_audience": AUDIENCE,
        field: value,
    }
    with pytest.raises(HumanJwtConfigurationError, match=field.upper()):
        human_token_verifier_from_settings(_settings(**values), FixedClock())


@pytest.mark.parametrize("environment", ["local", "test", "hosted"])
def test_an_unreadable_key_file_refuses_to_start_everywhere(
    tmp_path: Path, environment: str
) -> None:
    settings = _settings(
        environment=environment,
        human_jwt_public_key_file=tmp_path / "absent.pem",
        human_jwt_issuer=ISSUER,
        human_jwt_audience=AUDIENCE,
    )
    with pytest.raises(HumanJwtConfigurationError, match="HUMAN_JWT_PUBLIC_KEY_FILE"):
        human_token_verifier_from_settings(settings, FixedClock())


def _pem_variants(tmp_path: Path) -> dict[str, Path]:
    p384 = ec.generate_private_key(ec.SECP384R1())
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ed = ed25519.Ed25519PrivateKey.generate()
    p256 = ec.generate_private_key(ec.SECP256R1())
    files = {
        "p384": _write_public_key(tmp_path / "p384.pem", p384),
        "rsa": _write_public_key(tmp_path / "rsa.pem", rsa_key),
        "ed25519": _write_public_key(tmp_path / "ed.pem", ed),
        "garbage": tmp_path / "garbage.pem",
        "private": tmp_path / "private.pem",
    }
    files["garbage"].write_bytes(
        b"-----BEGIN PUBLIC KEY-----\nnot base64\n-----END PUBLIC KEY-----\n"
    )
    files["private"].write_bytes(
        p256.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return files


@pytest.mark.parametrize("variant", ["p384", "rsa", "ed25519", "garbage", "private"])
def test_only_a_p256_public_key_is_accepted(tmp_path: Path, variant: str) -> None:
    path = _pem_variants(tmp_path)[variant]
    with pytest.raises(HumanJwtConfigurationError, match="HUMAN_JWT_PUBLIC_KEY_FILE"):
        load_public_key(path)


def test_a_configuration_error_never_echoes_the_file_content(tmp_path: Path) -> None:
    path = tmp_path / "private.pem"
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.write_bytes(pem)

    with pytest.raises(HumanJwtConfigurationError) as raised:
        load_public_key(path)

    body = pem.decode().splitlines()[1]
    assert body not in str(raised.value)
    assert raised.value.__cause__ is None or body not in str(raised.value.__cause__)
