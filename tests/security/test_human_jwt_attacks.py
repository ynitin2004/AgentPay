"""QA attacks on human JWT authentication (task M1-16; ADR-056, ADR-057, ADR-061; DATA_MODEL §6).

Written independently of the developer's tests in tests/unit/test_jwt_verifier.py. Covers what
those do not: real signatures under other EC algorithms and curves, the all-zero ("psychic")
signature, x5u/x5c headers, duplicate JSON members, base64url edge cases, the exact size and
leeway boundaries, C1 and very long identifiers, type confusion on every claim, verifier
exceptions, a log sweep over every attack, the settings-level fail-closed paths, and the
``dev_jwt.py`` key-handling rules. No database. Defects are strict xfails (docs/TESTING.md §4).
"""

from __future__ import annotations

import base64
import importlib.util
import json
import logging
import subprocess
import sys
import uuid
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType, TracebackType
from typing import Any, Self

import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.repositories import HumanAuthorityRow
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
T = 1_797_500_000
"""A whole-second instant, so leeway boundaries are exact."""
LEEWAY = 30
REPO_ROOT = Path(__file__).resolve().parents[2]


class FixedClock:
    def __init__(self, timestamp: float = T) -> None:
        self.timestamp = timestamp

    def now(self) -> datetime:
        return datetime.fromtimestamp(self.timestamp, UTC)


@pytest.fixture(scope="module")
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock()


@pytest.fixture
def verifier(key: ec.EllipticCurvePrivateKey, clock: FixedClock) -> Es256TokenVerifier:
    return Es256TokenVerifier(
        key.public_key(), issuer=ISSUER, audience=AUDIENCE, leeway_seconds=LEEWAY, clock=clock
    )


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _claims_json(**overrides: Any) -> str:
    claims: dict[str, Any] = {"iss": ISSUER, "aud": AUDIENCE, "sub": "qa-user", "exp": T + 600}
    claims.update(overrides)
    return json.dumps({k: v for k, v in claims.items() if v is not _DROP})


_DROP = object()


def _raw_sig(der: bytes, size: int) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def _sign_text(
    signing_key: ec.EllipticCurvePrivateKey,
    header_text: str,
    payload_text: str,
    *,
    digest: hashes.HashAlgorithm | None = None,
) -> str:
    """Sign exact header and payload texts (duplicate members, odd literals) with any EC key."""
    signing_input = _b64(header_text.encode("utf-8")) + "." + _b64(payload_text.encode("utf-8"))
    der = signing_key.sign(signing_input.encode("ascii"), ec.ECDSA(digest or hashes.SHA256()))
    size = (signing_key.curve.key_size + 7) // 8
    return signing_input + "." + _b64(_raw_sig(der, size))


def _es256(
    signing_key: ec.EllipticCurvePrivateKey,
    payload_text: str | None = None,
    header: Mapping[str, Any] | None = None,
) -> str:
    header_text = json.dumps(dict(header) if header is not None else {"alg": "ES256", "typ": "JWT"})
    return _sign_text(signing_key, header_text, payload_text or _claims_json())


def _outcome(verifier: Es256TokenVerifier, token: str) -> VerifiedHumanToken | HumanTokenRejection:
    return verifier.verify(Secret(token))


def _reason(verifier: Es256TokenVerifier, token: str) -> HumanTokenRejectionReason:
    outcome = _outcome(verifier, token)
    assert isinstance(outcome, HumanTokenRejection), f"accepted: {outcome!r}"
    return outcome.reason


def _accepted(verifier: Es256TokenVerifier, token: str) -> VerifiedHumanToken:
    outcome = _outcome(verifier, token)
    assert isinstance(outcome, VerifiedHumanToken), outcome
    return outcome


def test_the_baseline_token_is_accepted(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    """Every attack below changes one thing about this token."""
    assert _accepted(verifier, _es256(key)) == VerifiedHumanToken(ISSUER, "qa-user")


# --- algorithm and key confusion ---------------------------------------------------------


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
def test_alg_none_is_refused_with_or_without_a_real_signature(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, alg: str
) -> None:
    unsigned = _b64(json.dumps({"alg": alg}).encode()) + "." + _b64(_claims_json().encode()) + "."
    signed = _es256(key, header={"alg": alg, "typ": "JWT"})
    assert _reason(verifier, unsigned) is R.ALGORITHM
    assert _reason(verifier, signed) is R.ALGORITHM


@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
@pytest.mark.parametrize("encoding", ["pem", "der", "x962"])
def test_hmac_keyed_with_any_encoding_of_the_public_key_is_refused(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, alg: str, encoding: str
) -> None:
    public = key.public_key()
    secret = {
        "pem": public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        "der": public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        "x962": public.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        ),
    }[encoding]
    import hashlib
    import hmac

    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    signing_input = _b64(json.dumps({"alg": alg}).encode()) + "." + _b64(_claims_json().encode())
    mac = hmac.new(secret, signing_input.encode(), digest).digest()
    assert _reason(verifier, signing_input + "." + _b64(mac)) is R.ALGORITHM


@pytest.mark.parametrize(
    ("alg", "curve", "digest"),
    [
        ("ES384", ec.SECP384R1(), hashes.SHA384()),
        ("ES512", ec.SECP521R1(), hashes.SHA512()),
        ("ES256K", ec.SECP256K1(), hashes.SHA256()),
    ],
)
def test_real_signatures_under_other_ec_algorithms_are_refused_by_name(
    verifier: Es256TokenVerifier,
    alg: str,
    curve: ec.EllipticCurve,
    digest: hashes.HashAlgorithm,
) -> None:
    other = ec.generate_private_key(curve)
    token = _sign_text(other, json.dumps({"alg": alg}), _claims_json(), digest=digest)
    assert _reason(verifier, token) is R.ALGORITHM


@pytest.mark.parametrize("curve", [ec.SECP256K1(), ec.SECP384R1(), ec.SECP521R1()])
def test_an_es256_header_signed_with_a_key_on_another_curve_is_a_bad_signature(
    verifier: Es256TokenVerifier, curve: ec.EllipticCurve
) -> None:
    other = ec.generate_private_key(curve)
    token = _sign_text(other, json.dumps({"alg": "ES256"}), _claims_json())
    assert _reason(verifier, token) is R.SIGNATURE


def test_the_all_zero_psychic_signature_is_refused(verifier: Es256TokenVerifier) -> None:
    """CVE-2022-21449 shape: r = s = 0 must never verify."""
    signing_input = (
        _b64(json.dumps({"alg": "ES256"}).encode()) + "." + _b64(_claims_json().encode())
    )
    assert _reason(verifier, signing_input + "." + _b64(bytes(64))) is R.SIGNATURE


def test_r_and_s_equal_to_the_group_order_are_refused(verifier: Es256TokenVerifier) -> None:
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    signing_input = (
        _b64(json.dumps({"alg": "ES256"}).encode()) + "." + _b64(_claims_json().encode())
    )
    signature = order.to_bytes(32, "big") * 2
    assert _reason(verifier, signing_input + "." + _b64(signature)) is R.SIGNATURE


@pytest.mark.parametrize("pointer", ["jku", "x5u", "x5c", "jwk", "kid"])
def test_key_pointer_headers_cannot_bring_an_attacker_key(
    verifier: Es256TokenVerifier, pointer: str
) -> None:
    attacker = ec.generate_private_key(ec.SECP256R1())
    public_pem = attacker.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    value: Any = {
        "jku": "https://attacker.example/jwks.json",
        "x5u": "https://attacker.example/cert.pem",
        "x5c": [_b64(public_pem)],
        "jwk": json.loads(jwt.algorithms.ECAlgorithm.to_jwk(attacker.public_key())),
        "kid": "../../../../dev/null",
    }[pointer]
    token = _es256(attacker, header={"alg": "ES256", pointer: value})
    assert _reason(verifier, token) is R.SIGNATURE


@pytest.mark.parametrize(
    "extra", [{"crit": []}, {"crit": ["exp"]}, {"b64": True}, {"b64": False, "crit": ["b64"]}]
)
def test_crit_and_b64_headers_are_refused_even_when_signed(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, extra: dict[str, Any]
) -> None:
    token = _es256(key, header={"alg": "ES256", **extra})
    assert _reason(verifier, token) is R.MALFORMED


# --- duplicate JSON members: no parser differential --------------------------------------


def test_duplicate_alg_is_read_lexically_last_by_both_checks(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    """RFC 7515 §4 allows last-member-wins. What matters is that the pre-check and PyJWS
    agree, so a header cannot show ``ES256`` to one and ``none`` to the other."""
    payload = _claims_json()
    none_last = _sign_text(key, '{"alg":"ES256","alg":"none"}', payload)
    es256_last = _sign_text(key, '{"alg":"none","alg":"ES256"}', payload)
    assert _reason(verifier, none_last) is R.ALGORITHM
    assert _accepted(verifier, es256_last).subject == "qa-user"


def test_duplicate_claims_are_read_lexically_last(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    header = json.dumps({"alg": "ES256"})
    good_iss_last = (
        f'{{"iss":"https://evil.test","iss":"{ISSUER}","aud":"{AUDIENCE}",'
        f'"sub":"first","sub":"second","exp":{T + 600}}}'
    )
    bad_iss_last = (
        f'{{"iss":"{ISSUER}","iss":"https://evil.test","aud":"{AUDIENCE}",'
        f'"sub":"qa","exp":{T + 600}}}'
    )
    bad_exp_last = (
        f'{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"qa","exp":{T + 600},"exp":{T - 600}}}'
    )
    assert _accepted(verifier, _sign_text(key, header, good_iss_last)).subject == "second"
    assert _reason(verifier, _sign_text(key, header, bad_iss_last)) is R.ISSUER
    assert _reason(verifier, _sign_text(key, header, bad_exp_last)) is R.EXPIRED


# --- shape and encoding ------------------------------------------------------------------


@pytest.mark.parametrize("header_text", ["[]", '"ES256"', "256", "null", "true", "{", "", "\x00"])
def test_a_header_that_is_not_a_json_object_is_malformed(
    verifier: Es256TokenVerifier, header_text: str
) -> None:
    token = _b64(header_text.encode()) + "." + _b64(_claims_json().encode()) + "." + _b64(b"x")
    assert _reason(verifier, token) is R.MALFORMED


def test_a_utf8_bom_or_utf16_header_is_not_a_route_around_the_alg_check(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    for header_bytes in [
        b"\xef\xbb\xbf" + b'{"alg":"none"}',
        '{"alg":"none"}'.encode("utf-16"),
        '{"alg":"HS256"}'.encode("utf-32"),
    ]:
        token = _b64(header_bytes) + "." + _b64(_claims_json().encode()) + "."
        assert _reason(verifier, token) in {R.MALFORMED, R.ALGORITHM}


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda t: t.replace(".", "=.", 1), id="padding-in-header"),
        pytest.param(lambda t: t + "=", id="padding-on-signature"),
        pytest.param(lambda t: t + "==", id="double-padding-on-signature"),
        pytest.param(lambda t: "+" + t[1:], id="standard-base64-plus"),
        pytest.param(lambda t: "/" + t[1:], id="standard-base64-slash"),
        pytest.param(lambda t: t.replace(".", " .", 1), id="space"),
        pytest.param(lambda t: t + "\n", id="trailing-newline"),
        pytest.param(lambda t: " " + t, id="leading-space"),
        pytest.param(lambda t: t + ".", id="four-segments"),
        pytest.param(lambda t: t + "." + t.split(".")[0] + ".x", id="five-segments-jwe"),
        pytest.param(lambda t: "." + t.split(".", 1)[1], id="empty-header"),
        pytest.param(lambda t: t.split(".")[0] + "..x", id="empty-payload"),
        pytest.param(lambda t: "Bearer " + t, id="scheme-included"),
        pytest.param(lambda t: t.replace("e", chr(0x0435), 1), id="cyrillic-homoglyph"),
        pytest.param(lambda t: t + "\x00", id="trailing-nul"),
    ],
)
def test_encoding_tricks_never_verify(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, mutate: Any
) -> None:
    token = mutate(_es256(key))
    assert _reason(verifier, token) in {R.MALFORMED, R.SIGNATURE}


def test_a_header_segment_of_impossible_base64_length_is_malformed(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    header, payload, signature = _es256(key).split(".")
    # A segment 1 mod 4 long decodes to no byte sequence.
    bad = header + "A" * ((1 - len(header)) % 4 or 4)
    assert len(bad) % 4 == 1
    assert _reason(verifier, f"{bad}.{payload}.{signature}") is R.MALFORMED


def _padded_token(key: ec.EllipticCurvePrivateKey, length: int) -> str:
    """A validly signed token of exactly ``length`` characters.

    A base64url segment can never be 1 mod 4 long, so some totals need the header and the
    payload both resized: search a small grid of header ``kid`` and payload filler sizes.
    """
    base = len(_es256(key, _claims_json(pad=""), header={"alg": "ES256", "kid": ""}))
    estimate = (length - base) * 3 // 4
    for kid in range(4):
        for filler in range(max(0, estimate - 8), estimate + 8):
            token = _es256(
                key, _claims_json(pad="a" * filler), header={"alg": "ES256", "kid": "k" * kid}
            )
            if len(token) == length:
                return token
    raise AssertionError(f"could not build a token of exactly {length} characters")


def test_the_size_limit_boundary_is_exact(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    at_limit = _padded_token(key, MAX_TOKEN_BYTES)
    over_limit = _padded_token(key, MAX_TOKEN_BYTES + 1)
    assert len(at_limit) == MAX_TOKEN_BYTES and len(over_limit) == MAX_TOKEN_BYTES + 1
    assert _accepted(verifier, at_limit).subject == "qa-user"
    assert _reason(verifier, over_limit) is R.MALFORMED


def test_an_oversized_value_is_refused_before_any_decoding(
    verifier: Es256TokenVerifier, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[object] = []
    monkeypatch.setattr(base64, "urlsafe_b64decode", lambda *a, **k: calls.append(a))
    assert _reason(verifier, "a" * 5_000_000 + ".b.c") is R.MALFORMED
    assert calls == []


def test_deeply_nested_json_is_malformed_not_a_crash(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    nested_header = '{"alg":"ES256","x":' + "[" * 3000 + "]" * 3000 + "}"
    nested_payload = _claims_json()[:-1] + ',"x":' + "[" * 3000 + "]" * 3000 + "}"
    header_token = _b64(nested_header.encode()) + "." + _b64(_claims_json().encode()) + ".AA"
    assert _reason(verifier, header_token) is R.MALFORMED
    assert _reason(verifier, _es256(key, nested_payload)) is R.MALFORMED


def test_an_integer_too_long_for_python_to_parse_is_refused(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    """Over ``sys.int_info.str_digits_check_threshold`` digits json raises ValueError."""
    payload = _claims_json()[:-1] + ',"exp2":' + "9" * 5000 + "}"
    assert _reason(verifier, _es256(key, payload)) is R.MALFORMED


# --- claims ------------------------------------------------------------------------------


@pytest.mark.parametrize("missing", ["exp", "iss", "aud", "sub"])
def test_each_missing_required_claim_is_jwt_claims_even_with_role_claims_present(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, missing: str
) -> None:
    payload = _claims_json(**{missing: _DROP, "role": "tenant_admin", "platform_admin": True})
    assert _reason(verifier, _es256(key, payload)) is R.CLAIMS


def test_an_empty_payload_object_is_jwt_claims(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    assert _reason(verifier, _es256(key, "{}")) is R.CLAIMS


@pytest.mark.parametrize(
    "aud",
    [
        [],
        ["other-api"],
        [AUDIENCE, 5],
        [AUDIENCE, None],
        [[AUDIENCE]],
        5,
        None,
        True,
        {"aud": AUDIENCE},
        AUDIENCE + " ",
        AUDIENCE.upper(),
        "x" + AUDIENCE + "x",
        AUDIENCE[:-1],
        "",
    ],
)
def test_aud_must_be_a_string_or_string_list_containing_the_audience(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, aud: Any
) -> None:
    assert _reason(verifier, _es256(key, _claims_json(aud=aud))) is R.AUDIENCE


def test_aud_list_with_the_audience_and_others_is_accepted(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    assert _accepted(verifier, _es256(key, _claims_json(aud=["a", AUDIENCE, "b"])))


@pytest.mark.parametrize(
    "iss",
    [
        [ISSUER],
        None,
        5,
        {"iss": ISSUER},
        ISSUER + "/",
        ISSUER.upper(),
        ISSUER + "\u0000",
        ISSUER + "\u0085",
        ISSUER + chr(0x2028),
        chr(0xFEFF) + ISSUER,
        ISSUER + "x" * 4_000,  # long, but the token stays under the 8,192-byte limit
        "",
    ],
)
def test_iss_must_equal_the_configured_issuer_exactly(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, iss: Any
) -> None:
    assert _reason(verifier, _es256(key, _claims_json(iss=iss))) is R.ISSUER


@pytest.mark.parametrize(
    "sub",
    [
        "",
        "x" * 256,
        "x" * 5000,
        123,
        0,
        1.5,
        True,
        None,
        ["qa-user"],
        {"$ne": None},
        "qa\u0085user",  # C1 NEL
        "qa\u009fuser",  # C1 APC
        "qa\u007fuser",  # DEL
        "qa\tuser",
        "qa\nuser",
        "qa\x1buser",
    ],
)
def test_sub_type_length_and_control_characters_are_jwt_claims(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, sub: Any
) -> None:
    assert _reason(verifier, _es256(key, _claims_json(sub=sub))) is R.CLAIMS


def test_sub_of_exactly_255_characters_is_accepted(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    sub = "s" * 255
    assert _accepted(verifier, _es256(key, _claims_json(sub=sub))).subject == sub


def test_a_255_character_sub_of_astral_characters_counts_code_points(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    """``char_length`` in PostgreSQL counts code points; so must the Python rule."""
    sub = "\U0001f600" * 255
    assert _accepted(verifier, _es256(key, _claims_json(sub=sub))).subject == sub
    assert _reason(verifier, _es256(key, _claims_json(sub=sub + "a"))) is R.CLAIMS


@pytest.mark.parametrize("claim", ["exp", "nbf", "iat"])
@pytest.mark.parametrize(
    "literal",
    ['"1797500600"', "true", "false", "null", "[]", "{}", "NaN", "Infinity", "-Infinity", "1e999"],
)
def test_time_claims_of_the_wrong_type_or_not_finite_are_jwt_claims(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, claim: str, literal: str
) -> None:
    base = json.loads(_claims_json())
    base[claim] = "__X__"
    payload = json.dumps(base).replace('"__X__"', literal)
    assert _reason(verifier, _es256(key, payload)) is R.CLAIMS


def test_a_huge_but_parseable_exp_is_not_an_error(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    """No overflow path: a 300-digit exp compares as a Python int. (No maximum lifetime is
    specified in DATA_MODEL §6; the identity provider owns token lifetime.)"""
    assert _accepted(verifier, _es256(key, _claims_json(exp=10**300)))
    assert _reason(verifier, _es256(key, _claims_json(exp=-(10**300)))) is R.EXPIRED
    assert _reason(verifier, _es256(key, _claims_json(nbf=10**300))) is R.NOT_YET_VALID


# --- exact leeway boundaries (T is a whole second; leeway 30) ----------------------------


@pytest.mark.parametrize(
    ("exp", "expected"),
    [
        (T - LEEWAY - 1, R.EXPIRED),
        (T - LEEWAY, R.EXPIRED),
        (T - LEEWAY + 0.001, None),
        (T - LEEWAY + 1, None),
        (T, None),
    ],
)
def test_exp_leeway_boundary(
    verifier: Es256TokenVerifier,
    key: ec.EllipticCurvePrivateKey,
    exp: float,
    expected: HumanTokenRejectionReason | None,
) -> None:
    """Expired when ``exp <= now - leeway`` (RFC 7519 §4.1.4: must be before exp)."""
    outcome = _outcome(verifier, _es256(key, _claims_json(exp=exp)))
    if expected is None:
        assert isinstance(outcome, VerifiedHumanToken), outcome
    else:
        assert outcome == HumanTokenRejection(expected)


@pytest.mark.parametrize("claim", ["nbf", "iat"])
@pytest.mark.parametrize(
    ("offset", "expected"),
    [
        (LEEWAY - 1, None),
        (LEEWAY, None),
        (LEEWAY + 0.001, R.NOT_YET_VALID),
        (LEEWAY + 1, R.NOT_YET_VALID),
    ],
)
def test_nbf_and_iat_leeway_boundary(
    verifier: Es256TokenVerifier,
    key: ec.EllipticCurvePrivateKey,
    claim: str,
    offset: float,
    expected: HumanTokenRejectionReason | None,
) -> None:
    outcome = _outcome(verifier, _es256(key, _claims_json(**{claim: T + offset})))
    if expected is None:
        assert isinstance(outcome, VerifiedHumanToken), outcome
    else:
        assert outcome == HumanTokenRejection(expected)


def test_with_zero_leeway_exp_equal_to_now_is_expired(key: ec.EllipticCurvePrivateKey) -> None:
    strict = Es256TokenVerifier(
        key.public_key(), issuer=ISSUER, audience=AUDIENCE, leeway_seconds=0, clock=FixedClock()
    )
    assert _reason(strict, _es256(key, _claims_json(exp=T))) is R.EXPIRED
    assert _accepted(strict, _es256(key, _claims_json(exp=T + 1)))
    assert _reason(strict, _es256(key, _claims_json(nbf=T + 1))) is R.NOT_YET_VALID
    assert _accepted(strict, _es256(key, _claims_json(nbf=T)))


def test_a_signature_failure_is_reported_before_an_expiry(
    verifier: Es256TokenVerifier,
) -> None:
    """An unauthenticated payload must not choose the reason (no expiry oracle)."""
    stranger = ec.generate_private_key(ec.SECP256R1())
    assert _reason(verifier, _es256(stranger, _claims_json(exp=0, iss="x"))) is R.SIGNATURE


# --- authority never comes from the token ------------------------------------------------


_FORGED_AUTHORITY: dict[str, Any] = {
    "role": "tenant_admin",
    "roles": ["tenant_admin", "approver", "platform_admin"],
    "tenant_id": str(uuid.uuid4()),
    "tenant": str(uuid.uuid4()),
    "scope": "agents:admin purchase:create",
    "scp": ["agents:admin"],
    "platform_admin": True,
    "is_admin": True,
    "admin": True,
    "groups": ["platform_admin"],
    "app_metadata": {"role": "tenant_admin", "platform_admin": True},
    "user_metadata": {"role": "tenant_admin"},
    "https://agentpay/roles": ["tenant_admin"],
    "human_principal_id": str(uuid.uuid4()),
}


class _OneRowUow:
    """A Unit of Work whose only repository answers one fixed authentication read."""

    def __init__(self, row: HumanAuthorityRow | None, log: list[tuple[str, str]]) -> None:
        self._row = row
        self._log = log
        self.human_principals = self

    def find_for_authentication(self, issuer: str, subject: str) -> HumanAuthorityRow | None:
        self._log.append((issuer, subject))
        return self._row

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None

    def commit(self) -> None:
        raise AssertionError("authentication must not write")


def _authenticate(
    verifier: Es256TokenVerifier, row: HumanAuthorityRow | None, token: str
) -> tuple[HumanPrincipal | HumanTokenRejection, list[tuple[str, str]]]:
    log: list[tuple[str, str]] = []
    use_case = AuthenticateHuman(lambda: _OneRowUow(row, log), verifier)  # type: ignore[arg-type,return-value]
    return use_case(Secret(token)), log


def test_forged_authority_claims_on_an_unknown_subject_grant_nothing(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    principal, lookups = _authenticate(
        verifier, None, _es256(key, _claims_json(**_FORGED_AUTHORITY))
    )
    assert principal == HumanPrincipal(ISSUER, "qa-user", None, None, frozenset(), False)
    assert lookups == [(ISSUER, "qa-user")]
    assert isinstance(principal, HumanPrincipal)
    for required in HumanAuthority:
        decision = check_human_authority(principal, required)
        assert not decision.allowed and decision.problem_code == "insufficient_role"


def test_forged_claims_cannot_widen_an_approver_or_move_their_tenant(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    tenant_a = uuid.uuid4()
    row = HumanAuthorityRow(uuid.uuid4(), False, tenant_a, tenant_admin=False, approver=True)
    principal, _ = _authenticate(verifier, row, _es256(key, _claims_json(**_FORGED_AUTHORITY)))
    assert isinstance(principal, HumanPrincipal)
    assert principal.tenant_id == tenant_a
    assert principal.roles == frozenset({Role.APPROVER})
    assert not principal.platform_admin
    assert check_human_authority(principal, HumanAuthority.APPROVER).allowed
    assert not check_human_authority(principal, HumanAuthority.TENANT_ADMIN).allowed
    assert not check_human_authority(principal, HumanAuthority.PLATFORM_ADMIN).allowed


def test_platform_admin_has_no_tenant_authority_and_tenant_admin_no_platform_authority(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    platform, _ = _authenticate(
        verifier, HumanAuthorityRow(uuid.uuid4(), True, None, False, False), _es256(key)
    )
    admin, _ = _authenticate(
        verifier, HumanAuthorityRow(uuid.uuid4(), False, uuid.uuid4(), True, False), _es256(key)
    )
    assert isinstance(platform, HumanPrincipal) and isinstance(admin, HumanPrincipal)
    assert check_human_authority(platform, HumanAuthority.PLATFORM_ADMIN).allowed
    assert not check_human_authority(platform, HumanAuthority.TENANT_ADMIN).allowed
    assert not check_human_authority(platform, HumanAuthority.APPROVER).allowed
    assert check_human_authority(admin, HumanAuthority.TENANT_ADMIN).allowed
    assert not check_human_authority(admin, HumanAuthority.PLATFORM_ADMIN).allowed
    assert not check_human_authority(admin, HumanAuthority.APPROVER).allowed


def test_role_flags_without_a_tenant_are_dropped(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    """A repository row with role flags but no tenant (impossible by FK, but a buggy join could
    produce it) must not yield roles."""
    row = HumanAuthorityRow(uuid.uuid4(), False, None, tenant_admin=True, approver=True)
    principal, _ = _authenticate(verifier, row, _es256(key))
    assert isinstance(principal, HumanPrincipal)
    assert principal.roles == frozenset() and principal.tenant_id is None


def test_a_rejected_token_never_reaches_the_repository(verifier: Es256TokenVerifier) -> None:
    stranger = ec.generate_private_key(ec.SECP256R1())
    outcome, lookups = _authenticate(verifier, None, _es256(stranger))
    assert outcome == HumanTokenRejection(R.SIGNATURE)
    assert lookups == []


def test_a_principal_with_authority_but_no_row_cannot_be_constructed() -> None:
    with pytest.raises(ValueError):
        HumanPrincipal(ISSUER, "x", None, None, frozenset(), True)
    with pytest.raises(ValueError):
        HumanPrincipal(ISSUER, "x", None, uuid.uuid4(), frozenset({Role.TENANT_ADMIN}), False)
    with pytest.raises(ValueError):
        HumanPrincipal(ISSUER, "x", uuid.uuid4(), uuid.uuid4(), frozenset(), False)


# --- fail closed -------------------------------------------------------------------------


@pytest.mark.parametrize("error", [RuntimeError, KeyError, MemoryError, OverflowError, TypeError])
def test_an_unexpected_verifier_exception_is_a_rejection_and_logs_only_its_type(
    verifier: Es256TokenVerifier,
    key: ec.EllipticCurvePrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    error: type[Exception],
) -> None:
    token = _es256(key)

    def explode(*args: object, **kwargs: object) -> object:
        raise error(token)  # the message quotes the token, as a library error might

    monkeypatch.setattr(verifier._jws, "decode_complete", explode)
    caplog.set_level(logging.DEBUG)
    assert _reason(verifier, token) is R.MALFORMED
    _assert_nothing_from_tokens_logged(caplog, [token])


def test_a_database_error_during_the_read_propagates_and_yields_no_principal(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey
) -> None:
    class Down(_OneRowUow):
        def find_for_authentication(self, issuer: str, subject: str) -> HumanAuthorityRow | None:
            raise ConnectionError("database unavailable")

    use_case = AuthenticateHuman(lambda: Down(None, []), verifier)  # type: ignore[arg-type,return-value]
    with pytest.raises(ConnectionError):
        use_case(Secret(_es256(key)))


def test_a_clock_failure_propagates_rather_than_skipping_expiry(
    verifier: Es256TokenVerifier, key: ec.EllipticCurvePrivateKey, clock: FixedClock
) -> None:
    def broken() -> datetime:
        raise OSError("clock")

    clock.now = broken  # type: ignore[method-assign]
    with pytest.raises(OSError):
        verifier.verify(Secret(_es256(key)))


def test_the_unconfigured_verifier_never_accepts(key: ec.EllipticCurvePrivateKey) -> None:
    for token in [_es256(key), "", "x.y.z"]:
        with pytest.raises(AuthenticationUnavailableError):
            UnconfiguredTokenVerifier().verify(Secret(token))


def _settings(**values: Any) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    import os

    for name in list(os.environ):
        if name.startswith("AGENTPAY_"):
            monkeypatch.delenv(name)
    yield


def _write_public(path: Path, public: Any) -> Path:
    path.write_bytes(
        public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


@pytest.mark.usefixtures("clean_env")
@pytest.mark.parametrize("variant", ["empty", "der", "directory", "certificate-like", "p256k1"])
def test_unusable_key_files_refuse_to_start(tmp_path: Path, variant: str) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / "public.pem"
    if variant == "empty":
        path.write_bytes(b"")
    elif variant == "der":
        path.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    elif variant == "directory":
        path.mkdir()
    elif variant == "certificate-like":
        path.write_bytes(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    else:
        _write_public(path, ec.generate_private_key(ec.SECP256K1()).public_key())
    settings = _settings(
        environment="local",
        human_jwt_public_key_file=path,
        human_jwt_issuer=ISSUER,
        human_jwt_audience=AUDIENCE,
    )
    with pytest.raises(HumanJwtConfigurationError):
        human_token_verifier_from_settings(settings, FixedClock())


@pytest.mark.usefixtures("clean_env")
def test_an_encrypted_or_plain_private_key_file_refuses_to_start(tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    for name, encryption in [
        ("plain.pem", serialization.NoEncryption()),
        ("encrypted.pem", serialization.BestAvailableEncryption(b"pw")),
    ]:
        path = tmp_path / name
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
            )
        )
        with pytest.raises(HumanJwtConfigurationError) as raised:
            load_public_key(path)
        assert "PRIVATE" not in str(raised.value) and "MI" not in str(raised.value)


@pytest.mark.usefixtures("clean_env")
@pytest.mark.parametrize("environment", ["local", "test", "hosted"])
@pytest.mark.parametrize("missing", [{"human_jwt_issuer": None}, {"human_jwt_audience": None}])
def test_a_key_without_issuer_or_audience_refuses_to_start(
    tmp_path: Path, environment: str, missing: dict[str, Any]
) -> None:
    path = _write_public(
        tmp_path / "public.pem", ec.generate_private_key(ec.SECP256R1()).public_key()
    )
    values: dict[str, Any] = {
        "environment": environment,
        "human_jwt_public_key_file": path,
        "human_jwt_issuer": ISSUER,
        "human_jwt_audience": AUDIENCE,
        **missing,
    }
    with pytest.raises(HumanJwtConfigurationError):
        human_token_verifier_from_settings(_settings(**values), FixedClock())


@pytest.mark.usefixtures("clean_env")
def test_hosted_without_a_key_refuses_to_start_even_with_issuer_and_audience() -> None:
    settings = _settings(environment="hosted", human_jwt_issuer=ISSUER, human_jwt_audience=AUDIENCE)
    with pytest.raises(HumanJwtConfigurationError):
        human_token_verifier_from_settings(settings, FixedClock())


@pytest.mark.usefixtures("clean_env")
@pytest.mark.parametrize("value", ["HS256", "none", "RS256", "ES384", "es256"])
def test_the_algorithm_cannot_be_configured_away_from_es256(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("AGENTPAY_HUMAN_JWT_ALGORITHM", value)
    with pytest.raises(ValueError):
        Settings(_env_file=None)  # type: ignore[call-arg]


@pytest.mark.usefixtures("clean_env")
@pytest.mark.parametrize("value", ["-1", "61", "30.5", "1e1", "true", "3600"])
def test_leeway_outside_0_to_60_whole_seconds_is_refused(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("AGENTPAY_HUMAN_JWT_LEEWAY_SECONDS", value)
    with pytest.raises(ValueError):
        Settings(_env_file=None)  # type: ignore[call-arg]


def test_the_verifier_constructor_refuses_bad_leeway_and_keys(
    key: ec.EllipticCurvePrivateKey,
) -> None:
    for leeway in [-1, 61, True]:
        with pytest.raises(ValueError):
            Es256TokenVerifier(
                key.public_key(),
                issuer=ISSUER,
                audience=AUDIENCE,
                leeway_seconds=leeway,
                clock=FixedClock(),
            )
    with pytest.raises(TypeError):
        Es256TokenVerifier(
            ec.generate_private_key(ec.SECP384R1()).public_key(),
            issuer=ISSUER,
            audience=AUDIENCE,
            leeway_seconds=0,
            clock=FixedClock(),
        )
    with pytest.raises(TypeError):
        Es256TokenVerifier(
            key,  # type: ignore[arg-type]
            issuer=ISSUER,
            audience=AUDIENCE,
            leeway_seconds=0,
            clock=FixedClock(),
        )


# --- nothing from a token is logged ------------------------------------------------------


def _assert_nothing_from_tokens_logged(caplog: pytest.LogCaptureFixture, tokens: list[str]) -> None:
    fragments: set[str] = set()
    for token in tokens:
        for segment in token.split("."):
            if len(segment) >= 8:
                fragments.add(segment[:16])
                fragments.add(segment[-16:])
    fragments |= {"qa-user", "attacker-sub"}
    for record in caplog.records:
        text = record.getMessage() + " " + repr(record.__dict__)
        for fragment in fragments:
            assert fragment not in text, f"{fragment!r} logged by {record.name}"


def test_no_attack_logs_anything_from_the_token(
    verifier: Es256TokenVerifier,
    key: ec.EllipticCurvePrivateKey,
    caplog: pytest.LogCaptureFixture,
) -> None:
    stranger = ec.generate_private_key(ec.SECP256R1())
    tokens = [
        _es256(key, _claims_json(sub="attacker-sub")),
        _es256(stranger, _claims_json(sub="attacker-sub")),
        _es256(key, _claims_json(sub="attacker-sub", exp=0)),
        _es256(key, _claims_json(sub="attacker-sub", iss="evil")),
        _es256(key, _claims_json(sub="attacker-sub", aud="evil")),
        _es256(key, _claims_json(sub="attacker-sub", nbf=T + 3600)),
        _es256(key, _claims_json(sub="attacker-sub\u0085")),
        _es256(key, header={"alg": "none"}),
        _es256(key, header={"alg": "ES256", "crit": ["x"]}),
        "attacker-sub." * 1000,
    ]
    caplog.set_level(logging.DEBUG)
    for token in tokens:
        verifier.verify(Secret(token))
    _assert_nothing_from_tokens_logged(caplog, tokens)


# --- scripts/dev_jwt.py ------------------------------------------------------------------


def _dev_jwt() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "dev_jwt_qa", REPO_ROOT / "scripts" / "dev_jwt.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.usefixtures("clean_env")
@pytest.mark.parametrize("existing", ["private.pem", "public.pem"])
def test_dev_jwt_never_overwrites_either_half_of_a_keypair(tmp_path: Path, existing: str) -> None:
    dev_jwt = _dev_jwt()
    (tmp_path / existing).write_bytes(b"keep me")
    assert dev_jwt.generate_keys(tmp_path) == 1
    assert (tmp_path / existing).read_bytes() == b"keep me"
    other = "public.pem" if existing == "private.pem" else "private.pem"
    assert not (tmp_path / other).exists()


@pytest.mark.usefixtures("clean_env")
@pytest.mark.parametrize("command", [["generate-keys"], ["mint", "--subject", "x"]])
def test_dev_jwt_refuses_hosted_before_touching_any_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: list[str]
) -> None:
    dev_jwt = _dev_jwt()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTPAY_ENVIRONMENT", "hosted")
    monkeypatch.setenv("AGENTPAY_HUMAN_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("AGENTPAY_HUMAN_JWT_AUDIENCE", AUDIENCE)
    arguments = command + (["--dir", str(tmp_path / "k")] if command[0] == "generate-keys" else [])
    assert dev_jwt.main(arguments) == 1
    assert list(tmp_path.iterdir()) == []


def test_dev_jwt_default_key_paths_are_git_ignored() -> None:
    for relative in [".local/dev-jwt/private.pem", ".local/dev-jwt/public.pem", "x/.local/y"]:
        result = subprocess.run(  # noqa: S603 -- fixed argv, no shell
            ["git", "check-ignore", "-q", relative],  # noqa: S607 -- git on PATH
            cwd=REPO_ROOT,
            check=False,
        )
        assert result.returncode == 0, f"{relative} is not git-ignored"


def test_no_private_key_material_is_tracked_or_unignored_in_the_repository() -> None:
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],  # noqa: S607
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
    ).stdout.split(b"\0")
    marker = b"-----BEGIN " + b"EC PRIVATE KEY-----"
    pkcs8 = b"-----BEGIN " + b"PRIVATE KEY-----"
    offenders = []
    for name in filter(None, listed):
        path = REPO_ROOT / name.decode()
        if path.is_file() and path.suffix not in {".lock"}:
            data = path.read_bytes()
            if marker in data or pkcs8 in data:
                offenders.append(name.decode())
    assert offenders == []


def test_python_runtime_parses_json_constants_the_verifier_relies_on() -> None:
    """Guard: the NaN/Infinity tests above only mean something if json accepts them."""
    assert json.loads("NaN") != json.loads("NaN")
    assert sys.int_info.str_digits_check_threshold > 0
