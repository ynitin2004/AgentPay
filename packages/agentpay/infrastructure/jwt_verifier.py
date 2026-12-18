"""Human JWT verification with PyJWT, ES256 pinned (ADR-061, DATA_MODEL §6, API_SPEC §3.3).

Order of checks, each failing closed to one ``HumanTokenRejectionReason``:

1. Shape, before any parsing: ASCII text, at most 8,192 bytes, three base64url segments
   (header and payload non-empty). Header and payload JSON nested deeper than
   ``MAX_JSON_NESTING`` is malformed, checked before any JSON parse (the header before PyJWT
   sees the token).
2. Header, unverified but used only to refuse: a JSON object whose ``alg`` is exactly
   ``ES256``, with no ``crit`` or ``b64`` (no token this API accepts uses either; refusing
   them keeps PyJWT's unencoded-payload path unreachable).
3. Signature, with the one configured P-256 public key. PyJWS is built with ``ES256`` as its
   only algorithm and is passed ``algorithms=["ES256"]``. The key is never chosen from the
   token: ``kid``, ``jwk``, ``jku``, ``x5u`` and ``x5c`` are ignored, so neither key confusion
   nor an embedded attacker key can apply.
4. Claims, only after the signature holds, so an unauthenticated payload never decides the
   reason beyond "malformed": required ``exp``, ``iss``, ``aud``, ``sub``; exact ``iss``;
   ``aud`` contains the audience; ``sub`` storable (QA-M1-18-1); numeric, finite times; then
   ``exp`` against now minus the leeway and ``nbf``/``iat`` against now plus the leeway.

Claims are checked here rather than by PyJWT's claim options so that each reason comes from
this module's own check, never from an exception's class or text (DATA_MODEL §6), and so the
clock is the injected one. Nothing from the token is logged.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import math
import re
from pathlib import Path
from typing import Any

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agentpay.application.errors import AuthenticationUnavailableError
from agentpay.application.ports import AuthenticationUnavailableCause, Clock, HumanTokenVerifier
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.human_tokens import (
    MAX_TOKEN_BYTES,
    HumanTokenRejection,
    HumanTokenRejectionReason,
    InvalidHumanIdentifierError,
    VerifiedHumanToken,
    check_human_identifier,
)
from agentpay.infrastructure.settings import ENV_PREFIX, Settings

logger = logging.getLogger(__name__)

PINNED_ALGORITHM = "ES256"
MAX_LEEWAY_SECONDS = 60
REQUIRED_CLAIMS = ("exp", "iss", "aud", "sub")
_TIME_CLAIMS = ("exp", "nbf", "iat")
_UNSUPPORTED_HEADERS = frozenset({"crit", "b64"})
# Header and claims of any token this API accepts are flat or one level deep; 16 leaves room
# while keeping the check independent of the interpreter's recursion limit (API_SPEC §3.5 R9).
MAX_JSON_NESTING = 16
# The signature segment may be empty so that an unsigned ``alg: none`` token is reported as
# ``jwt_algorithm``, which says what was attempted; an empty ES256 signature never verifies.
_COMPACT_JWS = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", re.ASCII)

_KEY_FILE = ENV_PREFIX + "HUMAN_JWT_PUBLIC_KEY_FILE"
_ISSUER = ENV_PREFIX + "HUMAN_JWT_ISSUER"
_AUDIENCE = ENV_PREFIX + "HUMAN_JWT_AUDIENCE"

R = HumanTokenRejectionReason


class HumanJwtConfigurationError(RuntimeError):
    """The human-token settings are missing or unusable; the process must not start.
    Messages name the setting and the rule, never file content."""


class _Rejected(Exception):
    def __init__(self, reason: HumanTokenRejectionReason) -> None:
        self.reason = reason


def _exceeds_nesting(text: bytes) -> bool:
    """True when ``[``/``{`` nesting outside JSON strings goes beyond ``MAX_JSON_NESTING``.

    Checked before ``json.loads`` because whether CPython raises ``RecursionError`` on deep
    nesting depends on the platform's stack, which would make the rejection reason (or
    acceptance) platform-dependent. Unbalanced text is left for ``json.loads`` to refuse.
    """
    depth = 0
    in_string = False
    escaped = False
    for byte in text:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):  # [ {
            depth += 1
            if depth > MAX_JSON_NESTING:
                return True
        elif byte in (0x5D, 0x7D):  # ] }
            depth -= 1
    return False


def _loads_bounded(text: bytes) -> Any:
    if _exceeds_nesting(text):
        raise _Rejected(R.MALFORMED)
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise _Rejected(R.MALFORMED) from None


def _b64url_json(segment: str) -> Any:
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError):
        raise _Rejected(R.MALFORMED) from None
    return _loads_bounded(raw)


def _is_numeric_date(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


class Es256TokenVerifier:
    """Implements ``agentpay.application.ports.HumanTokenVerifier`` with one P-256 key."""

    __slots__ = ("_audience", "_clock", "_issuer", "_jws", "_key", "_leeway")

    def __init__(
        self,
        public_key: ec.EllipticCurvePublicKey,
        *,
        issuer: str,
        audience: str,
        leeway_seconds: int,
        clock: Clock,
    ) -> None:
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
            public_key.curve, ec.SECP256R1
        ):
            raise TypeError("the human-token key must be a P-256 public key")
        if isinstance(leeway_seconds, bool) or not 0 <= leeway_seconds <= MAX_LEEWAY_SECONDS:
            raise ValueError(f"leeway must be 0 to {MAX_LEEWAY_SECONDS} seconds")
        self._key = public_key
        self._issuer = check_human_identifier(issuer, "issuer")
        self._audience = check_human_identifier(audience, "audience")
        self._leeway = leeway_seconds
        self._clock = clock
        self._jws = jwt.PyJWS(algorithms=[PINNED_ALGORITHM])

    def __repr__(self) -> str:
        return f"Es256TokenVerifier(issuer={self._issuer!r}, audience={self._audience!r})"

    def verify(self, token: Secret) -> VerifiedHumanToken | HumanTokenRejection:
        try:
            return self._verify(token.reveal())
        except _Rejected as rejected:
            return HumanTokenRejection(rejected.reason)

    def _verify(self, value: str | bytes) -> VerifiedHumanToken:
        if not isinstance(value, str) or not value.isascii() or len(value) > MAX_TOKEN_BYTES:
            raise _Rejected(R.MALFORMED)
        if _COMPACT_JWS.fullmatch(value) is None:
            raise _Rejected(R.MALFORMED)
        self._check_header(value.split(".", 1)[0])
        claims = self._verified_claims(value)
        return self._check_claims(claims)

    @staticmethod
    def _check_header(segment: str) -> None:
        header = _b64url_json(segment)
        if not isinstance(header, dict):
            raise _Rejected(R.MALFORMED)
        alg = header.get("alg")
        if not isinstance(alg, str) or alg != PINNED_ALGORITHM:
            raise _Rejected(R.ALGORITHM)
        if _UNSUPPORTED_HEADERS & header.keys():
            raise _Rejected(R.MALFORMED)

    def _verified_claims(self, value: str) -> dict[str, Any]:
        try:
            decoded = self._jws.decode_complete(value, self._key, algorithms=[PINNED_ALGORITHM])
        except jwt.InvalidSignatureError:
            raise _Rejected(R.SIGNATURE) from None
        except jwt.InvalidAlgorithmError:
            raise _Rejected(R.ALGORITHM) from None
        except jwt.PyJWTError:
            raise _Rejected(R.MALFORMED) from None
        except Exception as error:
            # Fail closed on anything PyJWT or cryptography did not anticipate. Only the type
            # is logged: an exception message could quote part of the token.
            logger.error("human_jwt.verification_error", extra={"error_type": type(error).__name__})
            raise _Rejected(R.MALFORMED) from None
        claims = _loads_bounded(decoded["payload"])
        if not isinstance(claims, dict):
            raise _Rejected(R.MALFORMED)
        return claims

    def _check_claims(self, claims: dict[str, Any]) -> VerifiedHumanToken:
        if any(name not in claims for name in REQUIRED_CLAIMS):
            raise _Rejected(R.CLAIMS)
        issuer = claims["iss"]
        if not isinstance(issuer, str) or issuer != self._issuer:
            raise _Rejected(R.ISSUER)
        audience = claims["aud"]
        audiences = [audience] if isinstance(audience, str) else audience
        if (
            not isinstance(audiences, list)
            or not all(isinstance(item, str) for item in audiences)
            or self._audience not in audiences
        ):
            raise _Rejected(R.AUDIENCE)
        subject = claims["sub"]
        try:
            check_human_identifier(subject, "sub")
        except InvalidHumanIdentifierError:
            raise _Rejected(R.CLAIMS) from None
        present = {name: claims[name] for name in _TIME_CLAIMS if name in claims}
        if not all(_is_numeric_date(value) for value in present.values()):
            raise _Rejected(R.CLAIMS)
        now = self._clock.now().timestamp()
        if present["exp"] <= now - self._leeway:
            raise _Rejected(R.EXPIRED)
        for name in ("nbf", "iat"):
            if name in present and present[name] > now + self._leeway:
                raise _Rejected(R.NOT_YET_VALID)
        return VerifiedHumanToken(issuer=issuer, subject=subject)


class UnconfiguredTokenVerifier:
    """Implements ``HumanTokenVerifier`` when no key is configured (``local`` and ``test`` only):
    every JWT is ``503 authentication_unavailable``, never accepted and never a ``401``."""

    __slots__ = ()

    def verify(self, token: Secret) -> VerifiedHumanToken | HumanTokenRejection:
        raise AuthenticationUnavailableError(
            principal_type=ActorType.HUMAN,
            cause=AuthenticationUnavailableCause.VERIFIER_UNAVAILABLE,
        )


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    """Read a PEM SubjectPublicKeyInfo P-256 key, or raise ``HumanJwtConfigurationError``."""
    try:
        data = path.read_bytes()
    except OSError:
        raise HumanJwtConfigurationError(f"{_KEY_FILE}: the file cannot be read") from None
    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        # A private key is refused here too: the API must never hold one (ADR-061).
        raise HumanJwtConfigurationError(f"{_KEY_FILE}: the file is not a PEM public key") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise HumanJwtConfigurationError(f"{_KEY_FILE}: the key must be a P-256 (ES256) key")
    return key


def _required_text(value: str | None, setting: str) -> str:
    if value is None:
        raise HumanJwtConfigurationError(f"{setting} is not set; it is required with {_KEY_FILE}")
    try:
        return check_human_identifier(value, setting)
    except InvalidHumanIdentifierError as error:
        raise HumanJwtConfigurationError(f"{setting}: {error}") from None


def human_token_verifier_from_settings(settings: Settings, clock: Clock) -> HumanTokenVerifier:
    """Build the verifier at startup, or raise ``HumanJwtConfigurationError`` (fail closed)."""
    if settings.human_jwt_algorithm != PINNED_ALGORITHM:  # pragma: no cover - Literal-typed
        raise HumanJwtConfigurationError("the human-token algorithm is pinned to ES256")
    if settings.human_jwt_public_key_file is None:
        if settings.environment == "hosted":
            raise HumanJwtConfigurationError(
                f"{_KEY_FILE} is not set; it is required when environment is hosted"
            )
        logger.warning(
            "human_jwt.unconfigured",
            extra={"detail": f"{_KEY_FILE} is not set; human tokens get 503"},
        )
        return UnconfiguredTokenVerifier()
    key = load_public_key(settings.human_jwt_public_key_file)
    issuer = _required_text(settings.human_jwt_issuer, _ISSUER)
    audience = _required_text(settings.human_jwt_audience, _AUDIENCE)
    return Es256TokenVerifier(
        key,
        issuer=issuer,
        audience=audience,
        leeway_seconds=settings.human_jwt_leeway_seconds,
        clock=clock,
    )
