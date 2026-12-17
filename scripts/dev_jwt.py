"""Local human tokens for development: a P-256 keypair and ES256 tokens (ADR-061, DATA_MODEL §6).

    uv run python scripts/dev_jwt.py generate-keys [--dir .local/dev-jwt]
    uv run python scripts/dev_jwt.py mint --subject <sub> [--ttl 900] [--private-key PATH]

``generate-keys`` writes ``private.pem`` and ``public.pem`` into a git-ignored directory and
prints the ``AGENTPAY_HUMAN_JWT_*`` lines to put in ``.env``. ``mint`` signs a token for
``--subject`` with the configured ``AGENTPAY_HUMAN_JWT_ISSUER`` and ``_AUDIENCE`` and prints
only the token. A token carries no roles: grant them with the admin CLI (M1-17).

Refuses to run when ``AGENTPAY_ENVIRONMENT=hosted``: hosted tokens come from Supabase Auth,
and a minting key must never exist next to a hosted deployment. Never overwrites a key.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agentpay.infrastructure.settings import Settings

DEFAULT_KEY_DIRECTORY = ".local/dev-jwt"
"""Under ``.local/``, which ``.gitignore`` excludes; ``*.pem`` is excluded everywhere too."""
PRIVATE_KEY_NAME = "private.pem"
PUBLIC_KEY_NAME = "public.pem"
DEFAULT_TTL_SECONDS = 900
MAX_TTL_SECONDS = 86_400
SUGGESTED_ISSUER = "agentpay-local-dev"
SUGGESTED_AUDIENCE = "agentpay-api"


def _ttl(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("--ttl must be a whole number of seconds") from None
    if not 1 <= value <= MAX_TTL_SECONDS:
        raise argparse.ArgumentTypeError(f"--ttl must be 1 to {MAX_TTL_SECONDS} seconds")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dev_jwt", description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate-keys", help="write a local P-256 keypair")
    generate.add_argument("--dir", default=DEFAULT_KEY_DIRECTORY, type=Path)
    mint = commands.add_parser("mint", help="print a signed token for a subject")
    mint.add_argument("--subject", required=True)
    mint.add_argument("--ttl", type=_ttl, default=DEFAULT_TTL_SECONDS, help="lifetime in seconds")
    mint.add_argument(
        "--private-key", type=Path, default=Path(DEFAULT_KEY_DIRECTORY) / PRIVATE_KEY_NAME
    )
    return parser


def _fail(message: str) -> int:
    print(f"dev_jwt: {message}", file=sys.stderr)
    return 1


def _write_new(path: Path, data: bytes, mode: int) -> None:
    # O_EXCL: never overwrite an existing key, even one created between check and write.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as file:
        file.write(data)


def generate_keys(directory: Path) -> int:
    private_path = directory / PRIVATE_KEY_NAME
    public_path = directory / PUBLIC_KEY_NAME
    if private_path.exists() or public_path.exists():
        return _fail(f"keys already exist in {directory}; remove them first to replace them")
    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    _write_new(
        private_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        0o600,
    )
    _write_new(
        public_path,
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        0o644,
    )
    print(f"Wrote {private_path} and {public_path}. Add to .env (local development only):")
    print(f"AGENTPAY_HUMAN_JWT_PUBLIC_KEY_FILE={public_path.resolve()}")
    print(f"AGENTPAY_HUMAN_JWT_ISSUER={SUGGESTED_ISSUER}")
    print(f"AGENTPAY_HUMAN_JWT_AUDIENCE={SUGGESTED_AUDIENCE}")
    return 0


def mint(settings: Settings, private_key_path: Path, subject: str, ttl_seconds: int) -> int:
    if settings.human_jwt_issuer is None or settings.human_jwt_audience is None:
        return _fail("set AGENTPAY_HUMAN_JWT_ISSUER and AGENTPAY_HUMAN_JWT_AUDIENCE first")
    try:
        key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError):
        return _fail(f"cannot load a private key from {private_key_path}")
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        return _fail("the private key must be a P-256 key")
    now = datetime.now(UTC)
    claims = {
        "iss": settings.human_jwt_issuer,
        "aud": settings.human_jwt_audience,
        "sub": subject,
        "iat": now,
        "exp": now + timedelta(seconds=ttl_seconds),
    }
    print(jwt.encode(claims, key, algorithm="ES256"))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    settings = Settings()
    if settings.environment == "hosted":
        return _fail("refusing to run when AGENTPAY_ENVIRONMENT is hosted")
    if arguments.command == "generate-keys":
        return generate_keys(arguments.dir)
    return mint(settings, arguments.private_key, arguments.subject, arguments.ttl)


if __name__ == "__main__":
    sys.exit(main())
