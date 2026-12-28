"""Seed a throwaway benchmark stack: one tenant, one agent with a credential, one policy version.

    uv run python scripts/bench_seed.py --api http://127.0.0.1:18080 \\
        --private-key .local/bench-jwt/private.pem --out load/results/bench.env

Run by ``make bench`` (docs/BENCHMARK.md) against a freshly migrated database whose API was
started with the matching ``AGENTPAY_HUMAN_JWT_*`` settings (load/compose.bench.yaml). Steps:
the admin CLI sets the platform-admin flag for a local operator subject; ``dev_jwt.py`` mints
that operator a short-lived token; the API creates the tenant; the admin CLI grants
``tenant_admin``; the API registers the agent and creates its first policy version.

The agent credential is written only to ``--out`` (under the git-ignored ``load/results/``,
mode 0600), which the k6 container reads as an env file. It is never printed. Refuses to run
when ``AGENTPAY_ENVIRONMENT=hosted``: this script exists for local synthetic load only.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import ModuleType
from typing import Any

from agentpay.infrastructure.settings import Settings

SCRIPTS = Path(__file__).resolve().parent
OPERATOR_SUBJECT = "bench-operator"
MERCHANT_ID = "merchant-bench-demo"
# Amounts the k6 script picks from (load/purchase_requests.js); keep the two in step.
PER_TRANSACTION_MAX_MINOR = 100_000
APPROVAL_THRESHOLD_MINOR = 50_000
DAILY_LIMIT_MINOR = 1_000_000_000_000


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"bench_{name}", SCRIPTS / f"{name}.py")
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _call(api: str, method: str, path: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
    request = urllib.request.Request(  # noqa: S310 - the URL is the operator's --api argument
        f"{api}{path}",
        data=json.dumps(body).encode(),
        method=method,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310 - as above
            result: dict[str, Any] = json.load(response)
            return result
    except urllib.error.HTTPError as error:
        # The problem document names the error code; it never echoes a credential.
        detail = error.read()[:300]
        raise SystemExit(f"bench_seed: {method} {path} -> {error.code} {detail!r}") from None


def _admin(admin: ModuleType, argv: list[str]) -> None:
    if admin.main(argv) != 0:
        raise SystemExit(f"bench_seed: admin CLI {argv[0]} failed")


def _write_secret_env(path: Path, values: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as file:
        file.writelines(f"{key}={value}\n" for key, value in values.items())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench_seed", description=__doc__.split("\n\n")[0])
    parser.add_argument("--api", required=True, help="API base URL reachable from the host")
    parser.add_argument("--private-key", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path, help="env file for the k6 container")
    arguments = parser.parse_args(argv)

    settings = Settings()
    if settings.environment == "hosted":
        print("bench_seed: refusing to run when AGENTPAY_ENVIRONMENT is hosted", file=sys.stderr)
        return 1
    issuer = settings.human_jwt_issuer
    if issuer is None:
        print("bench_seed: set AGENTPAY_HUMAN_JWT_ISSUER and _AUDIENCE", file=sys.stderr)
        return 1
    admin, dev_jwt = _load("agentpay_admin"), _load("dev_jwt")
    operator = ["--issuer", issuer, "--subject", OPERATOR_SUBJECT]

    _admin(admin, ["set-platform-admin", *operator])
    minted = io.StringIO()
    with contextlib.redirect_stdout(minted):
        status = dev_jwt.mint(settings, arguments.private_key, OPERATOR_SUBJECT, 900)
    if status != 0:
        return 1
    token = minted.getvalue().strip()

    suffix = time.strftime("%Y%m%dT%H%M%S")
    tenant = _call(arguments.api, "POST", "/v1/tenants", token, {"name": f"bench-{suffix}"})
    grant = ["grant-role", "--tenant", tenant["tenant_id"], *operator, "--role", "tenant_admin"]
    _admin(admin, grant)
    agent = _call(
        arguments.api,
        "POST",
        "/v1/agents",
        token,
        # execution:* for load/contention.js (grant issue and execute, M5); unused by hot_path.js.
        {
            "name": "bench-agent",
            "scopes": ["purchase:create", "purchase:read", "execution:create", "execution:read"],
        },
    )
    policy = _call(
        arguments.api,
        "PUT",
        f"/v1/agents/{agent['agent_id']}/policies",
        token,
        {
            "base_version": None,
            "limits": [
                {
                    "currency": "INR",
                    "per_transaction_max_minor": PER_TRANSACTION_MAX_MINOR,
                    "approval_threshold_minor": APPROVAL_THRESHOLD_MINOR,
                    "daily_limit_minor": DAILY_LIMIT_MINOR,
                }
            ],
            "allowed_merchants": [MERCHANT_ID],
        },
    )
    _write_secret_env(arguments.out, {"AGENTPAY_BENCH_CREDENTIAL": agent["credential"]["secret"]})
    print(
        f"seeded tenant {tenant['tenant_id']}, agent {agent['agent_id']}, policy version "
        f"{policy['version']}; credential written to {arguments.out} (not shown)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
