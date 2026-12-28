"""Deterministic end-to-end purchase against the local Compose stack (``make demo``, M5-10).

    uv run python scripts/demo.py --api http://127.0.0.1:8080 \\
        --simulator http://127.0.0.1:8090 --private-key .local/demo-jwt/private.pem

No LLM. One synthetic tenant, agent and policy per run, then one purchase through every M5 step:
create (agent) → approve if the policy asks for it (human) → issue the grant (agent) → execute
(agent) → poll the execution until it is terminal. Succeeds only when the execution and the
purchase are ``SUCCEEDED`` and the simulator's own record for the execution shows
``effect_count = 1`` (API_SPEC §17.12.3).

Bootstrap as in ``bench_seed.py``: the admin CLI sets the platform-admin flag for a local
operator subject that is new on every run (one tenant per human, ADR-059, so a fixed subject
would make the second run on one database fail), ``dev_jwt.py`` mints that operator a
short-lived token, the API creates the tenant, and the admin CLI grants the operator
``tenant_admin`` and ``approver`` (one human may hold both, ADR-056; the agent never approves).
The API must run with the matching ``AGENTPAY_HUMAN_JWT_*`` settings (infra/compose.demo.yaml).

Secrets stay in memory: the agent credential, the human token, the grant token and the
simulator admin token (read from ``SIMULATOR_ADMIN_TOKEN``) are never printed or written. The
simulator scenario for the demo merchant is reset to the default (``SUCCESS``) first, so the run
does not depend on what an earlier test configured. Refuses to run when
``AGENTPAY_ENVIRONMENT=hosted``: synthetic local data only, no real payment rail.

Exit status: 0 when the purchase ended ``SUCCEEDED`` with one simulator effect, 1 otherwise.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from agentpay.infrastructure.settings import Settings

SCRIPTS = Path(__file__).resolve().parent
OPERATOR_SUBJECT_PREFIX = "demo-operator"
MERCHANT_ID = "merchant-demo-store"
CURRENCY = "INR"
# Above the approval threshold and within every other limit, so the run always takes the
# approval path and the policy never denies it.
AMOUNT_MINOR = 2_499_900
PER_TRANSACTION_MAX_MINOR = 10_000_000
APPROVAL_THRESHOLD_MINOR = 1_000_000
DAILY_LIMIT_MINOR = 1_000_000_000
AGENT_SCOPES = ["purchase:create", "purchase:read", "execution:create", "execution:read"]
TERMINAL_EXECUTION_STATUSES = {"SUCCEEDED", "FAILED", "RECONCILIATION_REQUIRED"}
TIMEOUT_SECONDS = 10


class DemoError(Exception):
    """A step did not give the answer the demo needs; the message names the step."""


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"demo_{name}", SCRIPTS / f"{name}.py")
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _call(
    base: str,
    method: str,
    path: str,
    token: str,
    *,
    body: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
    expect: tuple[int, ...] = (200,),
) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    elif method != "GET":
        data = b""
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    request = urllib.request.Request(  # noqa: S310 - the URL is the operator's --api/--simulator
        f"{base}{path}", data=data, method=method, headers=headers
    )
    try:
        # main() accepts only http and https base URLs, so no file: or custom scheme gets here.
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310  # nosec B310
            status = response.status
            raw = response.read()
    except urllib.error.HTTPError as error:
        # Only the problem code is reported: a problem document never echoes a credential, but
        # the demo has no reason to print more than the code.
        code = _problem_code(error.read())
        raise DemoError(f"{method} {path} -> {error.code} {code}") from None
    except urllib.error.URLError as error:
        raise DemoError(f"{method} {path} -> unreachable ({error.reason})") from None
    if status not in expect:
        raise DemoError(f"{method} {path} -> {status}, expected {expect}")
    if not raw:
        return {}
    result: dict[str, Any] = json.loads(raw)
    return result


def _problem_code(raw: bytes) -> str:
    try:
        document = json.loads(raw)
    except ValueError:
        return "(no problem document)"
    if isinstance(document, dict):
        return str(document.get("code") or document.get("type") or "(no code)")
    return "(no code)"


def _admin(admin: ModuleType, argv: list[str]) -> None:
    if admin.main(argv) != 0:
        raise DemoError(f"admin CLI {argv[0]} failed")


def _step(message: str) -> None:
    print(f"demo: {message}", flush=True)


@dataclass(frozen=True)
class DemoRun:
    """The synthetic names one run creates: its own operator and its own tenant."""

    operator_subject: str
    tenant_name: str


def new_run() -> DemoRun:
    """A fresh operator subject and tenant name sharing one random run slug. A human may belong
    to one tenant only (ADR-059), so each run's tenant needs its own human."""
    slug = f"{time.strftime('%Y%m%dT%H%M%S')}-{secrets.token_hex(4)}"
    return DemoRun(operator_subject=f"{OPERATOR_SUBJECT_PREFIX}-{slug}", tenant_name=f"demo-{slug}")


def _human_token(settings: Settings, private_key: Path, dev_jwt: ModuleType, subject: str) -> str:
    minted = io.StringIO()
    with contextlib.redirect_stdout(minted):
        status = dev_jwt.mint(settings, private_key, subject, 900)
    if status != 0:
        raise DemoError("could not mint the operator's human token")
    return minted.getvalue().strip()


def _seed(
    api: str, human: str, admin: ModuleType, issuer: str, demo_run: DemoRun
) -> tuple[str, str]:
    """Tenant, roles, agent and policy. Returns the agent ID and its credential."""
    operator = ["--issuer", issuer, "--subject", demo_run.operator_subject]
    tenant = _call(
        api, "POST", "/v1/tenants", human, body={"name": demo_run.tenant_name}, expect=(201,)
    )
    tenant_id = tenant["tenant_id"]
    for role in ("tenant_admin", "approver"):
        _admin(admin, ["grant-role", "--tenant", tenant_id, *operator, "--role", role])
    agent = _call(
        api,
        "POST",
        "/v1/agents",
        human,
        body={"name": "demo-agent", "scopes": AGENT_SCOPES},
        expect=(201,),
    )
    policy = _call(
        api,
        "PUT",
        f"/v1/agents/{agent['agent_id']}/policies",
        human,
        body={
            "base_version": None,
            "limits": [
                {
                    "currency": CURRENCY,
                    "per_transaction_max_minor": PER_TRANSACTION_MAX_MINOR,
                    "approval_threshold_minor": APPROVAL_THRESHOLD_MINOR,
                    "daily_limit_minor": DAILY_LIMIT_MINOR,
                }
            ],
            "allowed_merchants": [MERCHANT_ID],
        },
        expect=(200, 201),
    )
    _step(
        f"seeded tenant {tenant_id}, agent {agent['agent_id']}, policy version {policy['version']}"
    )
    return str(agent["agent_id"]), str(agent["credential"]["secret"])


def _wait_for_execution(api: str, agent: str, execution_id: str, timeout: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        execution = _call(api, "GET", f"/v1/executions/{execution_id}", agent)
        if execution["status"] in TERMINAL_EXECUTION_STATUSES:
            return execution
        if time.monotonic() >= deadline:
            raise DemoError(
                f"execution {execution_id} still {execution['status']} after {timeout:.0f} s "
                f"(attempt_count {execution.get('attempt_count')}); is execution-worker running?"
            )
        time.sleep(0.5)


def run(arguments: argparse.Namespace, settings: Settings, simulator_admin: str) -> None:
    issuer = settings.human_jwt_issuer
    if issuer is None or settings.human_jwt_audience is None:
        raise DemoError("set AGENTPAY_HUMAN_JWT_ISSUER and AGENTPAY_HUMAN_JWT_AUDIENCE")
    api, simulator = arguments.api.rstrip("/"), arguments.simulator.rstrip("/")
    admin, dev_jwt = _load("agentpay_admin"), _load("dev_jwt")

    demo_run = new_run()
    subject = demo_run.operator_subject
    _admin(admin, ["set-platform-admin", "--issuer", issuer, "--subject", subject])
    human = _human_token(settings, arguments.private_key, dev_jwt, subject)
    _, agent = _seed(api, human, admin, issuer, demo_run)

    _call(
        simulator,
        "DELETE",
        f"/v1/admin/scenarios/{MERCHANT_ID}",
        simulator_admin,
        expect=(204,),
    )
    _step(f"simulator scenario for {MERCHANT_ID} reset to SUCCESS")

    binding = {"merchant_id": MERCHANT_ID, "amount_minor": AMOUNT_MINOR, "currency": CURRENCY}
    purchase = _call(
        api,
        "POST",
        "/v1/purchase-requests",
        agent,
        body={**binding, "purpose": "Synthetic demo purchase (no real payment)"},
        idempotency_key=str(uuid.uuid4()),
        expect=(201,),
    )
    request_id = purchase["request_id"]
    _step(f"purchase {request_id} created: {purchase['status']} {purchase['reason_codes']}")

    if purchase["status"] == "PENDING_APPROVAL":
        purchase = _call(
            api,
            "POST",
            f"/v1/purchase-requests/{request_id}/approve",
            human,
            idempotency_key=str(uuid.uuid4()),
        )
        _step(f"purchase {request_id} approved by the operator: {purchase['status']}")
    if purchase["status"] != "APPROVED":
        raise DemoError(f"purchase {request_id} is {purchase['status']}, not APPROVED")

    grant = _call(
        api, "POST", f"/v1/purchase-requests/{request_id}/authorization", agent, expect=(201,)
    )
    grant_token = grant.pop("grant_token")
    _step(f"grant {grant['grant_id']} issued: {grant['status']} until {grant['expires_at']}")

    execution = _call(
        api,
        "POST",
        f"/v1/authorizations/{grant['grant_id']}/execute",
        agent,
        body={"grant_token": grant_token, **binding},
        idempotency_key=str(uuid.uuid4()),
        expect=(202,),
    )
    del grant_token
    execution_id = execution["execution_id"]
    _step(f"execution {execution_id} claimed: {execution['status']}")

    execution = _wait_for_execution(api, agent, execution_id, arguments.timeout)
    _step(
        f"execution {execution_id}: {execution['status']} after "
        f"{execution['attempt_count']} attempt(s), failure_code {execution['failure_code']}"
    )
    purchase = _call(api, "GET", f"/v1/purchase-requests/{request_id}", agent)
    record = _call(simulator, "GET", f"/v1/executions/{execution_id}", simulator_admin)
    _step(
        f"purchase {request_id}: {purchase['status']}; simulator record: outcome "
        f"{record['outcome']}, effect_count {record['effect_count']}, "
        f"request_count {record['request_count']}"
    )
    if execution["status"] != "SUCCEEDED" or purchase["status"] != "SUCCEEDED":
        raise DemoError("the purchase did not end SUCCEEDED")
    if record["outcome"] != "SUCCEEDED" or record["effect_count"] != 1:
        raise DemoError("the simulator record does not show exactly one effect")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="demo", description=__doc__.split("\n\n")[0])
    parser.add_argument("--api", required=True, help="API base URL reachable from the host")
    parser.add_argument("--simulator", required=True, help="simulator base URL from the host")
    parser.add_argument("--private-key", required=True, type=Path, help="local ES256 key")
    parser.add_argument(
        "--timeout", type=float, default=60.0, help="seconds to wait for the execution"
    )
    arguments = parser.parse_args(argv)
    for name in ("api", "simulator"):
        if urllib.parse.urlsplit(getattr(arguments, name)).scheme not in {"http", "https"}:
            parser.error(f"--{name} must be an http or https URL")

    settings = Settings()
    if settings.environment == "hosted":
        print("demo: refusing to run when AGENTPAY_ENVIRONMENT is hosted", file=sys.stderr)
        return 1
    simulator_admin = os.environ.get("SIMULATOR_ADMIN_TOKEN", "")
    if not simulator_admin:
        print("demo: set SIMULATOR_ADMIN_TOKEN (make demo sets the local value)", file=sys.stderr)
        return 1
    try:
        run(arguments, settings, simulator_admin)
    except DemoError as error:
        print(f"demo: FAILED: {error}", file=sys.stderr)
        return 1
    print("demo: OK - purchase SUCCEEDED with exactly one simulator effect")
    return 0


if __name__ == "__main__":
    sys.exit(main())
