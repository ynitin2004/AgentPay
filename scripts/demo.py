"""Deterministic end-to-end purchase against the local Compose stack (``make demo``; M5-10, M8-02b).

    uv run python scripts/demo.py --api http://127.0.0.1:8080 \\
        --simulator http://127.0.0.1:8090 --private-key .local/demo-jwt/private.pem \\
        [--approval auto|console] [--approval-timeout 600] [--timeout 60]

No LLM. This harness does only the human and operator steps (docs/ARCHITECTURE.md §20.2,
ADR-174, ADR-183): it seeds one synthetic tenant, operator, agent and policy per run, resets the
simulator scenario, supplies the approval waiter and finally checks the simulator's own record.
Every agent step (self-check, allowed merchants, create, wait, grant, execute, poll) runs in
``agentpay.agent_runtime.runner``, which is given the agent credential and the approval waiter
only. The human token stays in this process's ``_OperatorApproval`` and is never handed to the
runtime.

Approval (``--approval``): ``auto`` (default) approves as the seeded operator; ``console``
approves nothing, prints the request ID, the console URL and the operator subject, and the
runner waits up to ``--approval-timeout`` for a person to approve in the console (exit 1 if no
one does).

Bootstrap as in ``bench_seed.py``: the admin CLI sets the platform-admin flag for a local
operator subject that is new on every run (one tenant per human, ADR-059, so a fixed subject
would make the second run on one database fail), ``dev_jwt.py`` mints that operator a
short-lived token, the API creates the tenant, and the admin CLI grants the operator
``tenant_admin`` and ``approver`` (one human may hold both, ADR-056; the agent never approves).
The API must run with the matching ``AGENTPAY_HUMAN_JWT_*`` settings (infra/compose.demo.yaml).

Secrets stay in memory: the agent credential, the human token, the grant token and the
simulator admin token (read from ``SIMULATOR_ADMIN_TOKEN``) are never printed or written.
Refuses to run when ``AGENTPAY_ENVIRONMENT=hosted``: synthetic local data only.

Exit status (AGENT_RUNTIME §3.4): 0 when the purchase ended ``SUCCEEDED`` with one simulator
effect; 1 when a step failed; 2 for usage or configuration errors (bad arguments, missing
setting, hosted environment).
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
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from agentpay.agent_runtime.runner import (
    DEFAULT_APPROVAL_TIMEOUT_SECONDS,
    EXIT_CONFIGURATION,
    EXIT_OK,
    EXIT_STEP_FAILED,
    SCRIPTED_PURCHASE,
    ApprovalWaiter,
    RunnerTimings,
    run_agent,
)
from agentpay.domain.secret import Secret
from agentpay.infrastructure.settings import Settings

SCRIPTS = Path(__file__).resolve().parent
OPERATOR_SUBJECT_PREFIX = "demo-operator"
MERCHANT_ID = str(SCRIPTED_PURCHASE["merchant_id"])
CURRENCY = str(SCRIPTED_PURCHASE["currency"])
# The scripted purchase (2_499_900 INR) is above the approval threshold and within every other
# limit, so the run always takes the approval path and the policy never denies it.
PER_TRANSACTION_MAX_MINOR = 10_000_000
APPROVAL_THRESHOLD_MINOR = 1_000_000
DAILY_LIMIT_MINOR = 1_000_000_000
AGENT_SCOPES = ["purchase:create", "purchase:read", "execution:create", "execution:read"]
TIMEOUT_SECONDS = 10
DEFAULT_CONSOLE_URL = "http://127.0.0.1:3000"


class DemoError(Exception):
    """A step did not give the answer the demo needs; the message names the step."""


class DemoConfigurationError(DemoError):
    """A setting the harness needs is missing (exit 2)."""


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


class _OperatorApproval:
    """The human side of step 5 (ADR-174). Holds the operator's token; the runtime receives
    only ``wait`` as an opaque callable and never this object's state."""

    def __init__(self, api: str, human: str) -> None:
        self._api = api
        self._human = human

    def __repr__(self) -> str:
        return "_OperatorApproval(...)"

    def wait(self, request_id: str) -> None:
        purchase = _call(
            self._api,
            "POST",
            f"/v1/purchase-requests/{request_id}/approve",
            self._human,
            idempotency_key=str(uuid.uuid4()),
        )
        _step(f"purchase {request_id} approved by the operator: {purchase['status']}")


def _console_approval(console_url: str, subject: str, timeout: float) -> ApprovalWaiter:
    def wait(request_id: str) -> None:
        _step(
            f"approve purchase {request_id} in the console: {console_url}/purchases/{request_id} "
            f"(sign in as {subject}); waiting up to {timeout:.0f} s, the harness approves nothing"
        )

    return wait


def run(
    arguments: argparse.Namespace,
    settings: Settings,
    simulator_admin: str,
    *,
    agent_runner: Callable[..., Any] = run_agent,
) -> int:
    issuer = settings.human_jwt_issuer
    if issuer is None or settings.human_jwt_audience is None:
        raise DemoConfigurationError(
            "set AGENTPAY_HUMAN_JWT_ISSUER and AGENTPAY_HUMAN_JWT_AUDIENCE"
        )
    api, simulator = arguments.api.rstrip("/"), arguments.simulator.rstrip("/")
    admin, dev_jwt = _load("agentpay_admin"), _load("dev_jwt")

    demo_run = new_run()
    subject = demo_run.operator_subject
    _admin(admin, ["set-platform-admin", "--issuer", issuer, "--subject", subject])
    human = _human_token(settings, arguments.private_key, dev_jwt, subject)
    _, agent_credential = _seed(api, human, admin, issuer, demo_run)

    _call(
        simulator,
        "DELETE",
        f"/v1/admin/scenarios/{MERCHANT_ID}",
        simulator_admin,
        expect=(204,),
    )
    _step(f"simulator scenario for {MERCHANT_ID} reset to SUCCESS")

    waiter: ApprovalWaiter
    if arguments.approval == "console":
        waiter = _console_approval(arguments.console_url, subject, arguments.approval_timeout)
    else:
        waiter = _OperatorApproval(api, human).wait
    # The runtime gets the agent credential and the waiter; the human token stays here.
    outcome = agent_runner(
        api,
        Secret(agent_credential),
        waiter,
        SCRIPTED_PURCHASE,
        emit=_step,
        timings=RunnerTimings(
            approval_timeout_seconds=arguments.approval_timeout,
            execution_timeout_seconds=arguments.timeout,
        ),
    )
    del agent_credential
    if outcome.exit_code != EXIT_OK:
        print(f"demo: {outcome.failure}", file=sys.stderr)
        return int(outcome.exit_code)

    record = _call(simulator, "GET", f"/v1/executions/{outcome.execution_id}", simulator_admin)
    _step(
        f"simulator record: outcome {record['outcome']}, effect_count {record['effect_count']}, "
        f"request_count {record['request_count']}"
    )
    if record["outcome"] != "SUCCEEDED" or record["effect_count"] != 1:
        raise DemoError("simulator check -> the record does not show exactly one effect")
    return EXIT_OK


def _seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number of seconds") from None
    if not 0 < seconds <= 86_400:
        raise argparse.ArgumentTypeError("must be between 0 and 86400 seconds")
    return seconds


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="demo", description=__doc__.split("\n\n")[0])
    parser.add_argument("--api", required=True, help="API base URL reachable from the host")
    parser.add_argument("--simulator", required=True, help="simulator base URL from the host")
    parser.add_argument("--private-key", required=True, type=Path, help="local ES256 key")
    parser.add_argument(
        "--timeout", type=_seconds, default=60.0, help="seconds to wait for the execution"
    )
    parser.add_argument(
        "--approval",
        choices=("auto", "console"),
        default="auto",
        help="auto: the seeded operator approves; console: a person approves in the console",
    )
    parser.add_argument(
        "--approval-timeout",
        type=_seconds,
        default=DEFAULT_APPROVAL_TIMEOUT_SECONDS,
        help="seconds to wait for the approval (default 600)",
    )
    parser.add_argument(
        "--console-url", default=DEFAULT_CONSOLE_URL, help="approval console base URL"
    )
    arguments = parser.parse_args(argv)
    for name in ("api", "simulator", "console_url"):
        if urllib.parse.urlsplit(getattr(arguments, name)).scheme not in {"http", "https"}:
            parser.error(f"--{name.replace('_', '-')} must be an http or https URL")
    arguments.console_url = arguments.console_url.rstrip("/")

    settings = Settings()
    if settings.environment == "hosted":
        print("demo: refusing to run when AGENTPAY_ENVIRONMENT is hosted", file=sys.stderr)
        return EXIT_CONFIGURATION
    simulator_admin = os.environ.get("SIMULATOR_ADMIN_TOKEN", "")
    if not simulator_admin:
        print("demo: set SIMULATOR_ADMIN_TOKEN (make demo sets the local value)", file=sys.stderr)
        return EXIT_CONFIGURATION
    try:
        status = run(arguments, settings, simulator_admin)
    except DemoConfigurationError as error:
        print(f"demo: {error}", file=sys.stderr)
        return EXIT_CONFIGURATION
    except DemoError as error:
        print(f"demo: FAILED: {error}", file=sys.stderr)
        return EXIT_STEP_FAILED
    if status == EXIT_OK:
        print("demo: OK - purchase SUCCEEDED with exactly one simulator effect")
    return status


if __name__ == "__main__":
    sys.exit(main())
