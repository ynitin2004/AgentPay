"""End-to-end purchase against the local Compose stack (``make demo``, ``make demo-llm``; M5-10,
M8-02b, M8-03b).

    uv run python scripts/demo.py --api http://127.0.0.1:8080 \\
        --simulator http://127.0.0.1:8090 --private-key .local/demo-jwt/private.pem \\
        [--approval auto|console] [--approval-timeout 600] [--timeout 60] \\
        [--agent scripted|llm --llm-text "..." [--yes]]

``--agent scripted`` (default, ``make demo``) uses no LLM. ``--agent llm`` (``make demo-llm``)
drives the agent step from ``--llm-text`` through ``agentpay.agent_runtime.llm_mode``: the LLM
proposes the purchase, the draft is shown and confirmed (``--yes`` skips the confirmation; with
no terminal and no ``--yes`` the run stops with exit 3 before anything is created), and the same
runner then creates and completes it. The ``AGENTPAY_LLM_*`` settings come from the environment,
then ``.env``; without ``AGENTPAY_LLM_API_KEY`` the harness prints the skip line and exits 0
before seeding anything (AGENT_RUNTIME §4.7). The run ends with ``LLM calls made: N``; the key is
never printed.

This harness does only the human and operator steps (docs/ARCHITECTURE.md §20.2,
ADR-174, ADR-183): it seeds one synthetic tenant, operator, agent and policy per run, resets the
simulator scenario, supplies the approval waiter and finally checks the simulator's own record.
Every agent step (self-check, allowed merchants, create, wait, grant, execute, poll) runs in
``agentpay.agent_runtime.runner``, which is given the agent credential and the approval waiter
only. The human token stays in this process's ``_OperatorApproval`` and is never handed to the
runtime.

Webhooks (M8-06f, OQ-M8-19, ADR-188): before the purchase the harness, as the seeded tenant
admin, registers an endpoint at ``http://webhook-receiver:8091/webhooks`` for every §21.6.1 event
type and installs the ``whsec_`` secret from the ``201`` in the reference receiver; after the
simulator check it polls the receiver until deliveries it verified after the install include
``purchase_request.created``, ``grant.issued`` and ``execution.succeeded``, prints each verified
type, and fails (exit 1) after ``--webhook-timeout`` (default 90 s). The receiver's admin routes
answer loopback peers only, so the harness reaches them through ``docker compose exec -T
webhook-receiver python -I -c <stdlib client>`` (``ComposeExecReceiverAdmin``): the secret goes on
stdin and the admin token stays in the container. ``COMPOSE_PROJECT_NAME`` selects the project.

Approval (``--approval``): ``auto`` (default) approves as the seeded operator; in LLM mode it
first reads the request and approves only if ``merchant_id``, ``amount_minor`` and ``currency``
equal the draft the person confirmed, otherwise it denies it and the run exits 1; ``console``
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

Exit status (AGENT_RUNTIME §3.4, §4.5): 0 when the purchase ended ``SUCCEEDED`` with one simulator
effect, or LLM mode was skipped for want of a key; 1 when a step failed; 2 for usage or
configuration errors (bad arguments, missing setting, hosted environment); 3 when LLM mode needed
input or a confirmation it did not get (nothing created).
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import secrets
import subprocess  # nosec B404
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Protocol

from agentpay.agent_runtime.api_client import AgentApiClient
from agentpay.agent_runtime.llm_mode import Conversation, ProviderFactory, run_llm_agent
from agentpay.agent_runtime.llm_provider import (
    LlmConfig,
    LlmConfigurationError,
    OpenAICompatibleProvider,
    load_llm_config,
)
from agentpay.agent_runtime.runner import (
    DEFAULT_APPROVAL_TIMEOUT_SECONDS,
    EXIT_CONFIGURATION,
    EXIT_OK,
    EXIT_STEP_FAILED,
    SCRIPTED_PURCHASE,
    ApprovalWaiter,
    RunnerTimings,
    RunOutcome,
    run_agent,
)
from agentpay.domain.secret import Secret
from agentpay.infrastructure.settings import Settings

SCRIPTS = Path(__file__).resolve().parent
AGENT_DEMO_SETTINGS = SCRIPTS.parent / "apps" / "agent_demo" / "settings.py"
LLM_SKIPPED = (
    "demo-llm: skipped - AGENTPAY_LLM_API_KEY is not set; make demo runs the deterministic agent"
)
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
# Webhooks (M8-06f, OQ-M8-19). The URL is the receiver's address on the Compose network, where the
# sender runs; the demo overlay lists `webhook-receiver` in AGENTPAY_WEBHOOK_LOCAL_HOSTS.
RECEIVER_URL = "http://webhook-receiver:8091/webhooks"
# The whole closed set of API_SPEC §21.6.1: purchase-request, grant and execution events.
WEBHOOK_EVENT_TYPES = [
    "execution.failed",
    "execution.reconciliation_required",
    "execution.requested",
    "execution.succeeded",
    "grant.issued",
    "purchase_request.approved",
    "purchase_request.cancelled",
    "purchase_request.created",
    "purchase_request.denied",
    "purchase_request.expired",
]
# What one approved, executed purchase must produce (M8-06f acceptance).
REQUIRED_WEBHOOK_TYPES = frozenset(
    {"purchase_request.created", "grant.issued", "execution.succeeded"}
)
DEFAULT_WEBHOOK_TIMEOUT_SECONDS = 90.0
WEBHOOK_POLL_SECONDS = 1.0
REPO_ROOT = SCRIPTS.parent
# The receiver's admin routes answer loopback peers only (ADR-188), so the harness does not call
# them over the network: it runs this client inside the receiver container with `docker compose
# exec`. The request (and the whsec_ secret it may carry) arrives on stdin and the admin token is
# read from the container's environment, so neither is ever in an argument list. It prints one
# JSON line: {"status": <int>, "body": <document or null>} or {"error": <exception class>}.
RECEIVER_ADMIN_CLIENT = """\
import json, os, sys, urllib.error, urllib.request
request = json.load(sys.stdin)
port = os.environ.get("WEBHOOK_RECEIVER_PORT", "8097")
headers = {"Authorization": "Bearer " + os.environ.get("WEBHOOK_RECEIVER_ADMIN_TOKEN", "")}
data = None
if request.get("body") is not None:
    data = json.dumps(request["body"]).encode("utf-8")
    headers["Content-Type"] = "application/json"
call = urllib.request.Request(
    "http://127.0.0.1:" + port + request["path"],
    data=data, method=request["method"], headers=headers,
)
try:
    with urllib.request.urlopen(call, timeout=10) as response:
        status, raw = response.status, response.read()
except urllib.error.HTTPError as error:
    status, raw = error.code, b""
except Exception as error:
    print(json.dumps({"error": type(error).__name__}))
    sys.exit(1)
print(json.dumps({"status": status, "body": json.loads(raw) if raw else None}))
"""
RECEIVER_EXEC_COMMAND = (
    "docker",
    "compose",
    "-f",
    "compose.yaml",
    "-f",
    "infra/compose.demo.yaml",
    "exec",
    "-T",
    "webhook-receiver",
    "python",
    "-I",
    "-c",
    RECEIVER_ADMIN_CLIENT,
)
RECEIVER_EXEC_TIMEOUT_SECONDS = 30


class DemoError(Exception):
    """A step did not give the answer the demo needs; the message names the step."""


class DemoConfigurationError(DemoError):
    """A setting the harness needs is missing (exit 2)."""


def _load(name: str) -> ModuleType:
    return _load_path(f"demo_{name}", SCRIPTS / f"{name}.py")


def _load_path(module_name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path.name}")
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolve a module's annotations through sys.modules.
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _llm_environment() -> dict[str, str]:
    """``AGENTPAY_LLM_*`` from the environment, then ``.env``, read by the agent CLI's own
    settings module (``apps`` is not importable from a script run, so it is loaded by path)."""
    settings_module = _load_path("demo_agent_demo_settings", AGENT_DEMO_SETTINGS)
    values: dict[str, str] = settings_module.read_llm_environment()
    return values


def _terminal_ask(prompt: str) -> str | None:
    try:
        return input(f"demo: {prompt}")
    except EOFError:
        return None


@dataclass(frozen=True)
class ConfirmedPurchase:
    """The draft the person confirmed in LLM mode: the only purchase the harness may approve."""

    merchant_id: str
    amount_minor: int
    currency: str


def confirmed_purchase(draft: Mapping[str, object]) -> ConfirmedPurchase | None:
    """``None`` when a field is missing or mistyped; the approver then approves nothing."""
    merchant_id, amount, currency = (
        draft.get("merchant_id"),
        draft.get("amount_minor"),
        draft.get("currency"),
    )
    if (
        not isinstance(merchant_id, str)
        or not isinstance(currency, str)
        or not isinstance(amount, int)
        or isinstance(amount, bool)
    ):
        return None
    return ConfirmedPurchase(merchant_id, amount, currency.upper())


class _LlmAgent:
    """The agent step in LLM mode, with the scripted runner's call shape so ``run`` drives
    either. The scripted draft it is handed is ignored: the purchase comes from the text."""

    def __init__(
        self,
        config: LlmConfig,
        text: str,
        conversation: Conversation,
        *,
        client_factory: Callable[[str, Secret], AgentApiClient] = AgentApiClient,
        provider_factory: ProviderFactory = OpenAICompatibleProvider,
    ) -> None:
        self._config = config
        self._text = text
        self._conversation = conversation
        self._client_factory = client_factory
        self._provider_factory = provider_factory
        self.calls_made = 0
        self.confirmed: ConfirmedPurchase | None = None

    def __repr__(self) -> str:
        return "_LlmAgent(...)"

    def _record_confirmed(self, draft: Mapping[str, object]) -> None:
        self.confirmed = confirmed_purchase(draft)

    def __call__(
        self,
        api: str,
        credential: Secret,
        waiter: ApprovalWaiter,
        _scripted_draft: object,
        *,
        emit: Callable[[str], None],
        timings: RunnerTimings,
    ) -> RunOutcome:
        result = run_llm_agent(
            api,
            credential,
            waiter,
            self._text,
            config=self._config,
            conversation=self._conversation,
            emit=emit,
            timings=timings,
            client_factory=self._client_factory,
            provider_factory=self._provider_factory,
            on_confirmed=self._record_confirmed,
        )
        self.calls_made = result.calls_made
        return result.run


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
    only ``wait`` as an opaque callable and never this object's state.

    With ``expected`` (LLM mode, security review L4) it never approves blindly: it reads the
    request first and approves only when ``merchant_id``, ``amount_minor`` and ``currency`` equal
    the draft the person confirmed. Otherwise it denies the request (which only removes
    authority), approves nothing, and records ``mismatch`` so the run exits 1."""

    def __init__(
        self,
        api: str,
        human: str,
        expected: Callable[[], ConfirmedPurchase | None] | None = None,
    ) -> None:
        self._api = api
        self._human = human
        self._expected = expected
        self.mismatch: str | None = None

    def __repr__(self) -> str:
        return "_OperatorApproval(...)"

    def _mismatched_fields(self, request_id: str, expected: ConfirmedPurchase | None) -> list[str]:
        if expected is None:
            return ["no confirmed draft"]
        current = _call(self._api, "GET", f"/v1/purchase-requests/{request_id}", self._human)
        return [
            name
            for name, want in (
                ("merchant_id", expected.merchant_id),
                ("amount_minor", expected.amount_minor),
                ("currency", expected.currency),
            )
            # bool is an int subclass; a JSON true is never an amount.
            if type(current.get(name)) is not type(want) or current.get(name) != want
        ]

    def wait(self, request_id: str) -> None:
        if self._expected is not None:
            fields = self._mismatched_fields(request_id, self._expected())
            if fields:
                self.mismatch = ", ".join(fields)
                _call(
                    self._api,
                    "POST",
                    f"/v1/purchase-requests/{request_id}/deny",
                    self._human,
                    body={"note": "Does not match the draft confirmed in the demo harness"},
                    idempotency_key=str(uuid.uuid4()),
                )
                _step(
                    f"purchase {request_id} denied by the harness: it differs from the "
                    f"confirmed draft in {self.mismatch}"
                )
                return
            _step(f"purchase {request_id} matches the confirmed draft")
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


@dataclass(frozen=True)
class VerifiedDelivery:
    """One delivery the receiver accepted: its signature verified and its ID not seen before."""

    event_id: str
    event_type: str


@dataclass(frozen=True)
class ReceiverSnapshot:
    accepted: tuple[VerifiedDelivery, ...]
    rejected_count: int


class ReceiverAdmin(Protocol):
    """The receiver's admin routes (API_SPEC §21.7 reference receiver, ADR-188)."""

    def install_secret(self, secret: Secret) -> None: ...

    def snapshot(self) -> ReceiverSnapshot: ...


class ComposeExecReceiverAdmin:
    """Reaches the receiver's loopback-only admin routes through ``docker compose exec``.

    ``command`` is the argument list ending in the client program; tests run the same client
    with the local interpreter against an in-thread receiver, passing ``environ``.
    """

    def __init__(
        self,
        command: tuple[str, ...] = RECEIVER_EXEC_COMMAND,
        *,
        cwd: Path = REPO_ROOT,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._command = list(command)
        self._cwd = cwd
        self._environ = environ

    def __repr__(self) -> str:
        return "ComposeExecReceiverAdmin(...)"

    def _request(self, method: str, path: str, body: dict[str, Any] | None) -> dict[str, Any]:
        payload = json.dumps({"method": method, "path": path, "body": body})
        try:
            # A fixed argument list (no shell); the secret travels on stdin, never in argv.
            completed = subprocess.run(  # noqa: S603  # nosec B603
                self._command,
                input=payload,
                capture_output=True,
                text=True,
                cwd=self._cwd,
                env=self._environ,
                timeout=RECEIVER_EXEC_TIMEOUT_SECONDS,
                check=False,
            )
        except FileNotFoundError:
            raise DemoError(f"receiver {method} {path} -> docker not found") from None
        except subprocess.TimeoutExpired:
            raise DemoError(f"receiver {method} {path} -> no answer in time") from None
        del payload
        try:
            answer = json.loads(completed.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError):
            # stderr is Compose's own message (for example the service is not running); the
            # client prints nothing but its JSON line, so it holds no secret.
            reason = (completed.stderr.strip().splitlines() or ["no output"])[-1][:200]
            raise DemoError(
                f"receiver {method} {path} -> exec exit {completed.returncode}: {reason}"
            ) from None
        if not isinstance(answer, dict) or "status" not in answer:
            error = answer.get("error") if isinstance(answer, dict) else None
            raise DemoError(f"receiver {method} {path} -> unreachable ({error or 'no status'})")
        return answer

    def install_secret(self, secret: Secret) -> None:
        answer = self._request("PUT", "/secrets", {"secrets": [secret.reveal()]})
        if answer["status"] != 204:
            raise DemoError(f"receiver PUT /secrets -> {answer['status']}, expected 204")

    def snapshot(self) -> ReceiverSnapshot:
        answer = self._request("GET", "/deliveries", None)
        if answer["status"] != 200 or not isinstance(answer.get("body"), dict):
            raise DemoError(f"receiver GET /deliveries -> {answer['status']}, expected 200")
        return parse_snapshot(answer["body"])


def parse_snapshot(document: dict[str, Any]) -> ReceiverSnapshot:
    accepted = document.get("accepted")
    rejected = document.get("rejected_count")
    if not isinstance(accepted, list) or not isinstance(rejected, int):
        raise DemoError("receiver GET /deliveries -> unexpected document")
    deliveries: list[VerifiedDelivery] = []
    for item in accepted:
        if not isinstance(item, dict):
            raise DemoError("receiver GET /deliveries -> unexpected document")
        deliveries.append(VerifiedDelivery(str(item.get("event_id")), str(item.get("event_type"))))
    return ReceiverSnapshot(tuple(deliveries), rejected)


def register_webhook_endpoint(api: str, human: str) -> tuple[str, Secret]:
    """``POST /v1/webhook-endpoints`` (API_SPEC §21.3) as the seeded tenant admin. Returns the
    endpoint ID and the secret, which the ``201`` shows once and which is never printed."""
    endpoint = _call(
        api,
        "POST",
        "/v1/webhook-endpoints",
        human,
        body={"url": RECEIVER_URL, "event_types": WEBHOOK_EVENT_TYPES},
        expect=(201,),
    )
    raw_secret = endpoint.pop("secret", None)
    if not isinstance(raw_secret, str) or not raw_secret.startswith("whsec_"):
        raise DemoError("POST /v1/webhook-endpoints -> 201 without a whsec_ secret")
    endpoint_id = str(endpoint["webhook_endpoint_id"])
    _step(
        f"webhook endpoint {endpoint_id} registered at {endpoint['url']} for "
        f"{len(endpoint['event_types'])} event types"
    )
    return endpoint_id, Secret(raw_secret)


def await_verified_webhooks(
    receiver: ReceiverAdmin,
    baseline: ReceiverSnapshot,
    timeout: float,
    *,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> list[VerifiedDelivery]:
    """Poll the receiver until deliveries verified after ``baseline`` cover
    ``REQUIRED_WEBHOOK_TYPES``. Only deliveries signed with this run's secret verify, because the
    receiver holds that secret alone from the install onwards."""
    seen = {delivery.event_id for delivery in baseline.accepted}
    deadline = clock() + timeout
    while True:
        current = receiver.snapshot()
        fresh = [d for d in current.accepted if d.event_id not in seen]
        types = {delivery.event_type for delivery in fresh}
        if types.issuperset(REQUIRED_WEBHOOK_TYPES):
            return fresh
        if clock() >= deadline:
            missing = ", ".join(sorted(REQUIRED_WEBHOOK_TYPES - types))
            got = ", ".join(sorted(types)) or "none"
            rejected = current.rejected_count - baseline.rejected_count
            raise DemoError(
                f"webhooks -> after {timeout:.0f} s the receiver verified: {got}; missing: "
                f"{missing}; rejected deliveries: {rejected}"
            )
        sleep(WEBHOOK_POLL_SECONDS)


def run(
    arguments: argparse.Namespace,
    settings: Settings,
    simulator_admin: str,
    *,
    receiver: ReceiverAdmin,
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

    # Before the purchase: deliveries exist only for events after the endpoint's created_at, and a
    # receiver without the secret would reject the first attempts.
    _, webhook_secret = register_webhook_endpoint(api, human)
    receiver.install_secret(webhook_secret)
    del webhook_secret
    baseline = receiver.snapshot()
    _step("webhook signing secret installed in the receiver over its loopback admin route")

    _call(
        simulator,
        "DELETE",
        f"/v1/admin/scenarios/{MERCHANT_ID}",
        simulator_admin,
        expect=(204,),
    )
    _step(f"simulator scenario for {MERCHANT_ID} reset to SUCCESS")

    waiter: ApprovalWaiter
    approval: _OperatorApproval | None = None
    if arguments.approval == "console":
        waiter = _console_approval(arguments.console_url, subject, arguments.approval_timeout)
    else:
        # LLM mode: approve only what the person confirmed (L4). The callable reads the draft
        # the agent wrapper recorded; nothing flows from here into the runtime.
        llm_agent = agent_runner if isinstance(agent_runner, _LlmAgent) else None
        approval = _OperatorApproval(
            api, human, None if llm_agent is None else (lambda: llm_agent.confirmed)
        )
        waiter = approval.wait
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
    if approval is not None and approval.mismatch is not None:
        raise DemoError(
            f"approval -> the purchase request differs from the confirmed draft in "
            f"{approval.mismatch}; the harness denied it and approved nothing"
        )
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

    _step(f"waiting up to {arguments.webhook_timeout:.0f} s for signed webhooks")
    for delivery in await_verified_webhooks(receiver, baseline, arguments.webhook_timeout):
        _step(f"webhook verified: {delivery.event_type} {delivery.event_id}")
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
    parser.add_argument(
        "--webhook-timeout",
        type=_seconds,
        default=DEFAULT_WEBHOOK_TIMEOUT_SECONDS,
        help="seconds to wait for the signed webhooks after the purchase (default 90)",
    )
    parser.add_argument(
        "--agent",
        choices=("scripted", "llm"),
        default="scripted",
        help="scripted: the fixed purchase (no LLM); llm: the purchase extracted from --llm-text",
    )
    parser.add_argument("--llm-text", help="--agent llm: the purchase in free text")
    parser.add_argument(
        "--yes", action="store_true", help="--agent llm: create the draft without confirmation"
    )
    arguments = parser.parse_args(argv)
    if arguments.agent == "llm" and not (arguments.llm_text or "").strip():
        parser.error("--agent llm needs --llm-text")
    if arguments.agent != "llm" and (arguments.llm_text is not None or arguments.yes):
        parser.error("--llm-text and --yes apply to --agent llm only")
    for name in ("api", "simulator", "console_url"):
        if urllib.parse.urlsplit(getattr(arguments, name)).scheme not in {"http", "https"}:
            parser.error(f"--{name.replace('_', '-')} must be an http or https URL")
    arguments.console_url = arguments.console_url.rstrip("/")

    llm_agent: _LlmAgent | None = None
    if arguments.agent == "llm":
        # Checked before anything is seeded, so a run without a key changes nothing.
        try:
            llm_config = load_llm_config(_llm_environment())
        except LlmConfigurationError as error:
            print(f"demo: {error}", file=sys.stderr)
            return EXIT_CONFIGURATION
        if llm_config is None:
            print(LLM_SKIPPED)
            return EXIT_OK
        llm_agent = _LlmAgent(
            llm_config,
            arguments.llm_text,
            Conversation(
                ask=_terminal_ask, interactive=sys.stdin.isatty(), assume_yes=arguments.yes
            ),
        )

    settings = Settings()
    if settings.environment == "hosted":
        print("demo: refusing to run when AGENTPAY_ENVIRONMENT is hosted", file=sys.stderr)
        return EXIT_CONFIGURATION
    simulator_admin = os.environ.get("SIMULATOR_ADMIN_TOKEN", "")
    if not simulator_admin:
        print("demo: set SIMULATOR_ADMIN_TOKEN (make demo sets the local value)", file=sys.stderr)
        return EXIT_CONFIGURATION
    try:
        receiver = ComposeExecReceiverAdmin()
        if llm_agent is None:
            status = run(arguments, settings, simulator_admin, receiver=receiver)
        else:
            status = run(
                arguments, settings, simulator_admin, receiver=receiver, agent_runner=llm_agent
            )
    except DemoConfigurationError as error:
        print(f"demo: {error}", file=sys.stderr)
        status = EXIT_CONFIGURATION
    except DemoError as error:
        print(f"demo: FAILED: {error}", file=sys.stderr)
        status = EXIT_STEP_FAILED
    if status == EXIT_OK:
        print(
            "demo: OK - purchase SUCCEEDED with exactly one simulator effect; "
            "signed webhooks verified by the receiver"
        )
    if llm_agent is not None:
        print(f"demo: LLM calls made: {llm_agent.calls_made}")
    return status


if __name__ == "__main__":
    sys.exit(main())
