"""The agent CLI, scripted mode (AGENT_RUNTIME §3; ARCHITECTURE §20.1; ADR-174, ADR-183).

    AGENTPAY_API_BASE_URL=http://127.0.0.1:8080 AGENTPAY_AGENT_CREDENTIAL=agp_... \\
        uv run python -m apps.agent_demo

Runs the fixed scripted purchase through ``agentpay.agent_runtime.runner`` with the agent
credential only. When the purchase needs approval the CLI approves nothing: it tells the person
to approve the request in the console and the runner polls until the backend reports a result
or ``--approval-timeout`` passes. ``make demo`` (``scripts/demo.py``) is the variant that seeds a
tenant and approves as the seeded operator.

Exit codes (§3.4): 0 purchase ``SUCCEEDED``; 1 a step failed; 2 usage or configuration.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Mapping, Sequence

from agentpay.agent_runtime.api_client import AgentApiClient
from agentpay.agent_runtime.runner import (
    DEFAULT_APPROVAL_TIMEOUT_SECONDS,
    EXIT_CONFIGURATION,
    SCRIPTED_PURCHASE,
    RunnerTimings,
    run_agent,
)
from agentpay.domain.secret import Secret
from apps.agent_demo.settings import AgentDemoConfigurationError, AgentDemoSettings

PREFIX = "demo:"


def positive_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number of seconds") from None
    if not 0 < seconds <= 86_400:
        raise argparse.ArgumentTypeError("must be between 0 and 86400 seconds")
    return seconds


def add_timing_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--timeout",
        type=positive_seconds,
        default=RunnerTimings().execution_timeout_seconds,
        help="seconds to wait for the execution to finish (default 60)",
    )
    parser.add_argument(
        "--approval-timeout",
        type=positive_seconds,
        default=DEFAULT_APPROVAL_TIMEOUT_SECONDS,
        help="seconds to wait for a human approval (default 600)",
    )


def emit(line: str) -> None:
    print(f"{PREFIX} {line}", flush=True)


def _console_waiter(request_id: str) -> None:
    emit(f"purchase {request_id} needs a human approver; approve it in the approval console")


def main(
    argv: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
    *,
    client_factory: Callable[[str, Secret], AgentApiClient] = AgentApiClient,
) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m apps.agent_demo", description=__doc__.split("\n\n")[0]
    )
    add_timing_arguments(parser)
    arguments = parser.parse_args(argv)
    try:
        settings = AgentDemoSettings.from_environment(os.environ if environ is None else environ)
    except AgentDemoConfigurationError as error:
        print(f"{PREFIX} {error}", file=sys.stderr)
        return EXIT_CONFIGURATION
    outcome = run_agent(
        settings.api_base_url,
        settings.credential,
        _console_waiter,
        SCRIPTED_PURCHASE,
        emit=emit,
        timings=RunnerTimings(
            approval_timeout_seconds=arguments.approval_timeout,
            execution_timeout_seconds=arguments.timeout,
        ),
        client_factory=client_factory,
    )
    if outcome.failure is not None:
        print(f"{PREFIX} {outcome.failure}", file=sys.stderr)
    else:
        emit(f"OK - purchase {outcome.purchase_status}")
    return outcome.exit_code
