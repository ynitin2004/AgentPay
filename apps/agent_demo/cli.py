"""The agent CLI: scripted mode and LLM mode (AGENT_RUNTIME §3, §4; ARCHITECTURE §20.1; ADR-174,
ADR-175, ADR-183).

    AGENTPAY_API_BASE_URL=http://127.0.0.1:8080 AGENTPAY_AGENT_CREDENTIAL=agp_... \\
        uv run python -m apps.agent_demo [--llm "buy 2 GPU hours from cloudco for 1500 rupees"]

Scripted mode (default) runs the fixed purchase through ``agentpay.agent_runtime.runner`` with
the agent credential only. ``--llm [TEXT]`` turns free text into a purchase draft with the LLM
provider configured by the ``AGENTPAY_LLM_*`` variables (process environment, then ``.env``),
shows the draft and asks for confirmation unless ``--yes``, then runs the same flow
(``agentpay.agent_runtime.llm_mode``). Without ``AGENTPAY_LLM_API_KEY`` LLM mode is skipped
with exit 0. ``--llm`` with no text asks for it. The run ends with ``LLM calls made: N``.

When the purchase needs approval the CLI approves nothing: it tells the person to approve the
request in the console and the runner polls until the backend reports a result or
``--approval-timeout`` passes. ``make demo`` / ``make demo-llm`` (``scripts/demo.py``) are the
variants that seed a tenant and approve as the seeded operator.

Exit codes (§3.4, §4.5): 0 purchase ``SUCCEEDED`` (or LLM mode skipped); 1 a step failed;
2 usage or configuration; 3 LLM mode needs input or confirmation it did not get (nothing created).
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Mapping, Sequence

from agentpay.agent_runtime.api_client import AgentApiClient
from agentpay.agent_runtime.llm_mode import (
    Ask,
    Conversation,
    ProviderFactory,
    run_llm_agent,
)
from agentpay.agent_runtime.llm_provider import (
    LlmConfigurationError,
    OpenAICompatibleProvider,
    load_llm_config,
)
from agentpay.agent_runtime.runner import (
    DEFAULT_APPROVAL_TIMEOUT_SECONDS,
    EXIT_CONFIGURATION,
    EXIT_OK,
    SCRIPTED_PURCHASE,
    RunnerTimings,
    RunOutcome,
    run_agent,
)
from agentpay.domain.secret import Secret
from apps.agent_demo.settings import (
    AgentDemoConfigurationError,
    AgentDemoSettings,
    read_llm_environment,
)

PREFIX = "demo:"
LLM_SKIPPED = (
    "LLM mode skipped - AGENTPAY_LLM_API_KEY is not set; make demo runs the deterministic agent"
)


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


def add_llm_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--yes",
        action="store_true",
        help="LLM mode: create the extracted purchase without asking for confirmation",
    )
    parser.add_argument(
        "--no-input",
        action="store_true",
        help="LLM mode: never prompt (a missing field or confirmation ends the run with exit 3)",
    )


def emit(line: str) -> None:
    print(f"{PREFIX} {line}", flush=True)


def terminal_ask(prompt: str) -> str | None:
    try:
        return input(f"{PREFIX} {prompt}")
    except EOFError:
        return None


def _console_waiter(request_id: str) -> None:
    emit(f"purchase {request_id} needs a human approver; approve it in the approval console")


def report(outcome: RunOutcome, prefix: str = PREFIX) -> None:
    if outcome.failure is not None:
        print(f"{prefix} {outcome.failure}", file=sys.stderr)
    else:
        print(f"{prefix} OK - purchase {outcome.purchase_status}", flush=True)


def main(
    argv: Sequence[str] | None = None,
    environ: Mapping[str, str] | None = None,
    *,
    client_factory: Callable[[str, Secret], AgentApiClient] = AgentApiClient,
    provider_factory: ProviderFactory = OpenAICompatibleProvider,
    ask: Ask = terminal_ask,
    stdin_is_tty: Callable[[], bool] = lambda: sys.stdin.isatty(),
) -> int:
    """``environ`` replaces the process environment and ``.env`` entirely when given (tests)."""
    parser = argparse.ArgumentParser(
        prog="python -m apps.agent_demo", description=__doc__.split("\n\n")[0]
    )
    add_timing_arguments(parser)
    parser.add_argument(
        "--llm",
        nargs="?",
        const="",
        default=None,
        metavar="TEXT",
        help="LLM mode: the purchase in free text (asked for when omitted)",
    )
    add_llm_arguments(parser)
    arguments = parser.parse_args(argv)
    if (arguments.yes or arguments.no_input) and arguments.llm is None:
        parser.error("--yes and --no-input apply to --llm only")

    llm_config = None
    if arguments.llm is not None:
        llm_environ = read_llm_environment() if environ is None else environ
        try:
            llm_config = load_llm_config(llm_environ)
        except LlmConfigurationError as error:
            print(f"{PREFIX} {error}", file=sys.stderr)
            return EXIT_CONFIGURATION
        if llm_config is None:
            emit(LLM_SKIPPED)
            return EXIT_OK
    try:
        settings = AgentDemoSettings.from_environment(os.environ if environ is None else environ)
    except AgentDemoConfigurationError as error:
        print(f"{PREFIX} {error}", file=sys.stderr)
        return EXIT_CONFIGURATION
    timings = RunnerTimings(
        approval_timeout_seconds=arguments.approval_timeout,
        execution_timeout_seconds=arguments.timeout,
    )
    if llm_config is None:
        outcome = run_agent(
            settings.api_base_url,
            settings.credential,
            _console_waiter,
            SCRIPTED_PURCHASE,
            emit=emit,
            timings=timings,
            client_factory=client_factory,
        )
        report(outcome)
        return outcome.exit_code

    result = run_llm_agent(
        settings.api_base_url,
        settings.credential,
        _console_waiter,
        arguments.llm or None,
        config=llm_config,
        conversation=Conversation(
            ask=ask,
            interactive=stdin_is_tty() and not arguments.no_input,
            assume_yes=arguments.yes,
        ),
        emit=emit,
        timings=timings,
        client_factory=client_factory,
        provider_factory=provider_factory,
    )
    report(result.run)
    emit(f"LLM calls made: {result.calls_made}")
    return result.run.exit_code
