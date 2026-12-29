"""LLM mode: free text to a confirmed purchase, then the scripted flow (AGENT_RUNTIME §4.5-§4.9;
ARCHITECTURE §20.1; ADR-036, ADR-175, ADR-184).

The model only proposes the purchase fields (``extraction.ExtractionSession``). Everything else
is code: which fields are missing, the clarifying question, the summary the person confirms, and
the purchase itself, which goes through the same ``Runner`` as the scripted mode, so the backend
alone decides it (§4.6). Nothing here holds human authority or can approve.

Order of a run, chosen so a run that cannot finish costs no provider call and creates nothing:

1. no terminal and no ``--yes`` -> exit 3 before any API or provider call (§4.5, F-142);
2. list the agent's allowed merchants (the model's only backend data, slugs only, §4.3);
3. extraction with at most ``MAX_CLARIFICATION_ROUNDS`` clarifying questions; when the provider
   is unavailable, an interactive run asks for each field directly with the same validation and a
   non-interactive run stops with exit 3 (§4.7);
4. a deterministic summary, amounts in minor units and in major units, and a confirmation
   unless ``--yes``; anything but ``y``/``yes`` -> exit 3, nothing created;
5. ``Runner.run`` with the validated arguments.

The run reports how many provider calls it made (§4.9); the caller prints it.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from pydantic import ValidationError

from agentpay.agent_runtime import messages
from agentpay.agent_runtime.adapter import TrustedToolAdapter
from agentpay.agent_runtime.api_client import AgentApiClient, AgentClientConfigurationError
from agentpay.agent_runtime.extraction import (
    MAX_CLARIFICATION_ROUNDS,
    ClarificationLimitReached,
    DraftReady,
    ExtractionOutcome,
    ExtractionSession,
    ExtractionUnavailable,
    NeedsClarification,
    PurchaseDraft,
    UserTextError,
)
from agentpay.agent_runtime.llm_provider import LlmConfig, OpenAICompatibleProvider
from agentpay.agent_runtime.runner import (
    EXIT_CONFIGURATION,
    EXIT_STEP_FAILED,
    ApprovalWaiter,
    Runner,
    RunnerTimings,
    RunOutcome,
)
from agentpay.agent_runtime.tools import (
    CREATE_FIELDS,
    TOOL_CURRENCIES,
    PurchaseArguments,
    ToolErrorCategory,
    ToolFailure,
)
from agentpay.domain.secret import Secret

EXIT_NEEDS_INPUT: Final = 3
"""AGENT_RUNTIME §4.5: input or confirmation is missing or declined; nothing was created."""

FIELD_ATTEMPTS: Final = 3
"""Attempts per field in the deterministic fallback prompts (§4.7)."""

MINOR_UNITS_PER_MAJOR: Final = 100
"""INR and USD, the platform currencies (ADR-081), both have two decimal places."""

CONFIRM_PROMPT: Final = "Create this purchase request? [y/N] "
REQUEST_PROMPT: Final = "What should the agent buy? "
ANSWER_PROMPT: Final = "> "
DEFAULT_TIMINGS: Final = RunnerTimings()

Ask = Callable[[str], str | None]
"""Shows a prompt and returns the person's answer, or ``None`` when there is none (EOF)."""

ProviderFactory = Callable[[LlmConfig], OpenAICompatibleProvider]


@dataclass(frozen=True, slots=True)
class Conversation:
    """How the run talks to the person. ``interactive`` is false without a terminal or with
    ``--no-input``; ``assume_yes`` is ``--yes``."""

    ask: Ask
    interactive: bool
    assume_yes: bool


@dataclass(frozen=True, slots=True)
class LlmRunOutcome:
    run: RunOutcome
    calls_made: int


def format_major_units(amount_minor: int, currency: str) -> str:
    """``2499900, "INR"`` -> ``"24,999.00 INR"``. Integer arithmetic only (no float)."""
    units, cents = divmod(amount_minor, MINOR_UNITS_PER_MAJOR)
    return f"{units:,}.{cents:02d} {currency}"


def summary_lines(arguments: PurchaseArguments) -> tuple[str, ...]:
    """The deterministic summary shown before creation (§4.5). Built from validated arguments."""
    lines = [
        "proposed purchase (extracted by the LLM; not created yet):",
        f"  merchant: {arguments.merchant_id}",
        f"  amount: {arguments.amount_minor} minor units "
        f"({format_major_units(arguments.amount_minor, arguments.currency)})",
        f"  currency: {arguments.currency}",
        f"  purpose: {arguments.purpose}",
    ]
    if arguments.description is not None:
        lines.append(f"  description: {arguments.description}")
    return tuple(lines)


def is_confirmation(answer: str | None) -> bool:
    return answer is not None and answer.strip().lower() in {"y", "yes"}


def _stop(code: int, step: str, status: str, detail: str | None = None) -> RunOutcome:
    return RunOutcome(exit_code=code, failure=messages.failed_line(step, status, detail))


def _draft_accepts(name: str, value: object) -> bool:
    """One field judged by ``PurchaseDraft`` (and through it the tool parser), others null."""
    document: dict[str, object] = dict.fromkeys(CREATE_FIELDS)
    document[name] = value
    try:
        PurchaseDraft.model_validate(document)
    except ValidationError:
        return False
    return True


def _field_prompts(allowed_merchant_ids: Sequence[str]) -> tuple[tuple[str, str], ...]:
    merchants = ", ".join(allowed_merchant_ids) or "none"
    return (
        ("merchant_id", f"merchant ID (one of: {merchants}): "),
        ("amount_minor", "amount in minor units (for example 6499900 for 64,999.00 INR): "),
        ("currency", f"currency ({' or '.join(TOOL_CURRENCIES)}): "),
        ("purpose", "purpose of the purchase: "),
    )


def _field_value(name: str, answer: str) -> object:
    text = answer.strip()
    if name == "amount_minor":
        # Digits only: "1500.00" or "1e3" is refused, never rounded (AGENTS money rule).
        return int(text) if text.isascii() and text.isdigit() else None
    return text


def ask_fields(
    conversation: Conversation, allowed_merchant_ids: Sequence[str], emit: Callable[[str], None]
) -> PurchaseArguments | RunOutcome:
    """The deterministic fallback when extraction is unavailable (§4.7). Same validation."""
    values: dict[str, object] = dict.fromkeys(CREATE_FIELDS)
    for name, prompt in _field_prompts(allowed_merchant_ids):
        for _ in range(FIELD_ATTEMPTS):
            answer = conversation.ask(prompt)
            if answer is None:
                return _stop(EXIT_NEEDS_INPUT, "input", "no answer", name)
            value = _field_value(name, answer)
            if value is not None and _draft_accepts(name, value):
                values[name] = value
                break
            emit(f"{name} is not valid; try again")
        else:
            return _stop(EXIT_NEEDS_INPUT, "input", "invalid", name)
    return PurchaseDraft.model_validate(values).to_arguments()


def extract_arguments(
    session: ExtractionSession,
    text: str,
    allowed_merchant_ids: Sequence[str],
    conversation: Conversation,
    emit: Callable[[str], None],
) -> PurchaseArguments | RunOutcome:
    """Steps 3 of the module docstring. Returns validated arguments or the stopping outcome."""
    try:
        outcome: ExtractionOutcome = session.start(text)
    except UserTextError as error:
        return _stop(EXIT_CONFIGURATION, "input", str(error))
    while isinstance(outcome, NeedsClarification):
        emit(outcome.question)
        if not conversation.interactive:
            return _stop(EXIT_NEEDS_INPUT, "extraction", "missing", ", ".join(outcome.missing))
        answer = conversation.ask(ANSWER_PROMPT)
        if answer is None:
            return _stop(EXIT_NEEDS_INPUT, "extraction", "missing", ", ".join(outcome.missing))
        try:
            outcome = session.clarify(answer)
        except UserTextError as error:
            return _stop(EXIT_NEEDS_INPUT, "extraction", str(error))
    if isinstance(outcome, DraftReady):
        return outcome.arguments
    if isinstance(outcome, ClarificationLimitReached):
        return _stop(
            EXIT_NEEDS_INPUT,
            "extraction",
            f"still missing after {MAX_CLARIFICATION_ROUNDS} answers",
            ", ".join(outcome.missing),
        )
    unavailable: ExtractionUnavailable = outcome
    emit(unavailable.message)
    if not conversation.interactive:
        return _stop(EXIT_NEEDS_INPUT, "extraction", "unavailable", unavailable.category.value)
    emit("enter the purchase fields directly")
    return ask_fields(conversation, allowed_merchant_ids, emit)


def run_llm_agent(
    base_url: str,
    credential: Secret,
    approval_waiter: ApprovalWaiter,
    text: str | None,
    *,
    config: LlmConfig,
    conversation: Conversation,
    emit: Callable[[str], None],
    timings: RunnerTimings = DEFAULT_TIMINGS,
    client_factory: Callable[[str, Secret], AgentApiClient] = AgentApiClient,
    provider_factory: ProviderFactory = OpenAICompatibleProvider,
    on_confirmed: Callable[[Mapping[str, object]], None] | None = None,
) -> LlmRunOutcome:
    """One LLM-mode purchase with the agent credential only. ``text`` ``None`` asks for it.

    ``client_factory`` and ``provider_factory`` let a test supply mock transports.
    ``on_confirmed`` receives a copy of the draft the person confirmed (or accepted with
    ``--yes``) before anything is created, so a harness approver can check the request against
    it (security review L4). Data flows out only; nothing of the caller's reaches the runner."""
    if not conversation.interactive and not conversation.assume_yes:
        return LlmRunOutcome(
            _stop(EXIT_NEEDS_INPUT, "confirmation", "no terminal", "pass --yes to skip it"), 0
        )
    try:
        client = client_factory(base_url, credential)
    except AgentClientConfigurationError as error:
        return LlmRunOutcome(_stop(EXIT_CONFIGURATION, "configuration", str(error)), 0)
    with client, provider_factory(config) as provider:
        adapter = TrustedToolAdapter(client)
        merchants = adapter.list_agent_allowed_merchants()
        if isinstance(merchants, ToolFailure):
            code = (
                EXIT_CONFIGURATION
                if merchants.error is ToolErrorCategory.AUTHENTICATION_FAILED
                else EXIT_STEP_FAILED
            )
            status = str(merchants.status) if merchants.status is not None else merchants.error
            return LlmRunOutcome(
                _stop(code, "list_agent_allowed_merchants", status, merchants.problem_code), 0
            )
        if text is None:
            text = conversation.ask(REQUEST_PROMPT) if conversation.interactive else None
            if text is None:
                return LlmRunOutcome(_stop(EXIT_NEEDS_INPUT, "input", "no request text"), 0)
        session = ExtractionSession(provider, merchants.merchant_ids)
        extracted = extract_arguments(session, text, merchants.merchant_ids, conversation, emit)
        if isinstance(extracted, RunOutcome):
            return LlmRunOutcome(extracted, provider.calls_made)
        for line in summary_lines(extracted):
            emit(line)
        if conversation.assume_yes:
            emit("confirmation skipped (--yes)")
        elif not is_confirmation(conversation.ask(CONFIRM_PROMPT)):
            return LlmRunOutcome(
                _stop(EXIT_NEEDS_INPUT, "confirmation", "declined", "nothing created"),
                provider.calls_made,
            )
        draft = {name: getattr(extracted, name) for name in CREATE_FIELDS}
        if on_confirmed is not None:
            on_confirmed(dict(draft))
        outcome = Runner(adapter, approval_waiter, emit=emit, timings=timings).run(draft)
        return LlmRunOutcome(outcome, provider.calls_made)
