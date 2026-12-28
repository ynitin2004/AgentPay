"""Agent CLI settings from the environment (AGENT_RUNTIME §4.8; ADR-183).

The agent credential and API URL are read from the process environment only. The
``AGENTPAY_LLM_*`` variables are read from the process environment and then from ``.env``
(``read_llm_environment``), so a key kept in the untracked ``.env`` reaches ``make demo-llm``
without being exported. The credential and the key are wrapped in ``Secret`` as soon as they are
used, and no error message carries a value: errors name the variable, never its content.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from agentpay.agent_runtime.llm_provider import (
    ENV_API_KEY,
    LLM_ENVIRONMENT_VARIABLES,
    is_loopback_host,
)
from agentpay.domain.credential_marker import CREDENTIAL_PREFIX
from agentpay.domain.secret import Secret

DEFAULT_ENV_FILE: Final = Path(".env")
CREDENTIAL_VARIABLE: Final = "AGENTPAY_AGENT_CREDENTIAL"
API_BASE_URL_VARIABLE: Final = "AGENTPAY_API_BASE_URL"
ENVIRONMENT_VARIABLE: Final = "AGENTPAY_ENVIRONMENT"


class AgentDemoConfigurationError(ValueError):
    """A setting is missing or malformed. The message names variables only."""


@dataclass(frozen=True, slots=True)
class AgentDemoSettings:
    api_base_url: str
    credential: Secret

    @classmethod
    def from_environment(cls, environ: Mapping[str, str]) -> AgentDemoSettings:
        # Synthetic scripted purchases only: the CLI refuses a hosted environment, as the
        # make demo harness does (AGENT_RUNTIME §3.4).
        if environ.get(ENVIRONMENT_VARIABLE, "").strip().lower() == "hosted":
            raise AgentDemoConfigurationError(
                f"refusing to run when {ENVIRONMENT_VARIABLE} is hosted"
            )
        missing = [
            name
            for name in (API_BASE_URL_VARIABLE, CREDENTIAL_VARIABLE)
            if not environ.get(name, "").strip()
        ]
        if missing:
            raise AgentDemoConfigurationError("set " + " and ".join(missing))
        base_url = environ[API_BASE_URL_VARIABLE].strip().rstrip("/")
        parts = urlsplit(base_url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise AgentDemoConfigurationError(f"{API_BASE_URL_VARIABLE} must be an http(s) URL")
        # The credential goes on every request: plain http only to loopback, as for the LLM URL.
        if parts.scheme == "http" and (
            parts.hostname is None or not is_loopback_host(parts.hostname)
        ):
            raise AgentDemoConfigurationError(
                f"{API_BASE_URL_VARIABLE} must use https unless it is loopback"
            )
        raw = environ[CREDENTIAL_VARIABLE].strip()
        if not raw.startswith(CREDENTIAL_PREFIX):
            raise AgentDemoConfigurationError(
                f"{CREDENTIAL_VARIABLE} is not an {CREDENTIAL_PREFIX} agent credential"
            )
        return cls(api_base_url=base_url, credential=Secret(raw))


class _LlmVariables(BaseSettings):
    """The ``AGENTPAY_LLM_*`` variables only. The process environment wins over ``.env``
    (pydantic-settings precedence), as for the API's own settings."""

    model_config = SettingsConfigDict(
        env_file_encoding="utf-8", extra="ignore", case_sensitive=False
    )

    agentpay_llm_api_key: SecretStr = SecretStr("")
    agentpay_llm_base_url: str = ""
    agentpay_llm_model: str = ""
    agentpay_llm_timeout_seconds: str = ""
    agentpay_llm_max_output_tokens: str = ""
    agentpay_llm_max_calls: str = ""


def read_llm_environment(env_file: Path | None = DEFAULT_ENV_FILE) -> dict[str, str]:
    """``AGENTPAY_LLM_*`` from the process environment, then from ``env_file`` (AGENT_RUNTIME
    §4.8), for ``load_llm_config``. Nothing else is read from the file, and nothing is printed:
    the key leaves here only inside the returned mapping, which ``load_llm_config`` wraps in
    ``Secret`` at once."""
    variables = _LlmVariables(_env_file=env_file)  # type: ignore[call-arg]
    values = {
        name: str(getattr(variables, name.lower()))
        for name in LLM_ENVIRONMENT_VARIABLES
        if name != ENV_API_KEY
    }
    values[ENV_API_KEY] = variables.agentpay_llm_api_key.get_secret_value()
    return {name: value for name, value in values.items() if value}
