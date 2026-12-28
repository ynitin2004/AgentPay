"""Agent CLI settings from the environment (AGENT_RUNTIME §4.8; ADR-183).

Read from the process environment only. The credential is wrapped in ``Secret`` as soon as it is
read, and no error message carries its value: errors name the variable, never its content.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

from agentpay.domain.credential_marker import CREDENTIAL_PREFIX
from agentpay.domain.secret import Secret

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
        raw = environ[CREDENTIAL_VARIABLE].strip()
        if not raw.startswith(CREDENTIAL_PREFIX):
            raise AgentDemoConfigurationError(
                f"{CREDENTIAL_VARIABLE} is not an {CREDENTIAL_PREFIX} agent credential"
            )
        return cls(api_base_url=base_url, credential=Secret(raw))
