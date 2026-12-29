"""An in-memory stand-in for the agent-facing AgentPay endpoints, served through
``httpx2.MockTransport`` (M8-02b runner, CLI and harness tests). No network, no Docker.

It answers only the agent routes the runtime uses and records every request, so a test can
assert which credential each call carried and that no human route was ever called by the
runtime. Human actions (approve, deny) are methods the test calls directly, standing in for the
harness or a person in the console.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx2

from agentpay.agent_runtime.api_client import AgentApiClient
from agentpay.domain.secret import Secret

CREDENTIAL = "agp_cred01_" + "C" * 43
GRANT_TOKEN = "grt_" + "G" * 43
HUMAN_TOKEN = "human.jwt.token-never-given-to-the-runtime"  # noqa: S105 - synthetic marker
REQUEST_ID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13"
GRANT_ID = "01941320-4d7e-7a1b-9c05-2e8f6b3a1d90"
EXECUTION_ID = "01941330-1111-7a1b-9c05-2e8f6b3a1d90"
BASE_URL = "https://agentpay.test"
SCOPES = ("purchase:create", "purchase:read", "execution:create", "execution:read")


@dataclass
class FakeAgentApi:
    """Configure the fields, then pass ``client_factory`` to the code under test."""

    initial_status: str = "PENDING_APPROVAL"
    scopes: tuple[str, ...] = SCOPES
    agent_status: str = "ACTIVE"
    allowed_merchants: tuple[str, ...] = ("merchant-demo-store",)
    expires_at: str = "2999-01-01T00:00:00.000000Z"
    # Execution statuses returned by successive GET /v1/executions reads; the last one repeats.
    execution_statuses: tuple[str, ...] = ("PENDING", "SUCCEEDED")
    failure_code: str | None = None
    # route key ("METHOD /path") -> (status, problem code) to fail that route.
    failures: dict[str, tuple[int, str]] = field(default_factory=dict)
    requests: list[httpx2.Request] = field(default_factory=list)
    status: str = ""
    approval_outcome: str | None = None
    _execution_reads: int = 0
    _last_execution_status: str = "PENDING"

    def __post_init__(self) -> None:
        self.status = self.initial_status

    # --- Human actions (the harness or the console, never the runtime) ------------------------

    def approve(self) -> None:
        self.status, self.approval_outcome = "APPROVED", "APPROVED"

    def deny(self) -> None:
        self.status, self.approval_outcome = "DENIED", "DENIED"

    # --- Transport ----------------------------------------------------------------------------

    def client_factory(self) -> Callable[[str, Secret], AgentApiClient]:
        def build(base_url: str, credential: Secret) -> AgentApiClient:
            return AgentApiClient(
                base_url, credential, transport=httpx2.MockTransport(self._handle)
            )

        return build

    def paths(self) -> list[str]:
        return [f"{request.method} {request.url.path}" for request in self.requests]

    def _purchase(self) -> dict[str, Any]:
        decision = {
            "PENDING_APPROVAL": "REQUIRE_HUMAN_APPROVAL",
            "DENIED": "DENY",
        }.get(self.initial_status, "AUTHORIZE")
        reasons = {
            "REQUIRE_HUMAN_APPROVAL": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
            "DENY": ["AMOUNT_EXCEEDS_TRANSACTION_MAX"],
        }.get(decision, ["WITHIN_POLICY"])
        execution = None
        if self.status in {"EXECUTING", "SUCCEEDED", "FAILED"}:
            execution = {"execution_id": EXECUTION_ID, "status": self._last_execution_status}
        return {
            "request_id": REQUEST_ID,
            "merchant_id": "merchant-demo-store",
            "amount_minor": 2499900,
            "currency": "INR",
            "status": self.status,
            "decision": decision,
            "reason_codes": reasons,
            "expires_at": self.expires_at,
            "approval": None
            if self.approval_outcome is None
            else {"outcome": self.approval_outcome},
            "execution": execution,
        }

    def _handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        key = f"{request.method} {request.url.path}"
        if key in self.failures:
            status, code = self.failures[key]
            return httpx2.Response(
                status,
                headers={"Content-Type": "application/problem+json"},
                content=json.dumps({"status": status, "code": code}).encode(),
            )
        if key == "GET /v1/agents/me":
            return httpx2.Response(
                200,
                json={"status": self.agent_status, "credential": {"scopes": list(self.scopes)}},
            )
        if key == "GET /v1/agents/me/allowed-merchants":
            return httpx2.Response(200, json={"merchant_ids": list(self.allowed_merchants)})
        if key == "POST /v1/purchase-requests":
            return httpx2.Response(201, json=self._purchase())
        if key == f"GET /v1/purchase-requests/{REQUEST_ID}":
            return httpx2.Response(200, json=self._purchase())
        if key == f"POST /v1/purchase-requests/{REQUEST_ID}/authorization":
            if self.status != "APPROVED":
                return httpx2.Response(
                    409, json={"status": 409, "code": "purchase_request_not_approved"}
                )
            self.status = "AUTHORIZED"
            return httpx2.Response(
                201,
                json={
                    "grant_id": GRANT_ID,
                    "request_id": REQUEST_ID,
                    "merchant_id": "merchant-demo-store",
                    "amount_minor": 2499900,
                    "currency": "INR",
                    "status": "ISSUED",
                    "expires_at": "2026-12-28T10:05:00.000000Z",
                    "grant_token": GRANT_TOKEN,
                },
            )
        if key == f"POST /v1/authorizations/{GRANT_ID}/execute":
            self.status = "EXECUTING"
            return httpx2.Response(202, json={"execution_id": EXECUTION_ID, "status": "PENDING"})
        if key == f"GET /v1/executions/{EXECUTION_ID}":
            index = min(self._execution_reads, len(self.execution_statuses) - 1)
            self._execution_reads += 1
            execution_status = self.execution_statuses[index]
            self._last_execution_status = execution_status
            if execution_status in {"SUCCEEDED", "FAILED"}:
                self.status = execution_status
            return httpx2.Response(
                200,
                json={
                    "execution_id": EXECUTION_ID,
                    "status": execution_status,
                    "attempt_count": 0 if execution_status == "PENDING" else 1,
                    "failure_code": self.failure_code if execution_status == "FAILED" else None,
                },
            )
        return httpx2.Response(404, json={"status": 404, "code": "not_found"})
