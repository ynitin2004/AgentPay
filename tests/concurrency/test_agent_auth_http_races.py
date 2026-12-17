"""Agent authentication under concurrent HTTP load, against real PostgreSQL (M1-05; DATA_MODEL
§9.6, §11.2; FAILURE_MATRIX F-31).

A real uvicorn server runs the production wiring (``agent_auth_services`` with the SQL Unit of
Work) and many client threads hit it at once over separate connections. Afterwards the database
is queried: every rejection is stored exactly once in the table DATA_MODEL names, every success
stores nothing, the counter equals the stored rows by reason, and the identity reconciliation
(``RECONCILIATION_SQL``, docs/TESTING.md §5) over the tenants created is clean (fixture ``h``).

Races with identity changes: requests presenting a credential while it is rotated or its agent
revoked are each answered either ``200`` or ``401 credential_revoked``, and the number of
``auth.rejected`` rows equals the number of ``401`` answers.
"""

from __future__ import annotations

import http.client
import json
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest
import sqlalchemy as sa
import uvicorn

from agentpay.audit.records import SecurityEventReason
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import format_agent_credential
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import UnconfiguredTokenVerifier
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.observability.metrics import SECURITY_EVENTS_METRIC, SecurityEventMetrics
from apps.api.app import agent_auth_services, authentication_metrics, create_app
from tests.concurrency.test_credentials_races import (
    JOIN_SECONDS,
    KEYRING,
    Harness,
    _register,
    engine,
    h,
)
from tests.integration.conftest import PostgresInstance

__all__ = ["engine", "h"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

ME = "/v1/agents/me"
MARKER_SECRET = "QAraceQA" + "r" * 27 + "QAraceQA"
assert len(MARKER_SECRET) == 43


@dataclass
class Server:
    port: int
    counter: SecurityEventMetrics

    def get(self, headers: dict[str, str]) -> tuple[int, str, str]:
        """``(status, problem code or "", body)`` for ``GET /v1/agents/me``."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=JOIN_SECONDS)
        try:
            connection.request("GET", ME, headers=headers)
            response = connection.getresponse()
            body = response.read().decode("utf-8")
        finally:
            connection.close()
        code = json.loads(body).get("code", "") if response.status >= 400 else ""
        return response.status, code, body

    def count(self, reason: SecurityEventReason) -> float:
        value = self.counter.registry.get_sample_value(
            f"{SECURITY_EVENTS_METRIC}_total", {"reason": reason.value}
        )
        assert value is not None
        return value


async def _reachable() -> None:
    return None


@pytest.fixture
def server(postgres: PostgresInstance, engine: sa.Engine) -> Iterator[Server]:
    metrics = authentication_metrics()
    counter = metrics.security_events
    app = create_app(
        postgres.settings(),
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth_services(
            sql_unit_of_work_factory(engine),
            KEYRING,
            counter,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
            human_verifier=UnconfiguredTokenVerifier(),
        ),
    )
    uv = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            log_config=None,
            access_log=False,
            proxy_headers=False,
            backlog=512,
        )
    )
    thread = threading.Thread(target=uv.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not uv.started:
        assert thread.is_alive() and time.monotonic() < deadline, "uvicorn did not start"
        time.sleep(0.05)
    try:
        yield Server(uv.servers[0].sockets[0].getsockname()[1], counter)
    finally:
        uv.should_exit = True
        thread.join(timeout=30)


def _concurrently(calls: list[Callable[[], Any]]) -> list[Any]:
    results: list[Any] = [None] * len(calls)
    gate = threading.Barrier(len(calls))

    def run(index: int) -> None:
        gate.wait()
        try:
            results[index] = calls[index]()
        except Exception as error:  # asserted by the caller
            results[index] = error

    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=JOIN_SECONDS)
        assert not thread.is_alive(), "a request never finished"
    return results


def _text(issued: Any) -> str:
    value = issued.credential.reveal()
    assert isinstance(value, str)
    return value


def _presented(credential_id: uuid.UUID) -> str:
    value = format_agent_credential(credential_id, Secret(MARKER_SECRET)).reveal()
    assert isinstance(value, str)
    return value


def _rows_by_cid(h: Harness, prefix: str) -> dict[str, list[tuple[str, str]]]:
    rows = h.rows(
        "SELECT correlation_id, 'security_events', reason FROM agentpay.security_events"
        " WHERE correlation_id LIKE %s"
        " UNION ALL SELECT correlation_id, action, metadata ->> 'reason'"
        " FROM agentpay.audit_events WHERE correlation_id LIKE %s",
        prefix + "%",
        prefix + "%",
    )
    found: dict[str, list[tuple[str, str]]] = {}
    for cid, table, reason in rows:
        found.setdefault(cid, []).append((table, reason))
    return found


def test_one_hundred_and_twenty_mixed_requests_store_exactly_one_record_each(
    h: Harness, server: Server
) -> None:
    ctx = h.tenant()
    _, rotate, _, revoke, _ = h.use_cases()
    valid = [_text(_register(h, ctx)) for _ in range(4)]
    rotated_issue = _register(h, ctx)
    rotate(
        ctx,
        rotated_issue.agent.agent_id,
        replaces_credential_id=rotated_issue.agent.credential.credential_id,
    )
    revoked_issue = _register(h, ctx)
    revoke(ctx, revoked_issue.agent.agent_id)
    expired_issue = _register(h, ctx)
    with h.postgres.connect_migrator() as migrator:
        migrator.execute(
            "UPDATE agentpay.agent_credentials SET created_at = now() - interval '3 days',"
            " expires_at = now() - interval '1 day' WHERE id = %s",
            (expired_issue.agent.credential.credential_id,),
        )
    known_id = expired_issue.agent.credential.credential_id

    # (headers without the correlation ID, expected status, code, expected record)
    kinds: list[tuple[dict[str, str], int, str, tuple[str, str] | None]] = []
    for n in range(30):
        kinds.append(({"Authorization": f"Bearer {valid[n % 4]}"}, 200, "", None))
    for _ in range(12):
        kinds += [
            ({}, 401, "unauthenticated", ("security_events", "missing_authorization")),
            (
                {"Authorization": f"Basic {valid[0]}"},
                401,
                "invalid_credential",
                ("security_events", "malformed_authorization"),
            ),
            (
                {"Authorization": "Bearer agp_" + MARKER_SECRET},
                401,
                "invalid_credential",
                ("security_events", "malformed_credential"),
            ),
            (
                {"Authorization": f"Bearer {_presented(uuid.uuid4())}"},
                401,
                "invalid_credential",
                ("security_events", "unknown_credential"),
            ),
            (
                {"Authorization": f"Bearer {_presented(known_id)}"},
                401,
                "invalid_credential",
                ("security_events", "secret_mismatch"),
            ),
        ]
    for _ in range(10):
        kinds += [
            (
                {"Authorization": f"Bearer {_text(expired_issue)}"},
                401,
                "credential_expired",
                ("auth.rejected", "credential_expired"),
            ),
            (
                {"Authorization": f"Bearer {_text(rotated_issue)}"},
                401,
                "credential_revoked",
                ("auth.rejected", "credential_rotated"),
            ),
            (
                {"Authorization": f"Bearer {_text(revoked_issue)}"},
                401,
                "credential_revoked",
                ("auth.rejected", "agent_revoked"),
            ),
        ]
    assert len(kinds) == 120
    prefix = f"qa-har-{uuid.uuid4().hex[:12]}-"
    before = {r: server.count(r) for r in SecurityEventReason}

    def call(n: int) -> Callable[[], tuple[int, str, str]]:
        return lambda: server.get(kinds[n][0] | {"X-Correlation-ID": f"{prefix}{n}"})

    results = _concurrently([call(n) for n in range(len(kinds))])

    errors = [r for r in results if isinstance(r, Exception)]
    assert errors == []
    for n, (status, code, body) in enumerate(results):
        assert (status, code) == kinds[n][1:3], (n, body)
        assert MARKER_SECRET not in body
    stored = _rows_by_cid(h, prefix)
    for n, kind in enumerate(kinds):
        expected = [] if kind[3] is None else [kind[3]]
        assert stored.get(f"{prefix}{n}", []) == expected, n
    by_reason = Counter(kind[3][1] for kind in kinds if kind[3] and kind[3][0] == "security_events")
    for reason in SecurityEventReason:
        assert server.count(reason) - before[reason] == by_reason.get(reason.value, 0), reason
    leaked = h.rows(
        "SELECT count(*) FROM agentpay.security_events WHERE correlation_id LIKE %s"
        " AND (request_path IS DISTINCT FROM %s OR request_method IS DISTINCT FROM 'GET'"
        "      OR client_address IS DISTINCT FROM '127.0.0.1'::inet"
        "      OR security_events::text LIKE %s)",
        prefix + "%",
        ME,
        f"%{MARKER_SECRET}%",
    )
    assert leaked == [(0,)]
    unused = h.rows(
        "SELECT count(*) FROM agentpay.agent_credentials c WHERE c.tenant_id = %s"
        " AND c.revoked_at IS NULL AND c.expires_at > now() AND c.last_used_at IS NULL"
        " AND c.agent_id = ANY(%s)",
        ctx.tenant_id,
        [uuid.UUID(v[4:40]) for v in valid],
    )
    assert unused == [(0,)]


@pytest.mark.parametrize("change", ["rotate", "revoke"])
def test_requests_racing_a_rotation_or_revocation_are_served_or_refused_and_recorded(
    h: Harness, server: Server, change: str
) -> None:
    ctx = h.tenant()
    _, rotate, _, revoke, _ = h.use_cases()
    issued = _register(h, ctx)
    credential = _text(issued)
    prefix = f"qa-hrr-{uuid.uuid4().hex[:12]}-"
    requests = 40

    def request(n: int) -> Callable[[], tuple[int, str, str]]:
        def run() -> tuple[int, str, str]:
            time.sleep((n % 8) * 0.01)  # spread arrivals across the change
            return server.get(
                {"Authorization": f"Bearer {credential}", "X-Correlation-ID": f"{prefix}{n}"}
            )

        return run

    def change_identity() -> object:
        time.sleep(0.03)
        if change == "rotate":
            return rotate(
                ctx,
                issued.agent.agent_id,
                replaces_credential_id=issued.agent.credential.credential_id,
            )
        return revoke(ctx, issued.agent.agent_id)

    results = _concurrently([*(request(n) for n in range(requests)), change_identity])

    assert not isinstance(results[-1], Exception), results[-1]
    answers = results[:-1]
    assert [r for r in answers if isinstance(r, Exception)] == []
    refused = [n for n, (status, _, _) in enumerate(answers) if status != 200]
    for n in refused:
        assert answers[n][:2] == (401, "credential_revoked"), answers[n][2]
    stored = _rows_by_cid(h, prefix)
    reason = "credential_rotated" if change == "rotate" else "agent_revoked"
    for n in range(requests):
        expected = [("auth.rejected", reason)] if n in refused else []
        assert stored.get(f"{prefix}{n}", []) == expected, n
    after = server.get({"Authorization": f"Bearer {credential}"})
    assert after[:2] == (401, "credential_revoked")
    print(f"\n{change}: {requests - len(refused)} served, {len(refused)} refused")
