"""QA M5-04 (pass B): independent checks of the merchant simulator against its own real
database (API_SPEC §17.12, DATA_MODEL §19.14, ADR-121, ADR-131; FAILURE_MATRIX F-89).

Written by QA from the contract, not from the developer's suite: racers that disagree on the
binding, a hard kill during a ``TIMEOUT`` delay (the effect must already be durable), a
mismatch against a stored record, and tokens planted in every place a request can carry text.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest

from .conftest import PostgresInstance
from .simulator_support import (
    RunningSimulator,
    connect_simulator_role,
    migrate,
    running_simulator,
)

pytestmark = pytest.mark.integration

RACERS = 24


@pytest.fixture(scope="module")
def log_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("simulator-qa-logs")


@pytest.fixture(scope="module")
def simulator(postgres: PostgresInstance, log_dir: Path) -> Iterator[RunningSimulator]:
    migrate(postgres)
    with running_simulator(postgres, log_dir) as running:
        yield running


def _merchant() -> str:
    return f"merchant-qa-{uuid.uuid4().hex[:12]}"


def _call(execution_id: str, merchant: str, amount_minor: int = 100_000) -> dict[str, Any]:
    return {
        "execution_id": execution_id,
        "merchant_id": merchant,
        "amount_minor": amount_minor,
        "currency": "INR",
    }


def _record(simulator: RunningSimulator, execution_id: str) -> dict[str, Any]:
    response = simulator.admin().get(f"/v1/executions/{execution_id}")
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _rows(postgres: PostgresInstance, execution_id: str) -> int:
    with connect_simulator_role(postgres) as connection:
        found = connection.execute(
            "SELECT count(*) FROM simulator.executions WHERE execution_id = %s", (execution_id,)
        ).fetchone()
    assert found is not None
    return int(found[0])


def test_racers_that_disagree_on_the_binding_make_one_record_and_one_effect(
    simulator: RunningSimulator, postgres: PostgresInstance
) -> None:
    """F-89 with a twist: half the racers send amount A, half amount B, for one
    ``execution_id``. Whichever binding is stored first wins; every call with that binding is
    the same ``200`` (one ``replayed: false``), every call with the other is ``409
    execution_binding_mismatch`` and counts nothing; one row, one effect."""
    merchant = _merchant()
    execution_id = str(uuid.uuid4())
    bodies = [
        _call(execution_id, merchant, 100_000 if i % 2 == 0 else 100_001) for i in range(RACERS)
    ]
    barrier = threading.Barrier(RACERS)

    def send(body: dict[str, Any]) -> httpx.Response:
        with httpx.Client(
            base_url=simulator.base_url,
            headers={"Authorization": f"Bearer {simulator.service_token}"},
            timeout=30,
        ) as client:
            barrier.wait(timeout=30)
            return client.post("/v1/executions", json=body)

    with ThreadPoolExecutor(max_workers=RACERS) as pool:
        responses = list(pool.map(send, bodies))

    record = _record(simulator, execution_id)
    stored_amount = record["amount_minor"]
    assert stored_amount in (100_000, 100_001)
    winners = [
        r for b, r in zip(bodies, responses, strict=True) if b["amount_minor"] == stored_amount
    ]
    losers = [
        r for b, r in zip(bodies, responses, strict=True) if b["amount_minor"] != stored_amount
    ]
    assert [r.status_code for r in winners] == [200] * (RACERS // 2), [r.text for r in winners]
    for response in losers:
        assert response.status_code == 409, response.text
        assert response.headers["content-type"].startswith("application/problem+json")
        assert response.json()["code"] == "execution_binding_mismatch"
    answers = [r.json() for r in winners]
    assert sum(1 for a in answers if a["replayed"] is False) == 1
    assert {a["simulator_reference"] for a in answers} == {record["simulator_reference"]}
    assert {a["outcome"] for a in answers} == {"SUCCEEDED"}
    assert (record["effect_count"], record["request_count"]) == (1, RACERS // 2)
    assert _rows(postgres, execution_id) == 1


def test_a_timeout_effect_survives_a_hard_kill_during_the_delay(
    postgres: PostgresInstance, log_dir: Path
) -> None:
    """``TIMEOUT`` stores the outcome before it delays (ADR-131: the delay is after commit). The
    process is killed (SIGKILL / TerminateProcess) while it holds the reply; a fresh process
    on the same database reports the one effect, and the replay returns it at once."""
    merchant = _merchant()
    execution_id = str(uuid.uuid4())
    call = _call(execution_id, merchant)
    with running_simulator(postgres, log_dir) as first:
        put = first.admin().put(
            f"/v1/admin/scenarios/{merchant}", json={"outcome": "TIMEOUT", "delay_ms": 60_000}
        )
        assert put.status_code == 200, put.text
        with pytest.raises(httpx.TimeoutException):
            first.service(timeout=1.0).post("/v1/executions", json=call)
        first.process.kill()
        first.process.wait(timeout=30)
        service_token, admin_token = first.service_token, first.admin_token

    with running_simulator(postgres, log_dir, service_token, admin_token) as second:
        record = _record(second, execution_id)
        assert (record["outcome"], record["effect_count"], record["request_count"]) == (
            "SUCCEEDED", 1, 1,
        )  # fmt: skip
        started = time.monotonic()
        replay = second.service(timeout=10.0).post("/v1/executions", json=call)
        assert time.monotonic() - started < 5.0  # a replay is never delayed
        assert replay.status_code == 200, replay.text
        assert replay.json()["replayed"] is True
        assert replay.json()["simulator_reference"] == record["simulator_reference"]
        after = _record(second, execution_id)
        assert (after["effect_count"], after["request_count"]) == (1, 2)
        assert second.admin().delete(f"/v1/admin/scenarios/{merchant}").status_code == 204


def test_a_mismatch_against_a_stored_outcome_changes_nothing(
    simulator: RunningSimulator,
) -> None:
    merchant = _merchant()
    execution_id = str(uuid.uuid4())
    first = simulator.service().post("/v1/executions", json=_call(execution_id, merchant))
    assert first.status_code == 200, first.text
    before = _record(simulator, execution_id)
    for changed in (
        _call(execution_id, merchant, 100_001),
        _call(execution_id, _merchant()),
        {**_call(execution_id, merchant), "currency": "USD"},
    ):
        response = simulator.service().post("/v1/executions", json=changed)
        assert response.status_code == 409, response.text
        assert response.json()["code"] == "execution_binding_mismatch"
    assert _record(simulator, execution_id) == before


def test_tokens_planted_in_requests_never_reach_output_or_responses(
    simulator: RunningSimulator,
) -> None:
    """Each token is sent where a careless handler might echo or log it: a path parameter, a
    body field, a query string, a malformed ``Authorization`` value, a near-miss token. No
    response and no line of the process output may contain either token."""
    service, admin = simulator.service_token, simulator.admin_token
    raw = httpx.Client(base_url=simulator.base_url, timeout=15)
    simulator.clients.append(raw)
    responses = [
        simulator.admin().get(f"/v1/executions/{service}"),
        simulator.admin().put(f"/v1/admin/scenarios/{service}", json={"outcome": "SUCCESS"}),
        simulator.admin().get(f"/v1/admin/scenarios?token={service}"),
        simulator.service().post(
            "/v1/executions",
            json={
                "execution_id": admin,
                "merchant_id": admin,
                "amount_minor": admin,
                "currency": admin,
            },
        ),
        simulator.service().post(
            "/v1/executions", content=admin.encode(), headers={"Content-Type": "application/json"}
        ),
        raw.get(f"/v1/executions/{uuid.uuid4()}", headers={"Authorization": f"Bearer {admin}x"}),
        raw.get(f"/v1/executions/{uuid.uuid4()}", headers={"Authorization": f"Basic {service}"}),
        raw.get(f"/v1/executions/{uuid.uuid4()}", headers={"Authorization": service}),
        raw.post(
            "/v1/executions",
            json=_call(str(uuid.uuid4()), _merchant()),
            headers={"Authorization": f"Bearer {service[:-1]}"},
        ),
    ]
    statuses = [r.status_code for r in responses]
    # The list route ignores an unknown query parameter; every other request is refused.
    assert statuses[2] == 200, statuses
    assert all(400 <= s < 500 for i, s in enumerate(statuses) if i != 2), statuses
    for response in responses:
        exposed = response.text + repr(dict(response.headers))
        assert service not in exposed and admin not in exposed, response.text
    time.sleep(0.5)  # let the child flush its log
    output = simulator.output()
    assert service not in output
    assert admin not in output
    assert service[:-1] not in output
