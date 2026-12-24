"""Merchant simulator over HTTP against its own real database (M5-04; API_SPEC §17.12,
DATA_MODEL §19.14, ADR-121, ADR-131; FAILURE_MATRIX F-89).

The simulator runs as a separate process started by ``python -m apps.merchant_simulator
serve`` after ``migrate``, as Compose runs it. Every test uses its own ``execution_id`` and
merchant, so tests do not depend on each other's rows.
"""

from __future__ import annotations

import re
import threading
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx2 as httpx
import psycopg
import pytest

from .conftest import PostgresInstance
from .simulator_support import (
    RunningSimulator,
    connect_simulator_role,
    migrate,
    new_token,
    run_simulator_command,
    running_simulator,
)

pytestmark = pytest.mark.integration

REFERENCE = re.compile(r"^sim_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
PROBLEM = "application/problem+json"


@pytest.fixture(scope="module")
def simulator_log_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("simulator-logs")


@pytest.fixture(scope="module")
def simulator(postgres: PostgresInstance, simulator_log_dir: Path) -> Iterator[RunningSimulator]:
    migrate(postgres)
    with running_simulator(postgres, simulator_log_dir) as running:
        yield running


def _merchant() -> str:
    return f"merchant-{uuid.uuid4().hex[:12]}"


def _call(merchant_id: str, amount_minor: int = 6_499_900, currency: str = "INR") -> dict[str, Any]:
    return {
        "execution_id": str(uuid.uuid4()),
        "merchant_id": merchant_id,
        "amount_minor": amount_minor,
        "currency": currency,
    }


def _record(simulator: RunningSimulator, execution_id: str) -> dict[str, Any]:
    response = simulator.admin().get(f"/v1/executions/{execution_id}")
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _set_scenario(simulator: RunningSimulator, merchant_id: str, **body: Any) -> dict[str, Any]:
    response = simulator.admin().put(f"/v1/admin/scenarios/{merchant_id}", json=body)
    assert response.status_code == 200, response.text
    stored: dict[str, Any] = response.json()
    return stored


def _scenarios(simulator: RunningSimulator) -> dict[str, dict[str, Any]]:
    response = simulator.admin().get("/v1/admin/scenarios")
    assert response.status_code == 200, response.text
    return {item["merchant_id"]: item for item in response.json()["data"]}


def _without_replayed(body: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in body.items() if key != "replayed"}


# ---- scenarios -------------------------------------------------------------------------------


def test_a_merchant_without_a_scenario_succeeds_once_with_one_effect(
    simulator: RunningSimulator,
) -> None:
    call = _call(_merchant())

    response = simulator.service().post("/v1/executions", json=call)

    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {
        "execution_id",
        "outcome",
        "simulator_reference",
        "decline_code",
        "merchant_id",
        "amount_minor",
        "currency",
        "recorded_at",
        "replayed",
    }
    assert body["execution_id"] == call["execution_id"]
    assert body["outcome"] == "SUCCEEDED"
    assert REFERENCE.match(body["simulator_reference"])
    assert body["decline_code"] is None
    assert (body["merchant_id"], body["amount_minor"], body["currency"]) == (
        call["merchant_id"],
        call["amount_minor"],
        "INR",
    )
    assert TIMESTAMP.match(body["recorded_at"])
    assert body["replayed"] is False

    record = _record(simulator, call["execution_id"])
    assert record["effect_count"] == 1
    assert record["request_count"] == 1
    assert record["outcome"] == "SUCCEEDED"
    assert record["simulator_reference"] == body["simulator_reference"]
    assert record["recorded_at"] == body["recorded_at"]
    assert TIMESTAMP.match(record["first_seen_at"])


def test_permanent_declines_without_an_effect(simulator: RunningSimulator) -> None:
    merchant = _merchant()
    _set_scenario(simulator, merchant, outcome="PERMANENT")
    call = _call(merchant, currency="USD", amount_minor=1)

    response = simulator.service().post("/v1/executions", json=call)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["outcome"] == "DECLINED"
    assert body["decline_code"] == "SIMULATED_DECLINE"
    assert body["simulator_reference"] is None
    record = _record(simulator, call["execution_id"])
    assert (record["effect_count"], record["request_count"]) == (0, 1)


def test_transient_stores_no_outcome_and_a_later_call_decides(simulator: RunningSimulator) -> None:
    merchant = _merchant()
    _set_scenario(simulator, merchant, outcome="TRANSIENT", times=1)
    call = _call(merchant)

    first = simulator.service().post("/v1/executions", json=call)

    assert first.status_code == 503, first.text
    assert first.headers["content-type"].startswith(PROBLEM)
    assert first.headers["retry-after"] == "1"
    assert first.json()["code"] == "temporarily_unavailable"
    record = _record(simulator, call["execution_id"])
    assert record["outcome"] is None
    assert record["recorded_at"] is None
    assert (record["effect_count"], record["request_count"]) == (0, 1)
    assert merchant not in _scenarios(simulator)

    second = simulator.service().post("/v1/executions", json=call)

    assert second.status_code == 200, second.text
    assert second.json()["outcome"] == "SUCCEEDED"
    assert second.json()["replayed"] is False
    record = _record(simulator, call["execution_id"])
    assert (record["effect_count"], record["request_count"]) == (1, 2)


def test_timeout_stores_the_effect_before_delaying_the_reply(simulator: RunningSimulator) -> None:
    merchant = _merchant()
    stored = _set_scenario(simulator, merchant, outcome="TIMEOUT", delay_ms=5000, times=1)
    assert stored["delay_ms"] == 5000
    call = _call(merchant)
    started = time.monotonic()

    with pytest.raises(httpx.TimeoutException):
        simulator.service(timeout=1.0).post("/v1/executions", json=call)
    record = _record(simulator, call["execution_id"])
    elapsed = time.monotonic() - started

    # Read while the reply is still held back: the effect was committed first.
    assert elapsed < 5.0
    assert record["outcome"] == "SUCCEEDED"
    assert record["effect_count"] == 1

    replay = simulator.service().post("/v1/executions", json=call)
    assert replay.status_code == 200, replay.text
    assert replay.json()["replayed"] is True
    assert replay.json()["simulator_reference"] == record["simulator_reference"]
    assert _record(simulator, call["execution_id"])["effect_count"] == 1


def test_timeout_without_delay_ms_defaults_to_thirty_seconds(simulator: RunningSimulator) -> None:
    merchant = _merchant()

    stored = _set_scenario(simulator, merchant, outcome="TIMEOUT")

    assert stored["delay_ms"] == 30_000
    assert stored["times"] is None
    simulator.admin().delete(f"/v1/admin/scenarios/{merchant}")


def test_times_counts_only_consulting_calls_then_reverts_to_success(
    simulator: RunningSimulator,
) -> None:
    merchant = _merchant()
    _set_scenario(simulator, merchant, outcome="PERMANENT", times=2)
    first, second, third = _call(merchant), _call(merchant), _call(merchant)
    service = simulator.service()

    assert service.post("/v1/executions", json=first).json()["outcome"] == "DECLINED"
    assert _scenarios(simulator)[merchant]["times"] == 1
    replay = service.post("/v1/executions", json=first).json()
    assert (replay["outcome"], replay["replayed"]) == ("DECLINED", True)
    assert _scenarios(simulator)[merchant]["times"] == 1, "a replay consumed the scenario"
    assert service.post("/v1/executions", json=second).json()["outcome"] == "DECLINED"
    assert merchant not in _scenarios(simulator)
    assert service.post("/v1/executions", json=third).json()["outcome"] == "SUCCEEDED"


def test_put_replaces_and_delete_restores_success_idempotently(
    simulator: RunningSimulator,
) -> None:
    merchant = _merchant()
    admin = simulator.admin()
    _set_scenario(simulator, merchant, outcome="PERMANENT")
    replaced = _set_scenario(simulator, merchant, outcome="TRANSIENT", times=3)
    assert (replaced["outcome"], replaced["times"], replaced["delay_ms"]) == ("TRANSIENT", 3, None)
    assert TIMESTAMP.match(replaced["updated_at"])
    assert _scenarios(simulator)[merchant] == replaced

    assert admin.delete(f"/v1/admin/scenarios/{merchant}").status_code == 204
    assert admin.delete(f"/v1/admin/scenarios/{merchant}").status_code == 204
    assert merchant not in _scenarios(simulator)
    call = _call(merchant)
    assert simulator.service().post("/v1/executions", json=call).json()["outcome"] == "SUCCEEDED"


# ---- replay and binding ----------------------------------------------------------------------


def test_a_replay_returns_the_stored_outcome_and_counts_the_request(
    simulator: RunningSimulator,
) -> None:
    call = _call(_merchant())
    service = simulator.service()
    first = service.post("/v1/executions", json=call).json()

    second = service.post("/v1/executions", json=call)
    third = service.post("/v1/executions", json=call)

    assert second.status_code == third.status_code == 200
    assert second.json()["replayed"] is True
    assert _without_replayed(second.json()) == _without_replayed(first)
    assert third.json() == second.json()
    record = _record(simulator, call["execution_id"])
    assert (record["effect_count"], record["request_count"]) == (1, 3)


@pytest.mark.parametrize(
    "change",
    [{"merchant_id": "merchant-other-demo"}, {"amount_minor": 6_499_901}, {"currency": "USD"}],
    ids=["merchant", "amount", "currency"],
)
def test_a_different_binding_is_refused_and_changes_nothing(
    simulator: RunningSimulator, change: dict[str, Any]
) -> None:
    call = _call(_merchant())
    service = simulator.service()
    service.post("/v1/executions", json=call)
    before = _record(simulator, call["execution_id"])

    response = service.post("/v1/executions", json={**call, **change})

    assert response.status_code == 409, response.text
    assert response.headers["content-type"].startswith(PROBLEM)
    body = response.json()
    assert body["code"] == "execution_binding_mismatch"
    assert body["type"] == "urn:agentpay-simulator:problem:execution-binding-mismatch"
    assert _record(simulator, call["execution_id"]) == before


def test_a_different_binding_after_a_transient_answer_is_refused(
    simulator: RunningSimulator,
) -> None:
    merchant = _merchant()
    _set_scenario(simulator, merchant, outcome="TRANSIENT")
    call = _call(merchant)
    service = simulator.service()
    assert service.post("/v1/executions", json=call).status_code == 503

    response = service.post("/v1/executions", json={**call, "amount_minor": 2})

    assert response.status_code == 409
    record = _record(simulator, call["execution_id"])
    assert (record["outcome"], record["request_count"]) == (None, 1)
    simulator.admin().delete(f"/v1/admin/scenarios/{merchant}")


# ---- concurrency (F-89) ----------------------------------------------------------------------


def _concurrent_first_calls(
    simulator: RunningSimulator, call: dict[str, Any], callers: int = 16
) -> list[httpx.Response]:
    barrier = threading.Barrier(callers)
    clients = [simulator.service(timeout=30.0) for _ in range(callers)]

    def one(client: httpx.Client) -> httpx.Response:
        barrier.wait(timeout=30)
        return client.post("/v1/executions", json=call)

    with ThreadPoolExecutor(max_workers=callers) as pool:
        return list(pool.map(one, clients))


@pytest.mark.parametrize(
    ("scenario", "outcome", "effects"),
    [(None, "SUCCEEDED", 1), ("PERMANENT", "DECLINED", 0)],
    ids=["success", "permanent"],
)
def test_sixteen_concurrent_first_calls_make_one_record_and_at_most_one_effect(
    simulator: RunningSimulator,
    postgres: PostgresInstance,
    scenario: str | None,
    outcome: str,
    effects: int,
) -> None:
    merchant = _merchant()
    if scenario is not None:
        _set_scenario(simulator, merchant, outcome=scenario)
    call = _call(merchant)

    responses = _concurrent_first_calls(simulator, call)

    assert [response.status_code for response in responses] == [200] * 16
    bodies = [response.json() for response in responses]
    assert sum(1 for body in bodies if body["replayed"] is False) == 1
    assert len({tuple(sorted(_without_replayed(body).items())) for body in bodies}) == 1
    assert bodies[0]["outcome"] == outcome
    record = _record(simulator, call["execution_id"])
    assert (record["effect_count"], record["request_count"]) == (effects, 16)
    with connect_simulator_role(postgres) as connection:
        count = connection.execute(
            "SELECT count(*) FROM simulator.executions WHERE execution_id = %s",
            (call["execution_id"],),
        ).fetchone()
    assert count == (1,)


def test_concurrent_first_calls_under_transient_all_get_503_and_no_outcome(
    simulator: RunningSimulator,
) -> None:
    merchant = _merchant()
    _set_scenario(simulator, merchant, outcome="TRANSIENT")
    call = _call(merchant)

    responses = _concurrent_first_calls(simulator, call)

    assert [response.status_code for response in responses] == [503] * 16
    record = _record(simulator, call["execution_id"])
    assert (record["outcome"], record["effect_count"], record["request_count"]) == (None, 0, 16)
    simulator.admin().delete(f"/v1/admin/scenarios/{merchant}")


# ---- restart ---------------------------------------------------------------------------------


def test_a_restart_keeps_records_and_scenarios(
    postgres: PostgresInstance, simulator_log_dir: Path
) -> None:
    migrate(postgres)
    merchant, declining = _merchant(), _merchant()
    service_token, admin_token = new_token(), new_token()
    with running_simulator(postgres, simulator_log_dir, service_token, admin_token) as before:
        call = _call(merchant)
        first = before.service().post("/v1/executions", json=call).json()
        _set_scenario(before, declining, outcome="PERMANENT", times=5)

    with running_simulator(postgres, simulator_log_dir, service_token, admin_token) as after:
        replay = after.service().post("/v1/executions", json=call)
        scenarios = _scenarios(after)
        declined = after.service().post("/v1/executions", json=_call(declining)).json()
        record = _record(after, call["execution_id"])

    assert replay.json()["replayed"] is True
    assert _without_replayed(replay.json()) == _without_replayed(first)
    assert (record["effect_count"], record["request_count"]) == (1, 2)
    assert scenarios[declining]["outcome"] == "PERMANENT"
    assert scenarios[declining]["times"] == 5
    assert declined["outcome"] == "DECLINED"


# ---- authentication (ADR-121) ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("PUT", "/v1/admin/scenarios/merchant-a"),
        ("GET", "/v1/admin/scenarios"),
        ("DELETE", "/v1/admin/scenarios/merchant-a"),
    ],
)
def test_the_service_token_is_refused_on_admin_routes(
    simulator: RunningSimulator, method: str, path: str
) -> None:
    response = simulator.service().request(method, path, json={"outcome": "PERMANENT"})

    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"
    assert "merchant-a" not in _scenarios(simulator)


def test_the_admin_token_is_refused_on_post_executions(simulator: RunningSimulator) -> None:
    call = _call(_merchant())

    response = simulator.admin().post("/v1/executions", json=call)

    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"
    assert simulator.admin().get(f"/v1/executions/{call['execution_id']}").status_code == 404


def test_both_tokens_can_read_an_execution(simulator: RunningSimulator) -> None:
    call = _call(_merchant())
    simulator.service().post("/v1/executions", json=call)

    for client in (simulator.service(), simulator.admin()):
        response = client.get(f"/v1/executions/{call['execution_id']}")
        assert response.status_code == 200
        assert response.json()["execution_id"] == call["execution_id"]


@pytest.mark.parametrize(
    ("headers", "code"),
    [
        ({}, "unauthenticated"),
        ({"Authorization": "Bearer " + "x" * 43}, "invalid_credential"),
        ({"Authorization": "Basic Zm9vOmJhcg=="}, "invalid_credential"),
        ({"Authorization": "Bearer"}, "invalid_credential"),
    ],
    ids=["missing", "wrong", "scheme", "empty"],
)
def test_missing_or_wrong_credentials_get_401(
    simulator: RunningSimulator, headers: dict[str, str], code: str
) -> None:
    with httpx.Client(base_url=simulator.base_url, headers=headers, timeout=15) as client:
        response = client.post("/v1/executions", json=_call(_merchant()))

    assert response.status_code == 401
    assert response.json()["code"] == code
    assert response.headers["www-authenticate"].startswith("Bearer ")


@pytest.mark.parametrize("path", ["/v1/admin/scenarios", f"/v1/executions/{uuid.uuid4()}"])
def test_head_on_a_read_route_needs_a_token_too(simulator: RunningSimulator, path: str) -> None:
    with httpx.Client(base_url=simulator.base_url, timeout=15) as client:
        response = client.head(path)

    assert response.status_code in (401, 405)
    assert response.status_code != 200


def test_a_token_is_never_written_to_the_simulator_output(simulator: RunningSimulator) -> None:
    simulator.service().post("/v1/executions", json=_call(_merchant()))
    simulator.admin().get("/v1/admin/scenarios")

    output = simulator.output()

    assert simulator.service_token not in output
    assert simulator.admin_token not in output


@pytest.mark.parametrize(
    ("service", "admin"),
    [
        ("s" * 31, "a" * 40),
        ("s" * 40, "a" * 31),
        ("same-token-" + "t" * 32, "same-token-" + "t" * 32),
        ("", "a" * 40),
    ],
    ids=["short-service", "short-admin", "equal", "empty-service"],
)
def test_serve_refuses_unusable_tokens(
    postgres: PostgresInstance, service: str, admin: str
) -> None:
    migrate(postgres)

    result = run_simulator_command(
        postgres,
        "serve",
        {
            "SIMULATOR_SERVICE_TOKEN": service,
            "SIMULATOR_ADMIN_TOKEN": admin,
            "SIMULATOR_PORT": "1",
        },
    )

    assert result.returncode == 2, result.stderr
    assert "refusing to start" in result.stderr
    for token in (service, admin):
        if token:
            assert token not in result.stdout + result.stderr


def test_serve_refuses_a_schema_version_it_was_not_written_for(
    postgres: PostgresInstance,
) -> None:
    migrate(postgres)
    with connect_simulator_role(postgres) as connection:
        connection.execute("UPDATE simulator.schema_version SET version = 2")
    try:
        served = run_simulator_command(
            postgres,
            "serve",
            {"SIMULATOR_SERVICE_TOKEN": new_token(), "SIMULATOR_ADMIN_TOKEN": new_token()},
        )
        migrated = run_simulator_command(postgres, "migrate")
    finally:
        with connect_simulator_role(postgres) as connection:
            connection.execute("UPDATE simulator.schema_version SET version = 1")

    assert served.returncode == 3, served.stderr
    assert "version 2" in served.stderr
    assert migrated.returncode == 3, migrated.stderr


def test_migrate_is_idempotent(postgres: PostgresInstance) -> None:
    migrate(postgres)
    migrate(postgres)

    with connect_simulator_role(postgres) as connection:
        rows = connection.execute("SELECT version FROM simulator.schema_version").fetchall()
    assert rows == [(1,)]


# ---- validation ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"currency": "inr"},
        {"currency": "EUR"},
        {"amount_minor": 6499900.0},
        {"amount_minor": "6499900"},
        {"amount_minor": True},
        {"amount_minor": 0},
        {"amount_minor": -1},
        {"amount_minor": 2**53},
        {"merchant_id": "Merchant-Upper"},
        {"merchant_id": "-leading-hyphen"},
        {"merchant_id": "m" * 65},
        {"execution_id": "not-a-uuid"},
        {"tenant_id": str(uuid.uuid4())},
    ],
)
def test_post_executions_refuses_invalid_bodies_with_422(
    simulator: RunningSimulator, change: dict[str, Any]
) -> None:
    call = {**_call(_merchant()), **change}

    response = simulator.service().post("/v1/executions", json=call)

    assert response.status_code == 422, response.text
    body = response.json()
    assert body["code"] == "validation_error"
    assert body["errors"]
    if "execution_id" not in change:
        assert simulator.admin().get(f"/v1/executions/{call['execution_id']}").status_code == 404


def test_the_largest_amount_is_accepted(simulator: RunningSimulator) -> None:
    call = _call(_merchant(), amount_minor=2**53 - 1, currency="USD")

    response = simulator.service().post("/v1/executions", json=call)

    assert response.status_code == 200
    assert response.json()["amount_minor"] == 2**53 - 1


def test_a_missing_field_is_refused(simulator: RunningSimulator) -> None:
    call = _call(_merchant())
    del call["currency"]

    response = simulator.service().post("/v1/executions", json=call)

    assert response.status_code == 422


@pytest.mark.parametrize(
    "body",
    [
        {"outcome": "PERMANENT", "delay_ms": 5000},
        {"outcome": "SUCCESS", "delay_ms": 5000},
        {"outcome": "TIMEOUT", "delay_ms": 999},
        {"outcome": "TIMEOUT", "delay_ms": 120_001},
        {"outcome": "TIMEOUT", "delay_ms": 5000.0},
        {"outcome": "PERMANENT", "times": 0},
        {"outcome": "PERMANENT", "times": 1001},
        {"outcome": "PERMANENT", "times": "2"},
        {"outcome": "permanent"},
        {"outcome": "DECLINE"},
        {},
        {"outcome": "PERMANENT", "extra": 1},
    ],
)
def test_scenario_bodies_are_validated(simulator: RunningSimulator, body: dict[str, Any]) -> None:
    merchant = _merchant()

    response = simulator.admin().put(f"/v1/admin/scenarios/{merchant}", json=body)

    assert response.status_code == 422, response.text
    assert response.json()["code"] == "validation_error"
    assert merchant not in _scenarios(simulator)


def test_a_scenario_path_with_an_invalid_merchant_id_is_refused(
    simulator: RunningSimulator,
) -> None:
    response = simulator.admin().put(
        "/v1/admin/scenarios/Bad_Merchant", json={"outcome": "SUCCESS"}
    )

    assert response.status_code == 422


def test_a_non_json_body_is_refused_with_415(simulator: RunningSimulator) -> None:
    response = simulator.service().post(
        "/v1/executions", content=b"execution_id=1", headers={"Content-Type": "text/plain"}
    )

    assert response.status_code == 415
    assert response.json()["code"] == "unsupported_media_type"


def test_a_body_over_64_kib_is_refused_with_413(simulator: RunningSimulator) -> None:
    response = simulator.service().post(
        "/v1/executions",
        content=b'{"pad": "' + b"x" * (64 * 1024) + b'"}',
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["code"] == "payload_too_large"
    assert response.json()["max_bytes"] == 64 * 1024


def test_an_unknown_execution_and_an_unknown_route_are_404(simulator: RunningSimulator) -> None:
    unknown = simulator.service().get(f"/v1/executions/{uuid.uuid4()}")
    route = simulator.service().get("/v1/nothing-here")

    assert unknown.status_code == 404
    assert unknown.json()["code"] == "not_found"
    assert route.status_code == 404
    assert route.json()["code"] == "not_found"


# ---- the store's own guarantees (as the simulator role) --------------------------------------


def _stored_execution(simulator: RunningSimulator, scenario: str | None = None) -> str:
    merchant = _merchant()
    if scenario is not None:
        _set_scenario(simulator, merchant, outcome=scenario)
    call = _call(merchant)
    simulator.service().post("/v1/executions", json=call)
    return str(call["execution_id"])


@pytest.mark.parametrize(
    "assignment",
    [
        "merchant_id = 'merchant-changed'",
        "amount_minor = amount_minor + 1",
        "currency = 'USD'",
        "first_seen_at = first_seen_at - interval '1 second'",
    ],
)
def test_the_binding_of_a_record_never_changes(
    simulator: RunningSimulator, postgres: PostgresInstance, assignment: str
) -> None:
    execution_id = _stored_execution(simulator)

    with (
        connect_simulator_role(postgres) as connection,
        pytest.raises(psycopg.errors.IntegrityConstraintViolation, match="immutable"),
    ):
        connection.execute(
            f"UPDATE simulator.executions SET {assignment} WHERE execution_id = %s",  # noqa: S608
            (execution_id,),
        )


@pytest.mark.parametrize(
    "assignment",
    [
        "outcome = 'DECLINED', simulator_reference = NULL, effect_count = 0,"
        " decline_code = 'SIMULATED_DECLINE'",
        "recorded_at = recorded_at + interval '1 second'",
        "simulator_reference = 'sim_00000000-0000-0000-0000-000000000000'",
    ],
)
def test_a_recorded_outcome_is_final(
    simulator: RunningSimulator, postgres: PostgresInstance, assignment: str
) -> None:
    execution_id = _stored_execution(simulator)

    with (
        connect_simulator_role(postgres) as connection,
        pytest.raises(psycopg.errors.IntegrityConstraintViolation, match="final"),
    ):
        connection.execute(
            f"UPDATE simulator.executions SET {assignment} WHERE execution_id = %s",  # noqa: S608
            (execution_id,),
        )


def test_request_count_never_decreases(
    simulator: RunningSimulator, postgres: PostgresInstance
) -> None:
    execution_id = _stored_execution(simulator)

    with (
        connect_simulator_role(postgres) as connection,
        pytest.raises(psycopg.errors.IntegrityConstraintViolation, match="decrease"),
    ):
        connection.execute(
            "UPDATE simulator.executions SET request_count = 0 WHERE execution_id = %s",
            (execution_id,),
        )


def test_a_succeeded_row_without_an_effect_violates_the_shape_check(
    postgres: PostgresInstance, simulator: RunningSimulator
) -> None:
    with (
        connect_simulator_role(postgres) as connection,
        pytest.raises(psycopg.errors.CheckViolation, match="executions_success_shape"),
    ):
        connection.execute(
            "INSERT INTO simulator.executions VALUES (%s, 'merchant-x', 1, 'INR', 'SUCCEEDED',"
            " 'sim_x', NULL, 0, 1, now(), now())",
            (uuid.uuid4(),),
        )
