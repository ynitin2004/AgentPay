"""/readyz never reports ready without having verified a dependency (M0 QA defect D5)."""

from __future__ import annotations

import pytest

from agentpay.infrastructure.readiness import ReadinessReport, check_readiness
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app


def test_the_api_refuses_to_start_with_no_readiness_checks() -> None:
    with pytest.raises(ValueError, match="at least one readiness check"):
        create_app(Settings(_env_file=None, environment="test"), readiness_checks=[])  # type: ignore[call-arg]


async def test_a_report_that_checked_nothing_is_not_ready() -> None:
    report = await check_readiness([], timeout_seconds=0.1)

    assert report == ReadinessReport(reachable=(), unreachable=())
    assert not report.ready


@pytest.mark.parametrize(
    ("reachable", "unreachable", "ready"),
    [(("postgres",), (), True), (("postgres",), ("redis",), False), ((), ("redis",), False)],
)
def test_ready_only_when_something_answered_and_nothing_failed(
    reachable: tuple[str, ...], unreachable: tuple[str, ...], ready: bool
) -> None:
    assert ReadinessReport(reachable=reachable, unreachable=unreachable).ready is ready
