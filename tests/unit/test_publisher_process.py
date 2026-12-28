"""The publisher process's start-up topic check logs without crashing (M6-15 live Compose
finding): an ``extra`` key that names a ``LogRecord`` attribute makes ``Logger.makeRecord``
raise ``KeyError`` once the level is enabled, so the process died on every start."""

from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest

from agentpay.events.catalogue import Topic
from agentpay.infrastructure.broker.topics import TopicSetupError
from agentpay.infrastructure.settings import Settings
from apps.worker import publisher


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def capture() -> Iterator[_Capture]:
    handler = _Capture()
    target = logging.getLogger("agentpay.worker.publisher")
    previous = target.level
    target.addHandler(handler)
    target.setLevel(logging.INFO)
    try:
        yield handler
    finally:
        target.removeHandler(handler)
        target.setLevel(previous)


def _settings() -> Settings:
    return Settings(environment="test")


def test_topic_check_logs_topics_ready_at_info_and_reports_ready(
    monkeypatch: pytest.MonkeyPatch, capture: _Capture
) -> None:
    monkeypatch.setattr(publisher, "build_admin_client", lambda _settings: object())
    monkeypatch.setattr(publisher, "ensure_topics", lambda _admin, _specs: (Topic.DLQ,))

    assert publisher.topic_check(_settings())() is True

    ready = [r for r in capture.records if r.getMessage() == "publisher.topics_ready"]
    assert len(ready) == 1
    assert ready[0].levelno == logging.INFO
    assert ready[0].__dict__["topics_created"] == [Topic.DLQ.value]


def test_topic_check_reports_not_ready_when_the_broker_is_unreachable(
    monkeypatch: pytest.MonkeyPatch, capture: _Capture
) -> None:
    def unreachable(_admin: object, _specs: object) -> tuple[Topic, ...]:
        raise TopicSetupError("metadata request timed out (_TRANSPORT)")

    monkeypatch.setattr(publisher, "build_admin_client", lambda _settings: object())
    monkeypatch.setattr(publisher, "ensure_topics", unreachable)

    assert publisher.topic_check(_settings())() is False

    [warning] = [r for r in capture.records if r.getMessage() == "publisher.topics_unavailable"]
    assert warning.levelno == logging.WARNING
