"""M6 metric families (M6-02b; DATA_MODEL §20.14): names, closed label sets, every series
exported at zero from construction, and refusal of any unlisted label value."""

from __future__ import annotations

import pytest
from prometheus_client import CollectorRegistry, generate_latest

from agentpay.observability.metrics import (
    ConsumerMetrics,
    ExecutionsAwaitingReconciliationGauge,
    OutboxPublisherMetrics,
    RateLimitMetrics,
    ReconciliationDiscrepancyMetrics,
    ReconciliationRequiredMetrics,
)

RATE_LIMIT_CLASSES = ("authority_grant", "authority_removal", "purchase_create", "read")
PRINCIPAL_TYPES = ("agent", "human")


def samples(registry: CollectorRegistry, family: str) -> dict[tuple[tuple[str, str], ...], float]:
    """Exported samples of one family, keyed by their sorted label pairs."""
    found: dict[tuple[tuple[str, str], ...], float] = {}
    for metric in registry.collect():
        for sample in metric.samples:
            if sample.name == family:
                found[tuple(sorted(sample.labels.items()))] = sample.value
    return found


def label_sets(registry: CollectorRegistry, family: str) -> set[tuple[tuple[str, str], ...]]:
    return set(samples(registry, family))


# ---- publisher ----


def test_publisher_series_are_exported_at_zero() -> None:
    registry = CollectorRegistry()
    OutboxPublisherMetrics(registry)
    assert samples(registry, "agentpay_outbox_unpublished_events") == {(): 0.0}
    assert samples(registry, "agentpay_outbox_oldest_unpublished_age_seconds") == {(): 0.0}
    assert samples(registry, "agentpay_outbox_published_total") == {
        (("topic", "agentpay.executions.v1"),): 0.0,
        (("topic", "agentpay.policies.v1"),): 0.0,
        (("topic", "agentpay.purchase-requests.v1"),): 0.0,
    }
    assert samples(registry, "agentpay_outbox_publish_failures_total") == {
        (("cause", "broker_unavailable"),): 0.0,
        (("cause", "delivery_rejected"),): 0.0,
        (("cause", "delivery_timeout"),): 0.0,
    }


def test_publisher_metrics_record_values() -> None:
    registry = CollectorRegistry()
    metrics = OutboxPublisherMetrics(registry)
    metrics.set_backlog(unpublished=4, oldest_age_seconds=12.5)
    metrics.record_published("agentpay.executions.v1", 3)
    metrics.record_failure("delivery_timeout")
    assert samples(registry, "agentpay_outbox_unpublished_events") == {(): 4.0}
    assert samples(registry, "agentpay_outbox_oldest_unpublished_age_seconds") == {(): 12.5}
    assert (
        samples(registry, "agentpay_outbox_published_total")[(("topic", "agentpay.executions.v1"),)]
        == 3.0
    )
    assert (
        samples(registry, "agentpay_outbox_publish_failures_total")[
            (("cause", "delivery_timeout"),)
        ]
        == 1.0
    )


def test_the_oldest_age_is_zero_when_nothing_is_unpublished() -> None:
    registry = CollectorRegistry()
    metrics = OutboxPublisherMetrics(registry)
    metrics.set_backlog(unpublished=0, oldest_age_seconds=30.0)
    assert samples(registry, "agentpay_outbox_oldest_unpublished_age_seconds") == {(): 0.0}


@pytest.mark.parametrize(
    ("unpublished", "age"), [(-1, 0.0), (True, 0.0), (1.5, 0.0), (1, -1.0), (1, float("nan"))]
)
def test_publisher_backlog_refuses_bad_values(unpublished: object, age: object) -> None:
    metrics = OutboxPublisherMetrics(CollectorRegistry())
    with pytest.raises(ValueError):
        metrics.set_backlog(unpublished=unpublished, oldest_age_seconds=age)  # type: ignore[arg-type]


@pytest.mark.parametrize("topic", ["agentpay.dlq.v1", "other", "", "tenant-123"])
def test_publisher_refuses_an_unlisted_topic(topic: str) -> None:
    registry = CollectorRegistry()
    metrics = OutboxPublisherMetrics(registry)
    with pytest.raises(ValueError):
        metrics.record_published(topic)
    assert len(label_sets(registry, "agentpay_outbox_published_total")) == 3


@pytest.mark.parametrize("cause", ["BROKER_UNAVAILABLE", "timeout", "_MSG_TIMED_OUT"])
def test_publisher_refuses_an_unlisted_cause(cause: str) -> None:
    with pytest.raises(ValueError):
        OutboxPublisherMetrics(CollectorRegistry()).record_failure(cause)


# ---- consumer ----


def test_consumer_series_are_exported_at_zero_for_every_partition() -> None:
    registry = CollectorRegistry()
    ConsumerMetrics(registry, {"execution-dispatch": ["agentpay.executions.v1"]})
    outcomes = {"processed", "duplicate", "ignored", "retried", "dead_lettered"}
    assert label_sets(registry, "agentpay_consumer_events_total") == {
        (("consumer", "execution-dispatch"), ("outcome", outcome)) for outcome in outcomes
    }
    reasons = {"invalid_envelope", "unsupported_schema_version", "handler_failed"}
    assert label_sets(registry, "agentpay_dlq_events_total") == {
        (("consumer", "execution-dispatch"), ("reason", reason)) for reason in reasons
    }
    assert samples(registry, "agentpay_consumer_lag_messages") == {
        (
            ("consumer", "execution-dispatch"),
            ("partition", partition),
            ("topic", "agentpay.executions.v1"),
        ): 0.0
        for partition in ("0", "1", "2")
    }
    assert set(samples(registry, "agentpay_consumer_events_total").values()) == {0.0}
    assert set(samples(registry, "agentpay_dlq_events_total").values()) == {0.0}


def test_consumer_metrics_record_values() -> None:
    registry = CollectorRegistry()
    metrics = ConsumerMetrics(registry, {"execution-dispatch": ["agentpay.executions.v1"]})
    metrics.record("execution-dispatch", "duplicate")
    metrics.record_dead_letter("execution-dispatch", "handler_failed")
    metrics.set_lag("execution-dispatch", "agentpay.executions.v1", 2, 17)
    assert (
        samples(registry, "agentpay_consumer_events_total")[
            (("consumer", "execution-dispatch"), ("outcome", "duplicate"))
        ]
        == 1.0
    )
    assert (
        samples(registry, "agentpay_dlq_events_total")[
            (("consumer", "execution-dispatch"), ("reason", "handler_failed"))
        ]
        == 1.0
    )
    assert (
        samples(registry, "agentpay_consumer_lag_messages")[
            (
                ("consumer", "execution-dispatch"),
                ("partition", "2"),
                ("topic", "agentpay.executions.v1"),
            )
        ]
        == 17.0
    )


@pytest.mark.parametrize(
    "call",
    [
        lambda m: m.record("other-consumer", "processed"),
        lambda m: m.record("execution-dispatch", "PROCESSED"),
        lambda m: m.record_dead_letter("execution-dispatch", "timeout"),
        lambda m: m.set_lag("execution-dispatch", "agentpay.policies.v1", 0, 1),
        lambda m: m.set_lag("execution-dispatch", "agentpay.executions.v1", 3, 1),
        lambda m: m.set_lag("execution-dispatch", "agentpay.executions.v1", "0", 1),
        lambda m: m.set_lag("execution-dispatch", "agentpay.executions.v1", 0, -1),
    ],
)
def test_consumer_metrics_refuse_unlisted_labels_and_bad_values(call: object) -> None:
    registry = CollectorRegistry()
    metrics = ConsumerMetrics(registry, {"execution-dispatch": ["agentpay.executions.v1"]})
    before = {
        family: label_sets(registry, family)
        for family in (
            "agentpay_consumer_events_total",
            "agentpay_dlq_events_total",
            "agentpay_consumer_lag_messages",
        )
    }
    with pytest.raises(ValueError):
        call(metrics)  # type: ignore[operator]
    for family, labels in before.items():
        assert label_sets(registry, family) == labels


@pytest.mark.parametrize(
    "subscriptions",
    [
        {},
        {"Execution-Dispatch": ["agentpay.executions.v1"]},
        {"execution-dispatch": []},
        {"execution-dispatch": ["agentpay.dlq.v1"]},
        {"execution-dispatch": ["unknown.topic"]},
    ],
)
def test_consumer_metrics_refuse_bad_subscriptions(subscriptions: dict[str, list[str]]) -> None:
    with pytest.raises(ValueError):
        ConsumerMetrics(CollectorRegistry(), subscriptions)


# ---- reconciliation ----


def test_awaiting_reconciliation_gauge_starts_at_zero_and_sets() -> None:
    registry = CollectorRegistry()
    gauge = ExecutionsAwaitingReconciliationGauge(registry)
    assert samples(registry, "agentpay_executions_awaiting_reconciliation") == {(): 0.0}
    gauge.set(2)
    assert samples(registry, "agentpay_executions_awaiting_reconciliation") == {(): 2.0}
    for bad in (-1, True, 1.5):
        with pytest.raises(ValueError):
            gauge.set(bad)  # type: ignore[arg-type]


def test_the_gauge_and_the_m5_counter_register_on_one_registry() -> None:
    # ADR-150: the gauge is named apart from the M5 counter so the execution worker can export
    # both from its one registry.
    registry = CollectorRegistry()
    counter = ReconciliationRequiredMetrics(registry)
    gauge = ExecutionsAwaitingReconciliationGauge(registry)
    counter.increment()
    gauge.set(3)
    assert samples(registry, "agentpay_executions_reconciliation_required_total") == {(): 1.0}
    assert samples(registry, "agentpay_executions_awaiting_reconciliation") == {(): 3.0}


def test_discrepancy_series_are_exported_at_zero_for_the_five_checks() -> None:
    registry = CollectorRegistry()
    metrics = ReconciliationDiscrepancyMetrics(registry)
    assert samples(registry, "agentpay_reconciliation_discrepancies") == {
        (("check", check),): 0.0 for check in ("a", "b", "c_prime", "d_prime", "e")
    }
    metrics.set("c_prime", 3)
    assert samples(registry, "agentpay_reconciliation_discrepancies")[(("check", "c_prime"),)] == 3
    for check in ("f", "g", "c", "A"):
        with pytest.raises(ValueError):
            metrics.set(check, 1)


# ---- rate limits ----


def test_rate_limit_series_are_exported_at_zero() -> None:
    registry = CollectorRegistry()
    RateLimitMetrics(registry, RATE_LIMIT_CLASSES, PRINCIPAL_TYPES)
    assert samples(registry, "agentpay_rate_limited_total") == {
        (("class", limit_class), ("principal_type", principal)): 0.0
        for limit_class in RATE_LIMIT_CLASSES
        for principal in PRINCIPAL_TYPES
    }
    assert samples(registry, "agentpay_rate_limit_unavailable_total") == {
        (("class", limit_class), ("outcome", outcome)): 0.0
        for limit_class in RATE_LIMIT_CLASSES
        for outcome in ("refused", "allowed")
    }


def test_rate_limit_metrics_record_and_refuse_unlisted_values() -> None:
    registry = CollectorRegistry()
    metrics = RateLimitMetrics(registry, RATE_LIMIT_CLASSES, PRINCIPAL_TYPES)
    metrics.record_limited("read", "agent")
    metrics.record_unavailable("authority_grant", "refused")
    assert (
        samples(registry, "agentpay_rate_limited_total")[
            (("class", "read"), ("principal_type", "agent"))
        ]
        == 1.0
    )
    assert (
        samples(registry, "agentpay_rate_limit_unavailable_total")[
            (("class", "authority_grant"), ("outcome", "refused"))
        ]
        == 1.0
    )
    for call in (
        lambda: metrics.record_limited("write", "agent"),
        lambda: metrics.record_limited("read", "operator"),
        lambda: metrics.record_unavailable("read", "failed_open"),
    ):
        with pytest.raises(ValueError):
            call()
    assert len(label_sets(registry, "agentpay_rate_limited_total")) == 8


def test_rate_limit_metrics_need_classes_and_principal_types() -> None:
    with pytest.raises(ValueError):
        RateLimitMetrics(CollectorRegistry(), [], PRINCIPAL_TYPES)
    with pytest.raises(ValueError):
        RateLimitMetrics(CollectorRegistry(), RATE_LIMIT_CLASSES, [])


# ---- all families together ----


def test_all_m6_families_share_one_registry_with_the_m5_counter() -> None:
    registry = CollectorRegistry()
    ReconciliationRequiredMetrics(registry)
    ExecutionsAwaitingReconciliationGauge(registry)
    OutboxPublisherMetrics(registry)
    ConsumerMetrics(registry, {"execution-dispatch": ["agentpay.executions.v1"]})
    ReconciliationDiscrepancyMetrics(registry)
    RateLimitMetrics(registry, RATE_LIMIT_CLASSES, PRINCIPAL_TYPES)
    exposition = generate_latest(registry).decode()
    for name in (
        "agentpay_outbox_unpublished_events",
        "agentpay_outbox_oldest_unpublished_age_seconds",
        "agentpay_outbox_published_total",
        "agentpay_outbox_publish_failures_total",
        "agentpay_consumer_events_total",
        "agentpay_consumer_lag_messages",
        "agentpay_dlq_events_total",
        "agentpay_reconciliation_discrepancies",
        "agentpay_rate_limited_total",
        "agentpay_rate_limit_unavailable_total",
        "agentpay_executions_awaiting_reconciliation",
        "agentpay_executions_reconciliation_required_total",
    ):
        assert f"\n{name}" in exposition or exposition.startswith(name)
