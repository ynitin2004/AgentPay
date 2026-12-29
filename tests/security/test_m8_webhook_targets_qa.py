"""SSRF through registration (W4) and the shared ``address`` rule (task M8-06e; API_SPEC
§21.9.2-§21.9.4, SECURITY T-28, ADR-187). Activates when M8-06d merges
``agentpay.events.webhook_targets``.

The same table is replayed over HTTP in ``tests/integration/test_m8_webhook_api_qa.py``; here
the pure function is attacked with more spellings than an HTTP round trip is worth.
"""

from __future__ import annotations

import pytest

pytest.importorskip("agentpay.events.webhook_targets")

from tests.integration.m8_webhook_qa_support import (
    address_allowed,
    registration_verdict,
)

# (url, url_rule) refused by the registration policy with 422 webhook_url_not_allowed.
NOT_ALLOWED: list[tuple[str, str]] = [
    # W4 list, verbatim
    ("http://hooks.example.com/agentpay", "scheme"),
    ("https://127.0.0.1/", "address"),
    ("https://[::1]/", "address"),
    ("https://[::ffff:127.0.0.1]/", "address"),
    ("https://169.254.169.254/", "address"),
    ("https://10.0.0.1/", "address"),
    ("https://2130706433/", "host"),
    ("https://0x7f.1/", "host"),
    ("https://localhost/", "host"),
    ("https://a.internal/", "host"),
    ("https://user:pw@example.com/", "userinfo"),
    ("https://hooks.example.com/agentpay#frag", "fragment"),
    # further spellings of the same rules
    ("ftp://hooks.example.com/", "scheme"),
    ("gopher://hooks.example.com/", "scheme"),
    ("https://user@example.com/", "userinfo"),
    ("https://:pw@example.com/", "userinfo"),
    ("https://hooks.example.com/#", "fragment"),
    ("https://LOCALHOST/", "host"),
    ("https://api.localhost/", "host"),
    ("https://printer.local/", "host"),
    ("https://router.home.arpa/", "host"),
    ("https://metadata.google.internal/", "host"),
    ("https://intranet/", "host"),
    ("https://127.1/", "host"),
    ("https://0177.0.0.1/", "host"),
    ("https://0x7f000001/", "host"),
    ("https://017700000001/", "host"),
    ("https://0/", "host"),
    ("https://127.0.0.1.:443/", "host"),
    ("https://0.0.0.0/", "address"),
    ("https://192.168.1.1/", "address"),
    ("https://172.16.0.1/", "address"),
    ("https://100.64.0.1/", "address"),
    ("https://198.18.0.1/", "address"),
    ("https://192.0.2.10/", "address"),
    ("https://224.0.0.1/", "address"),
    ("https://255.255.255.255/", "address"),
    ("https://[fd00::1]/", "address"),
    ("https://[fe80::1]/", "address"),
    ("https://[::]/", "address"),
    ("https://[::ffff:10.0.0.1]/", "address"),
    ("https://[::ffff:169.254.169.254]/", "address"),
    ("https://[::127.0.0.1]/", "address"),
    ("https://[2001:db8::1]/", "address"),
    ("https://[ff02::1]/", "address"),
]

# Refused as malformed (422 validation_error) before any policy rule.
MALFORMED: list[str] = [
    "",
    "hooks.example.com/agentpay",
    "https://",
    "https:///path",
    "https://hooks.example.com:99999/",
    "https://hooks .example.com/",
    "https://hooks.example.com/\u00e9",
    "https://b\u00fccher.example/",
    "https://hooks.example.com/" + "a" * 2040,
    "https://hooks.example.com/?t=whsec_abc",
    "https://hooks.example.com/agp_x",
    "https://hooks.example.com/GRT_x",
    "https://[::1/",
    "https://hooks.example.com/\nX-Injected: 1",
]

ALLOWED: list[tuple[str, str]] = [
    ("https://hooks.example.com/agentpay", "https://hooks.example.com/agentpay"),
    ("HTTPS://Hooks.Example.COM/AgentPay", "https://hooks.example.com/AgentPay"),
    ("https://hooks.example.com:443/x", "https://hooks.example.com/x"),
    ("https://hooks.example.com", "https://hooks.example.com/"),
    ("https://hooks.example.com:8443/x?a=1", "https://hooks.example.com:8443/x?a=1"),
    ("https://hooks.example.com/a%2Fb", "https://hooks.example.com/a%2Fb"),
    ("https://8.8.8.8/hook", "https://8.8.8.8/hook"),
    ("https://xn--bcher-kva.example/", "https://xn--bcher-kva.example/"),
]


@pytest.mark.parametrize(("url", "rule"), NOT_ALLOWED)
def test_w4_registration_refuses_with_the_rule(url: str, rule: str) -> None:
    verdict = registration_verdict(url)
    assert verdict.kind == "not_allowed", (url, verdict)
    assert verdict.url_rule == rule, (url, verdict)


@pytest.mark.parametrize("url", MALFORMED)
def test_w4_malformed_urls_are_validation_errors(url: str) -> None:
    """§21.9.2 is step 6's syntax half: absolute, strict RFC 3986, ASCII, length, no secret
    prefix. Each is ``validation_error``, not a policy refusal."""
    verdict = registration_verdict(url)
    assert verdict.kind == "validation_error", (url, verdict)


def test_w4_length_limit_is_2048_characters() -> None:
    base = "https://hooks.example.com/"
    assert registration_verdict(base + "a" * (2048 - len(base))).kind == "accepted"
    assert registration_verdict(base + "a" * (2049 - len(base))).kind == "validation_error"


def test_w4_non_ascii_is_a_validation_error_not_a_policy_refusal() -> None:
    assert registration_verdict("https://b\u00fccher.example/").kind == "validation_error"


@pytest.mark.parametrize(("url", "normalised"), ALLOWED)
def test_normalisation(url: str, normalised: str) -> None:
    verdict = registration_verdict(url)
    assert verdict.kind == "accepted", (url, verdict)
    assert verdict.normalised == normalised


def test_local_hosts_exempt_exact_names_only() -> None:
    hosts = frozenset({"webhook-receiver", "localhost"})
    assert registration_verdict("http://webhook-receiver:8080/x", hosts).kind == "accepted"
    assert registration_verdict("http://localhost:9/x", hosts).kind == "accepted"
    # Not exempt: a different name, a suffix match, userinfo or a fragment.
    assert registration_verdict("http://webhook-receiver2/x", hosts).kind == "not_allowed"
    assert registration_verdict("https://webhook-receiver2/x", hosts).url_rule == "host"
    assert registration_verdict("http://a.localhost/x", hosts).kind == "not_allowed"
    assert registration_verdict("http://u:p@localhost/x", hosts).url_rule == "userinfo"
    assert registration_verdict("http://localhost/x#f", hosts).url_rule == "fragment"
    # An IP literal is not made allowed by listing a name.
    assert registration_verdict("https://127.0.0.1/", hosts).url_rule == "address"


def test_the_refusal_never_echoes_the_url() -> None:
    """§21.9.3: "the URL is never echoed". The pure layer may carry it internally, but the
    rule value must be one of the five words."""
    verdict = registration_verdict("https://user:hunter2@example.com/")
    assert verdict.url_rule in {"scheme", "userinfo", "fragment", "host", "address"}


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1", "10.0.0.5", "172.31.255.255", "192.168.0.1", "100.64.0.1",
        "169.254.169.254", "224.0.0.1", "240.0.0.1", "192.0.2.1", "198.51.100.1",
        "0.0.0.0",  # noqa: S104 -- an address under test, never bound
        "203.0.113.1", "::1", "::", "fd12:3456::1", "fe80::1", "ff02::1", "2001:db8::1",
        "::ffff:127.0.0.1", "::ffff:10.0.0.5", "::ffff:169.254.169.254", "::127.0.0.1",
    ],
)  # fmt: skip
def test_w5_address_rule_refuses_non_global(address: str) -> None:
    assert address_allowed(address) is False


@pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_w5_address_rule_allows_global(address: str) -> None:
    assert address_allowed(address) is True
