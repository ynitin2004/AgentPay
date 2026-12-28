"""Webhook URL syntax, normalisation and SSRF rules (API_SPEC §21.9.2 to §21.9.4; ADR-187; W4, W5).

Every W4 URL is refused with the ``url_rule`` the spec names; over-long and non-ASCII URLs are
syntax errors. The ``address`` rule is one function used for IP literals at registration and for
every resolved address at send time.
"""

from __future__ import annotations

import ipaddress

import pytest

from agentpay.events.webhook_targets import (
    MAX_URL_LENGTH,
    InvalidWebhookUrl,
    UrlRule,
    WebhookUrl,
    WebhookUrlNotAllowed,
    check_url,
    is_allowed_address,
    normalise_url,
    parse_resolved_address,
    resolved_addresses_allowed,
)

NONE: frozenset[str] = frozenset()
DEMO = frozenset({"webhook-receiver", "localhost"})


def refused_rule(url: str, local_hosts: frozenset[str] = NONE) -> UrlRule:
    with pytest.raises(WebhookUrlNotAllowed) as caught:
        check_url(url, local_hosts)
    assert url not in str(caught.value)
    return caught.value.rule


# ---- W4: the published list ----


@pytest.mark.parametrize(
    ("url", "rule"),
    [
        ("http://hooks.example.com/agentpay", UrlRule.SCHEME),
        ("https://127.0.0.1/", UrlRule.ADDRESS),
        ("https://[::1]/", UrlRule.ADDRESS),
        ("https://[::ffff:127.0.0.1]/", UrlRule.ADDRESS),
        ("https://169.254.169.254/", UrlRule.ADDRESS),
        ("https://10.0.0.1/", UrlRule.ADDRESS),
        ("https://2130706433/", UrlRule.HOST),
        ("https://0x7f.1/", UrlRule.HOST),
        ("https://localhost/", UrlRule.HOST),
        ("https://a.internal/", UrlRule.HOST),
        ("https://user:pw@example.com/", UrlRule.USERINFO),
        ("https://example.com/hook#frag", UrlRule.FRAGMENT),
    ],
)
def test_w4_published_cases(url: str, rule: UrlRule) -> None:
    assert refused_rule(url) is rule


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/" + "a" * (MAX_URL_LENGTH - len("https://example.com/") + 1),
        "https://exämple.com/",
        "https://example.com/caf\u00e9",
        "",
    ],
)
def test_w4_over_long_and_non_ascii_are_syntax_errors(url: str) -> None:
    with pytest.raises(InvalidWebhookUrl):
        check_url(url, NONE)


def test_exactly_the_maximum_length_is_accepted() -> None:
    url = "https://example.com/" + "a" * (MAX_URL_LENGTH - len("https://example.com/"))
    assert len(url) == MAX_URL_LENGTH
    assert check_url(url, NONE).url == url


# ---- scheme ----


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/",
        "file://example.com/x",
        "ws://example.com/",
        "gopher://a.b:70/",
        "unknown://example.com/",
        "javascript://example.com/",
    ],
)
def test_other_schemes_are_refused(url: str) -> None:
    assert refused_rule(url) is UrlRule.SCHEME


def test_http_only_for_a_listed_host() -> None:
    assert check_url("http://webhook-receiver:8097/webhooks", DEMO).url == (
        "http://webhook-receiver:8097/webhooks"
    )
    assert refused_rule("http://webhook-receiver:8097/webhooks") is UrlRule.SCHEME
    assert refused_rule("http://other.example.com/", DEMO) is UrlRule.SCHEME


def test_a_listed_host_still_obeys_userinfo_and_fragment() -> None:
    assert refused_rule("http://u@webhook-receiver/", DEMO) is UrlRule.USERINFO
    assert refused_rule("http://webhook-receiver/#x", DEMO) is UrlRule.FRAGMENT


def test_listing_is_exact() -> None:
    assert refused_rule("https://webhook-receiver.evil.com.localhost/", DEMO) is UrlRule.HOST
    assert refused_rule("https://sub.localhost/", DEMO) is UrlRule.HOST


# ---- userinfo, fragment ----


@pytest.mark.parametrize(
    "url", ["https://user@example.com/", "https://:pw@example.com/", "https://@example.com/"]
)
def test_any_userinfo_is_refused(url: str) -> None:
    assert refused_rule(url) is UrlRule.USERINFO


def test_an_empty_fragment_is_refused() -> None:
    assert refused_rule("https://example.com/#") is UrlRule.FRAGMENT


# ---- host ----


@pytest.mark.parametrize(
    "url",
    [
        "https://LOCALHOST/",
        "https://api.localhost/",
        "https://printer.local/",
        "https://db.internal/",
        "https://router.home.arpa/",
        "https://intranet/",
        "https://127.1/",
        "https://0177.0.0.1/",
        "https://0x7f000001/",
        "https://0x7f.0.0.1/",
        "https://127.0.0.01/",
        "https://017700000001/",
        "https://1.2.3.4.5/",
        "https://256.1.1.1/",
        "https://example.0x7f/",
        "https://example.123/",
        "https://0x/",
    ],
)
def test_host_rule(url: str) -> None:
    assert refused_rule(url) is UrlRule.HOST


@pytest.mark.parametrize(
    "url",
    [
        "https://exa$mple.com/",
        "https://exa%6dple.com/",
        "https://%31%32%37.0.0.1/",
        "https://-example.com/",
        "https://example-.com/",
        "https://example.com./",
        "https://example..com/",
        "https://exa_mple.com/",
        "https://" + "a" * 64 + ".com/",
        "https://[v1.fe]/",
        "https://[fe80::1%25eth0]/",
        "https://[::1/",
        "https://[127.0.0.1]/",
        "https://example.com:0/",
        "https://example.com:65536/",
        "https://example.com:x/",
        "https:///path",
        "https:example.com",
        "//example.com/",
        "example.com",
        "https://example.com/a b",
        "https://example.com/<x>",
        "https://example.com\\@127.0.0.1/",
        "https://example.com/%zz",
        "https://u:p@ss@example.com/",
        "https://example.com/?a=1#b#c",
    ],
)
def test_syntax_errors(url: str) -> None:
    with pytest.raises(InvalidWebhookUrl):
        check_url(url, NONE)


@pytest.mark.parametrize(
    "url",
    [
        "https://hooks.example.com/agp_x",
        "https://hooks.example.com/?t=GRT_x",
        "https://whsec_abc.example.com/",
        "https://hooks.example.com/WhSeC_1",
    ],
)
def test_secret_prefixes_are_syntax_errors(url: str) -> None:
    with pytest.raises(InvalidWebhookUrl, match="secret prefix"):
        check_url(url, NONE)


# ---- address ----


@pytest.mark.parametrize(
    "host",
    [
        "0.0.0.0",  # noqa: S104 - an address under test, nothing binds
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "192.0.2.10",
        "198.51.100.1",
        "203.0.113.5",
        "198.18.0.1",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "[::]",
        "[::1]",
        "[fe80::1]",
        "[fc00::1]",
        "[fd12:3456::1]",
        "[fec0::1]",
        "[ff02::1]",
        "[2001:db8::1]",
        "[::ffff:10.0.0.1]",
        "[::ffff:169.254.169.254]",
        "[::ffff:7f00:1]",
        "[::127.0.0.1]",
        "[::7f00:1]",
        "[::a00:1]",
        "[2002:7f00:1::1]",
        "[2002:a00:1::1]",
        "[64:ff9b::7f00:1]",
        "[64:ff9b::a9fe:a9fe]",
        "[2001:0:4136:e378:8000:63bf:80ff:fffe]",
        "[::ffff:224.0.0.1]",
    ],
)
def test_address_rule(host: str) -> None:
    assert refused_rule(f"https://{host}/") is UrlRule.ADDRESS


@pytest.mark.parametrize(
    "url",
    [
        "https://8.8.8.8/",
        "https://[2606:4700:4700::1111]/",
        "https://[2001:4860:4860::8888]/hook",
        "https://hooks.example.com/agentpay",
        "https://xn--bcher-kva.example/",
        "https://a.b.c.example.co.uk:8443/x/y?z=1&w=%20",
        "https://1password.com/",
        "https://123.example.com/",
        "https://cafe.be/",
    ],
)
def test_allowed(url: str) -> None:
    assert check_url(url, NONE).url == url


def test_a_listed_literal_host_is_exempt_from_the_address_rule() -> None:
    target = check_url("http://127.0.0.1:8097/webhooks", frozenset({"127.0.0.1"}))
    assert target.address == ipaddress.ip_address("127.0.0.1")
    assert refused_rule("http://localhost:8097/", frozenset()) is UrlRule.SCHEME
    assert check_url("http://localhost:8097/", DEMO).host == "localhost"


# ---- normalisation (§21.9.2) ----


@pytest.mark.parametrize(
    ("url", "normalised"),
    [
        ("HTTPS://Hooks.Example.COM", "https://hooks.example.com/"),
        ("https://hooks.example.com:443/a", "https://hooks.example.com/a"),
        ("https://hooks.example.com:0443/a", "https://hooks.example.com/a"),
        ("https://hooks.example.com:/a", "https://hooks.example.com/a"),
        ("https://hooks.example.com:8443", "https://hooks.example.com:8443/"),
        ("https://hooks.example.com?x=1", "https://hooks.example.com/?x=1"),
        ("https://hooks.example.com/A%2fB?Q=%7E", "https://hooks.example.com/A%2fB?Q=%7E"),
        ("https://hooks.example.com/?", "https://hooks.example.com/?"),
        ("https://[2606:4700:4700::1111]:443/", "https://[2606:4700:4700::1111]/"),
        ("https://[2606:4700:4700::ABCD]/", "https://[2606:4700:4700::abcd]/"),
    ],
)
def test_normalisation(url: str, normalised: str) -> None:
    assert check_url(url, NONE).url == normalised
    assert check_url(normalised, NONE).url == normalised


def test_http_default_port_is_removed_for_a_listed_host() -> None:
    assert check_url("HTTP://Webhook-Receiver:80/x", DEMO).url == "http://webhook-receiver/x"


def test_normalise_url_returns_the_parts() -> None:
    target = normalise_url("https://[2606:4700:4700::1111]:8443/x")
    assert target.host == "[2606:4700:4700::1111]"
    assert target.connect_host == "2606:4700:4700::1111"
    assert target.port == 8443
    assert target.scheme == "https"
    assert target.address == ipaddress.ip_address("2606:4700:4700::1111")
    named = normalise_url("https://hooks.example.com/")
    assert (named.connect_host, named.port, named.address) == ("hooks.example.com", 443, None)


def test_local_hosts_must_be_a_frozenset() -> None:
    with pytest.raises(TypeError):
        check_url("https://example.com/", {"x"})  # type: ignore[arg-type]


# ---- send time (W5): every resolved address must pass ----


def target(url: str = "https://hooks.example.com/", hosts: frozenset[str] = NONE) -> WebhookUrl:
    return check_url(url, hosts)


@pytest.mark.parametrize(
    "answers",
    [
        ["127.0.0.1"],
        ["10.0.0.5"],
        ["93.184.216.34", "10.0.0.5"],
        ["10.0.0.5", "93.184.216.34"],
        ["::1"],
        ["2606:4700:4700::1111", "fe80::1"],
        ["fe80::1%eth0"],
        ["::ffff:127.0.0.1"],
        ["169.254.169.254"],
        [],
        ["not-an-address"],
        ["93.184.216.34", "garbage"],
    ],
)
def test_w5_any_refused_answer_refuses_the_attempt(answers: list[str]) -> None:
    assert not resolved_addresses_allowed(target(), answers, NONE)


@pytest.mark.parametrize(
    "answers", [["93.184.216.34"], ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]]
)
def test_w5_all_global_answers_are_allowed(answers: list[str]) -> None:
    assert resolved_addresses_allowed(target(), answers, NONE)


def test_w5_a_listed_host_may_resolve_to_private_addresses() -> None:
    listed = target("http://webhook-receiver:8097/webhooks", DEMO)
    assert resolved_addresses_allowed(listed, ["172.18.0.5"], DEMO)
    assert resolved_addresses_allowed(listed, ["127.0.0.1"], DEMO)
    assert not resolved_addresses_allowed(listed, [], DEMO)
    assert not resolved_addresses_allowed(listed, ["garbage"], DEMO)
    # Removed from the list after registration: the send-time check refuses it.
    assert not resolved_addresses_allowed(listed, ["172.18.0.5"], NONE)


def test_send_time_reuses_the_registration_address_rule() -> None:
    for text in ["127.0.0.1", "8.8.8.8", "::ffff:10.0.0.1", "224.0.0.1", "2001:db8::1"]:
        address = parse_resolved_address(text)
        assert address is not None
        literal = f"[{text}]" if ":" in text else text
        try:
            check_url(f"https://{literal}/", NONE)
            registration_allows = True
        except WebhookUrlNotAllowed:
            registration_allows = False
        assert registration_allows is is_allowed_address(address)
        assert resolved_addresses_allowed(target(), [text], NONE) is is_allowed_address(address)


def test_is_allowed_address_takes_addresses_only() -> None:
    with pytest.raises(TypeError):
        is_allowed_address("8.8.8.8")  # type: ignore[arg-type]
