"""Webhook URL syntax, normalisation and the SSRF rules (API_SPEC §21.9.2 to §21.9.4; ADR-187).

Three layers, all pure (no DNS, no socket):

- ``normalise_url`` — §21.9.2 syntax: absolute, 1 to 2,048 ASCII characters, RFC 3986 grammar,
  no secret prefix. Failure is ``InvalidWebhookUrl`` (``422 validation_error``). Scheme and host
  are lower-cased, a default or empty port removed, an empty path becomes ``/``;
  percent-encoding is kept as sent.
- ``check_url`` — §21.9.3 policy, run at registration and again by the sender before every
  attempt: ``scheme``, ``userinfo``, ``fragment``, ``host``, ``address``, in that order.
  Failure is ``WebhookUrlNotAllowed`` carrying the ``url_rule``; the URL is never in a message.
- ``is_allowed_address`` — the one ``address`` rule, shared by the IP-literal check here and
  the send-time check of every resolved address (``resolved_addresses_allowed``), so the two
  cannot drift apart.

``local_hosts`` is the parsed ``AGENTPAY_WEBHOOK_LOCAL_HOSTS`` (exact, lower-case names). A listed
host may use ``http`` and may resolve to private or loopback addresses; nothing else is relaxed.
Settings validation (refusing a non-empty list in ``hosted``) is not this module's job.

A host must be a DNS name (letters, digits and hyphens in labels of 1 to 63 characters, at most
253 characters, no empty label and so no trailing dot) or an IP literal. RFC 3986 also allows
``sub-delims`` and percent-encoding in a host; neither names a reachable receiver, and an
encoded host would hide a numeric form from the ``host`` rule, so both are syntax errors here.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from agentpay.domain.credential_marker import contains_plain_secret_prefix

MAX_URL_LENGTH: Final = 2_048

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_DEFAULT_PORTS: Final = {"https": 443, "http": 80}
_REFUSED_SUFFIXES: Final = (".localhost", ".local", ".internal", ".home.arpa")

# RFC 3986 §3: scheme ":" "//" authority path-abempty [ "?" query ] [ "#" fragment ].
_UNRESERVED = r"A-Za-z0-9\-._~"
_SUB_DELIMS = r"!$&'()*+,;="
_PCT = r"%[0-9A-Fa-f]{2}"
_PCHAR = rf"(?:[{_UNRESERVED}{_SUB_DELIMS}:@]|{_PCT})"
_URI = re.compile(
    rf"""
    (?P<scheme>[A-Za-z][A-Za-z0-9+\-.]*)
    ://
    (?:(?P<userinfo>(?:[{_UNRESERVED}{_SUB_DELIMS}:]|{_PCT})*)@)?
    (?P<host>\[[^\[\]/?#@]*\]|[^:/?#@\[\]]*)
    (?::(?P<port>[0-9]*))?
    (?P<path>(?:/{_PCHAR}*)*)
    (?:\?(?P<query>(?:{_PCHAR}|[/?])*))?
    (?:\#(?P<fragment>(?:{_PCHAR}|[/?])*))?
    """,
    re.VERBOSE | re.ASCII,
)
_HOST_CHARACTERS = re.compile(r"[a-z0-9.-]+", re.ASCII)
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*", re.ASCII)
_DECIMAL_OCTET = re.compile(r"0|[1-9][0-9]{0,2}", re.ASCII)
_IPV6_TEXT = re.compile(r"[0-9a-f:.]+", re.ASCII)
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_IPV4_COMPATIBLE = ipaddress.IPv6Network("::/96")


class InvalidWebhookUrl(ValueError):
    """The URL is not well-formed (§21.9.2, ``422 validation_error``)."""


class UrlRule(StrEnum):
    SCHEME = "scheme"
    USERINFO = "userinfo"
    FRAGMENT = "fragment"
    HOST = "host"
    ADDRESS = "address"


class WebhookUrlNotAllowed(ValueError):
    """The URL is well-formed but refused by the policy (``422 webhook_url_not_allowed``)."""

    def __init__(self, rule: UrlRule) -> None:
        super().__init__(f"webhook URL refused by the {rule.value} rule")
        self.rule = rule


@dataclass(frozen=True, slots=True)
class WebhookUrl:
    """A normalised URL and the parts the policy and the sender need. ``host`` is lower-case
    and keeps the brackets of an IPv6 literal; ``address`` is set for an IP-literal host.
    ``port`` is ``None`` only for a scheme with no default port and none given, which the
    ``scheme`` rule refuses."""

    url: str
    scheme: str
    host: str
    port: int | None
    has_userinfo: bool
    has_fragment: bool
    address: IPAddress | None

    @property
    def connect_host(self) -> str:
        """The host name to resolve, or the literal address, without IPv6 brackets."""
        return self.host[1:-1] if self.host.startswith("[") else self.host


def _canonical_ipv4(host: str) -> ipaddress.IPv4Address | None:
    labels = host.split(".")
    if len(labels) != 4 or not all(_DECIMAL_OCTET.fullmatch(label) for label in labels):
        return None
    if any(int(label) > 255 for label in labels):
        return None
    return ipaddress.IPv4Address(host)


def _looks_numeric(host: str) -> bool:
    """Digits, dots and hex in the inet_aton sense: every label a decimal, octal or ``0x``
    number, or the last label one (a resolver may read ``a.0x7f`` as an address; no real
    top-level domain is numeric)."""
    labels = host.split(".")
    return all(_NUMERIC_LABEL.fullmatch(label) for label in labels if label) or bool(
        _NUMERIC_LABEL.fullmatch(labels[-1])
    )


def _parse_host(raw_host: str) -> tuple[str, IPAddress | None]:
    """Lower-case the host and check its syntax. Returns the host and, for an IP literal,
    its address. A numeric-looking non-canonical host is returned without an address; the
    ``host`` rule refuses it."""
    host = raw_host.lower()
    if host.startswith("["):
        inner = host[1:-1]
        # IPvFuture ("[v1.x]") and zone IDs ("%25eth0") are not addresses a receiver has.
        if not inner or _IPV6_TEXT.fullmatch(inner) is None:
            raise InvalidWebhookUrl("an IP literal must be an IPv6 address")
        try:
            return host, ipaddress.IPv6Address(inner)
        except ValueError:
            raise InvalidWebhookUrl("an IP literal must be an IPv6 address") from None
    if not host:
        raise InvalidWebhookUrl("the URL has no host")
    if len(host) > 253:
        raise InvalidWebhookUrl("a host name has at most 253 characters")
    if _HOST_CHARACTERS.fullmatch(host) is None:
        raise InvalidWebhookUrl("a host must be a DNS name or an IP literal")
    ipv4 = _canonical_ipv4(host)
    if ipv4 is not None:
        return host, ipv4
    if _looks_numeric(host):
        return host, None
    if not all(_DNS_LABEL.fullmatch(label) for label in host.split(".")):
        raise InvalidWebhookUrl("a host must be a DNS name or an IP literal")
    return host, None


def normalise_url(text: str) -> WebhookUrl:
    """Parse and normalise (§21.9.2), or raise ``InvalidWebhookUrl``."""
    if not isinstance(text, str):
        raise InvalidWebhookUrl("a URL is text")
    if not 1 <= len(text) <= MAX_URL_LENGTH:
        raise InvalidWebhookUrl(f"a URL has 1 to {MAX_URL_LENGTH} characters")
    if not text.isascii():
        raise InvalidWebhookUrl("a URL is ASCII only (an internationalised host in xn-- form)")
    # The URL is ASCII, so the plain search applies the ADR-090 rule exactly. whsec_ is named
    # here as well as in the shared prefix set so the refusal holds whichever lands first.
    if contains_plain_secret_prefix(text) or "whsec_" in text.lower():
        raise InvalidWebhookUrl("a URL must not contain a secret prefix")
    match = _URI.fullmatch(text)
    if match is None:
        raise InvalidWebhookUrl("the URL is not an absolute RFC 3986 URL with a host")
    scheme = match["scheme"].lower()
    host, address = _parse_host(match["host"])
    port_text = match["port"]
    default_port = _DEFAULT_PORTS.get(scheme)
    port: int | None = default_port
    if port_text:
        port = int(port_text)
        if not 1 <= port <= 65_535:
            raise InvalidWebhookUrl("a port is from 1 to 65535")
    authority = host if port == default_port else f"{host}:{port}"
    userinfo = match["userinfo"]
    if userinfo is not None:
        authority = f"{userinfo}@{authority}"
    url = f"{scheme}://{authority}{match['path'] or '/'}"
    if match["query"] is not None:
        url += "?" + match["query"]
    if match["fragment"] is not None:
        url += "#" + match["fragment"]
    return WebhookUrl(
        url=url,
        scheme=scheme,
        host=host,
        port=port,
        has_userinfo=userinfo is not None,
        has_fragment=match["fragment"] is not None,
        address=address,
    )


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address.sixtofour is not None:
        return address.sixtofour
    if address.teredo is not None:
        return address.teredo[1]
    if address in _NAT64 or (address in _IPV4_COMPATIBLE and int(address) > 1):
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return None


def _globally_routable(address: IPAddress) -> bool:
    # is_global alone admits multicast (224.0.0.0/4 is not in Python's private list).
    if isinstance(address, ipaddress.IPv6Address) and address.is_site_local:
        return False
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_private
        and not address.is_reserved
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_unspecified
    )


def is_allowed_address(address: IPAddress) -> bool:
    """The ``address`` rule: globally routable, and so is any IPv4 address embedded in an IPv6
    form (mapped, compatible, 6to4, Teredo, NAT64)."""
    if not isinstance(address, ipaddress.IPv4Address | ipaddress.IPv6Address):
        raise TypeError("an address is an ipaddress.IPv4Address or IPv6Address")
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:
            return False
        embedded = _embedded_ipv4(address)
        if embedded is not None and not _globally_routable(embedded):
            return False
    return _globally_routable(address)


def _host_refused(host: str) -> bool:
    if host == "localhost" or host.endswith(_REFUSED_SUFFIXES):
        return True
    if "." not in host:
        return True
    return _canonical_ipv4(host) is None and _looks_numeric(host)


def check_url(text: str, local_hosts: frozenset[str]) -> WebhookUrl:
    """Normalise ``text`` and apply the §21.9.3 policy; return the normalised URL or raise
    ``InvalidWebhookUrl`` / ``WebhookUrlNotAllowed``. No network call."""
    if not isinstance(local_hosts, frozenset):
        raise TypeError("local_hosts is a frozenset of exact host names")
    target = normalise_url(text)
    listed = target.host in local_hosts
    if target.scheme != "https" and not (target.scheme == "http" and listed):
        raise WebhookUrlNotAllowed(UrlRule.SCHEME)
    if target.has_userinfo:
        raise WebhookUrlNotAllowed(UrlRule.USERINFO)
    if target.has_fragment:
        raise WebhookUrlNotAllowed(UrlRule.FRAGMENT)
    if listed:
        return target
    if target.address is None and _host_refused(target.host):
        raise WebhookUrlNotAllowed(UrlRule.HOST)
    if target.address is not None and not is_allowed_address(target.address):
        raise WebhookUrlNotAllowed(UrlRule.ADDRESS)
    return target


def parse_resolved_address(text: str) -> IPAddress | None:
    """A resolver's answer as an address, or ``None`` when it is not one (treated as refused)."""
    if not isinstance(text, str):
        return None
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def resolved_addresses_allowed(
    target: WebhookUrl, addresses: Iterable[str], local_hosts: frozenset[str]
) -> bool:
    """§21.9.4: the sender may connect only when there is at least one answer and **every**
    answer passes the ``address`` rule (a listed local host is exempt). An unparseable answer
    fails, so the sender refuses the attempt (``address_not_allowed``)."""
    if not isinstance(target, WebhookUrl) or not isinstance(local_hosts, frozenset):
        raise TypeError("resolved_addresses_allowed takes a WebhookUrl and a frozenset")
    parsed = [parse_resolved_address(text) for text in addresses]
    if not parsed or any(address is None for address in parsed):
        return False
    if target.host in local_hosts:
        return True
    return all(address is not None and is_allowed_address(address) for address in parsed)
