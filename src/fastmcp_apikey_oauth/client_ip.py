"""Resolve the client IP used for rate limits.

``X-Forwarded-For`` is ignored unless the immediate peer is in
``trusted_proxies``. An arbitrary client cannot pick its own rate-limit key
by sending that header.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from starlette.requests import Request

TrustedProxy = ipaddress.IPv4Address | ipaddress.IPv6Address | ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_trusted_proxies(values: Sequence[str] | None) -> tuple[TrustedProxy, ...]:
    """Parse IP addresses or CIDR networks. ``None`` means trust no proxy."""

    if values is None:
        return ()
    parsed: list[TrustedProxy] = []
    for raw in values:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("trusted_proxies entries must be IP addresses or CIDR networks")
        text = raw.strip()
        try:
            if "/" in text:
                parsed.append(ipaddress.ip_network(text, strict=False))
            else:
                parsed.append(ipaddress.ip_address(text))
        except ValueError as exc:
            raise ValueError("trusted_proxies entries must be IP addresses or CIDR networks") from exc
    return tuple(parsed)


def peer_is_trusted(peer: str, trusted: Sequence[TrustedProxy]) -> bool:
    address = _parse_ip(peer)
    if address is None:
        return False
    for item in trusted:
        if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            if address in item:
                return True
        elif address == item:
            return True
    return False


def resolve_client_ip(request: Request, trusted_proxies: Sequence[TrustedProxy] = ()) -> str:
    """Return the address the limiter should key on."""

    peer = "unknown"
    if request.client is not None and request.client.host:
        peer = request.client.host
    if not trusted_proxies or not peer_is_trusted(peer, trusted_proxies):
        return peer
    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded:
        return peer
    hops = [part.strip() for part in forwarded.split(",") if part.strip()]
    for hop in reversed(hops):
        candidate = _strip_hop(hop)
        if candidate and not peer_is_trusted(candidate, trusted_proxies):
            return candidate
    if hops:
        stripped = _strip_hop(hops[0])
        if stripped:
            return stripped
    return peer


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _strip_hop(value: str) -> str | None:
    text = value.strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        text = text.rsplit(":", 1)[0]
    parsed = _parse_ip(text)
    return None if parsed is None else str(parsed)
