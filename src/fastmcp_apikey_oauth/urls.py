"""Issuer and redirect rules shared by the core and both adapters.

The issuer string is copied into metadata and into the ``iss`` parameter
without adding or removing a trailing slash. Redirect URIs are matched exactly
by the host SDK; this module only decides which URIs may be registered.
"""

from __future__ import annotations

from urllib.parse import urlparse, urlunparse

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def validate_base_url(base_url: str) -> str:
    """Return ``base_url`` unchanged when it may be an authorization-server issuer.

    HTTPS is required off loopback. The string is not rewritten: a trailing
    slash the operator included is preserved, and one they omitted is not added.
    """

    if not isinstance(base_url, str) or not base_url:
        raise ValueError("base_url is required")
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("base_url must be an absolute http or https URL")
    if parsed.username or parsed.password:
        raise ValueError("base_url must not include userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url must not include a query string or fragment")
    if parsed.path not in {"", "/"}:
        raise ValueError("base_url must be a scheme, host, and port, with no path")
    host = parsed.hostname
    if parsed.scheme != "https" and host not in _LOOPBACK_HOSTS:
        raise ValueError("base_url must use https, or http on localhost, 127.0.0.1, or [::1]")
    return base_url


def default_resource_url(base_url: str) -> str:
    """MCP endpoint on ``base_url``. The issuer string itself is not changed."""

    return base_url.rstrip("/") + "/mcp"


def validate_resource_url(resource_url: str, base_url: str) -> str:
    """Require an absolute URL on the same origin as ``base_url``."""

    if not isinstance(resource_url, str) or not resource_url:
        raise ValueError("resource_url is required")
    parsed = urlparse(resource_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("resource_url must be an absolute http or https URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("resource_url must not include userinfo, a query, or a fragment")
    base = urlparse(base_url)
    if (parsed.scheme, parsed.hostname, parsed.port) != (base.scheme, base.hostname, base.port):
        raise ValueError("resource_url must be on the same origin as base_url")
    return resource_url


def redirect_is_allowed(redirect_uri: str) -> bool:
    """Loopback ``http`` or any ``https`` URL. Matching is exact and happens elsewhere."""

    if not isinstance(redirect_uri, str) or not redirect_uri or any(c.isspace() for c in redirect_uri):
        return False
    parsed = urlparse(redirect_uri)
    if parsed.username or parsed.password or not parsed.hostname:
        return False
    if parsed.fragment:
        return False
    host = parsed.hostname
    if parsed.scheme == "https":
        return True
    if parsed.scheme == "http" and host in _LOOPBACK_HOSTS:
        return True
    return False


def redirect_host(redirect_uri: str) -> str:
    """Hostname shown on the consent page. IPv6 is returned without brackets."""

    return urlparse(redirect_uri).hostname or ""


def is_loopback_host(host: str) -> bool:
    """True for the hosts the consent page warns about."""

    normalized = host.strip().lower().removeprefix("[").removesuffix("]")
    return normalized in _LOOPBACK_HOSTS or normalized.endswith(".localhost")


def resources_match(left: str | None, right: str | None) -> bool:
    """Audience check. One trailing slash does not make two resources different."""

    if left is None or right is None:
        return False
    return left.rstrip("/") == right.rstrip("/")


def with_query(url: str, params: list[tuple[str, str]]) -> str:
    """Append query pairs without duplicating a key that is already present."""

    parsed = urlparse(url)
    existing = parsed.query
    from urllib.parse import parse_qsl, urlencode

    pairs = parse_qsl(existing, keep_blank_values=True)
    present = {key for key, _ in pairs}
    for key, value in params:
        if key not in present:
            pairs.append((key, value))
            present.add(key)
    return urlunparse(parsed._replace(query=urlencode(pairs)))
