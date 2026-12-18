"""Request-scoped API key. Never copied into token claims or error text."""

from __future__ import annotations

from contextvars import ContextVar

from fastmcp_apikey_oauth.errors import ApiKeyOAuthError

_api_key: ContextVar[str | None] = ContextVar("fastmcp_apikey_oauth_api_key", default=None)
_cores: list[object] = []


def bind_api_key(api_key: str | None) -> None:
    """Remember the upstream key for the rest of this request task."""

    _api_key.set(api_key)


def register_core(core: object) -> None:
    """Keep a core so ``get_api_key()`` can resolve a framework token if the context var is empty."""

    if core not in _cores:
        _cores.append(core)


def registered_cores() -> list[object]:
    return list(_cores)


def get_api_key() -> str:
    """Return the upstream API key for the current authenticated HTTP request.

    Raises :class:`ApiKeyOAuthError` on stdio, on an in-memory test client, and
    when the bearer token was rejected. The error does not contain the key.
    """

    current = _api_key.get()
    if current:
        return current
    bearer = _framework_bearer()
    if bearer:
        for core in _cores:
            resolved = getattr(core, "resolve_bearer_sync", None)
            if resolved is None:
                continue
            credential = resolved(bearer)
            if credential is not None:
                key = credential.api_key
                _api_key.set(key)
                return str(key)
    raise ApiKeyOAuthError("get_api_key() was called outside an authenticated HTTP request")


def _framework_bearer() -> str | None:
    """Bearer string the host SDK already verified, when it exposes one."""

    token = _fastmcp_token()
    if token is None:
        token = _mcp_token()
    if token is None:
        return None
    raw = getattr(token, "token", None)
    return raw if isinstance(raw, str) and raw else None


def _fastmcp_token() -> object | None:
    try:
        from fastmcp.server.dependencies import get_access_token
    except Exception:
        return None
    try:
        return get_access_token()
    except Exception:
        return None


def _mcp_token() -> object | None:
    try:
        from mcp.server.auth.middleware.auth_context import get_access_token
    except Exception:
        return None
    try:
        return get_access_token()
    except Exception:
        return None
