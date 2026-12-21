"""Request-scoped API key and tool permissions. Never copied into token claims or error text."""

from __future__ import annotations

from contextvars import ContextVar

from fastmcp_apikey_oauth.errors import ApiKeyOAuthError
from fastmcp_apikey_oauth.permissions import ToolPermissionPolicy

_api_key: ContextVar[str | None] = ContextVar("fastmcp_apikey_oauth_api_key", default=None)
_access_token: ContextVar[str | None] = ContextVar("fastmcp_apikey_oauth_access_token", default=None)
_tool_permissions: ContextVar[ToolPermissionPolicy | None] = ContextVar(
    "fastmcp_apikey_oauth_tool_permissions",
    default=None,
)
_permissions_bound: ContextVar[bool] = ContextVar("fastmcp_apikey_oauth_permissions_bound", default=False)
_cores: list[object] = []


def bind_api_key(api_key: str | None) -> None:
    """Remember the upstream key for the rest of this request task."""

    _api_key.set(api_key)


def bind_access_token(token: str | None) -> None:
    """Remember the bearer token for this request so ``/manage`` can be opened.

    The value stays in the request task. It is not written to a URL, a cookie,
    or a log line.
    """

    _access_token.set(token)


def current_access_token() -> str | None:
    """Bearer token for this request, from the binding or the host SDK."""

    bound = _access_token.get()
    if bound:
        return bound
    return _framework_bearer()


def bind_tool_permissions(policy: ToolPermissionPolicy | None) -> None:
    """Remember the saved tool permission policy for the rest of this request task."""

    _tool_permissions.set(policy)
    _permissions_bound.set(True)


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


def current_api_key() -> str:
    """Alias of :func:`get_api_key`."""

    return get_api_key()


async def create_current_manage_url() -> str:
    """Create a one-time ``/manage?txn=`` URL for the authenticated HTTP request.

    The URL does not contain the API key or the bearer token.
    """

    token = current_access_token()
    if not token:
        raise ApiKeyOAuthError("create_current_manage_url() was called outside an authenticated HTTP request")
    for core in _cores:
        creator = getattr(core, "create_manage_url", None)
        if not callable(creator):
            continue
        url = await creator(token)
        if isinstance(url, str) and url:
            return url
    raise ApiKeyOAuthError("The access token cannot open an update page")


def current_tool_permissions() -> ToolPermissionPolicy | None:
    """Return the saved tool permission policy for the current HTTP request.

    ``None`` means this token was issued without a permission policy, so every
    tool stays available. A saved policy denies tools the user left unchecked
    and any tool that was not known at save time.
    """

    if _permissions_bound.get():
        return _tool_permissions.get()
    bearer = _framework_bearer()
    if bearer:
        for core in _cores:
            resolved = getattr(core, "resolve_bearer_sync", None)
            if resolved is None:
                continue
            credential = resolved(bearer)
            if credential is not None:
                policy = getattr(credential, "tool_permissions", None)
                bind_tool_permissions(policy)
                if credential.api_key:
                    _api_key.set(credential.api_key)
                return policy
    return None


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
