"""Map the shared core onto the official SDK's provider methods.

Both adapters call these functions. They do not duplicate CSRF, PKCE storage,
redirect policy, or token wrapping.
"""

from __future__ import annotations

import inspect
from typing import Any

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl

from fastmcp_apikey_oauth.context import bind_access_token, bind_api_key, bind_tool_permissions
from fastmcp_apikey_oauth.core import IssuedTokens, OAuthCore
from fastmcp_apikey_oauth.errors import CoreError
from fastmcp_apikey_oauth.urls import redirect_is_allowed


class SdkState:
    """Clients and core held by either adapter."""

    def __init__(self, core: OAuthCore) -> None:
        self.core = core
        self.clients: dict[str, OAuthClientInformationFull] = {}


async def get_client(state: SdkState, client_id: str) -> OAuthClientInformationFull | None:
    cached = state.clients.get(client_id)
    if cached is not None:
        return cached
    getter = getattr(state.core.store, "get_registered_client", None)
    if not callable(getter):
        return None
    raw = await getter(client_id)
    if not isinstance(raw, str) or not raw:
        return None
    client = OAuthClientInformationFull.model_validate_json(raw)
    state.clients[client_id] = client
    return client


async def register_client(state: SdkState, client_info: OAuthClientInformationFull) -> None:
    redirects = [str(uri) for uri in client_info.redirect_uris or []]
    if not redirects:
        raise RegistrationError("invalid_redirect_uri", "at least one redirect URI is required")
    for uri in redirects:
        if not redirect_is_allowed(uri, state.core.config.allowed_redirects):
            raise RegistrationError(
                "invalid_redirect_uri",
                "redirect URI must be loopback http or https",
            )
    if client_info.scope:
        requested = set(client_info.scope.split())
        unknown = requested - state.core.config.accepted_scopes
        if unknown:
            raise RegistrationError("invalid_client_metadata", "requested scopes are not accepted")
    if client_info.token_endpoint_auth_method == "none":
        client_info.client_secret = None
        client_info.client_secret_expires_at = None
    state.clients[client_info.client_id] = client_info
    putter = getattr(state.core.store, "put_registered_client", None)
    if callable(putter):
        await putter(client_info.client_id, client_info.model_dump_json())


async def authorize(state: SdkState, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
    try:
        return await state.core.begin_authorization(
            client_id=client.client_id,
            client_name=client.client_name,
            redirect_uri=str(params.redirect_uri),
            registered_redirects=[str(uri) for uri in client.redirect_uris or []],
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            state=params.state,
            code_challenge=params.code_challenge,
            code_challenge_method="S256",
            resource=params.resource,
            scopes=list(params.scopes or []),
        )
    except CoreError as exc:
        raise _authorize_error(exc) from None


async def load_authorization_code(
    state: SdkState,
    client: OAuthClientInformationFull,
    authorization_code: str,
) -> AuthorizationCode | None:
    record = await state.core.peek_authorization_code(authorization_code, client.client_id)
    if record is None:
        return None
    return AuthorizationCode(
        code=record.code,
        scopes=list(record.scopes),
        expires_at=record.expires_at.timestamp(),
        client_id=record.client_id,
        code_challenge=record.code_challenge,
        redirect_uri=AnyUrl(record.redirect_uri),
        redirect_uri_provided_explicitly=record.redirect_uri_provided_explicitly,
        resource=record.resource,
    )


async def exchange_authorization_code(
    state: SdkState,
    client: OAuthClientInformationFull,
    authorization_code: AuthorizationCode,
) -> OAuthToken:
    try:
        issued = await state.core.exchange_code(
            code=authorization_code.code,
            client_id=client.client_id,
            code_verifier=await _sdk_code_verifier(),
        )
    except CoreError as exc:
        raise _token_error(exc) from None
    return _oauth_token(issued)


async def load_refresh_token(
    state: SdkState,
    client: OAuthClientInformationFull,
    refresh_token: str,
) -> RefreshToken | None:
    view = await state.core.peek_refresh(refresh_token, client.client_id)
    if view is None:
        return None
    return RefreshToken(
        token=view.token,
        client_id=view.client_id,
        scopes=list(view.scopes),
        expires_at=view.expires_at,
        resource=view.resource,
    )


async def exchange_refresh_token(
    state: SdkState,
    client: OAuthClientInformationFull,
    refresh_token: RefreshToken,
    scopes: list[str],
) -> OAuthToken:
    try:
        issued = await state.core.exchange_refresh(
            refresh_token=refresh_token.token,
            client_id=client.client_id,
            scopes=scopes,
        )
    except CoreError as exc:
        raise _token_error(exc) from None
    return _oauth_token(issued)


async def load_access_token(state: SdkState, token: str) -> AccessToken | None:
    resolved = await state.core.resolve_bearer(token)
    if resolved is None:
        bind_api_key(None)
        bind_tool_permissions(None)
        bind_access_token(None)
        return None
    bind_api_key(resolved.api_key)
    bind_tool_permissions(resolved.tool_permissions)
    bind_access_token(token)
    return AccessToken(
        token=token,
        client_id=resolved.client_id,
        scopes=list(resolved.scopes),
        expires_at=resolved.expires_at,
        resource=resolved.resource,
        claims=None,
    )


async def revoke_token(state: SdkState, token: Any) -> None:
    raw = getattr(token, "token", None)
    if isinstance(raw, str) and raw:
        await state.core.revoke(raw)


async def _sdk_code_verifier() -> str:
    """Return the token request's PKCE verifier.

    ``mcp`` 2.x, ``mcp`` 1.x, and FastMCP 4.x verify S256 in ``TokenHandler``
    and then call ``exchange_authorization_code`` without the verifier. The
    core still requires it, so this reads the verifier from that handler's
    request. A missing verifier fails closed.
    """

    frame = inspect.currentframe()
    try:
        while frame is not None:
            token_request = frame.f_locals.get("token_request")
            verifier = getattr(token_request, "code_verifier", None)
            if isinstance(verifier, str) and verifier:
                return verifier
            request = frame.f_locals.get("request")
            form_reader = getattr(request, "form", None)
            if callable(form_reader):
                try:
                    form = await form_reader()
                except Exception:
                    form = None
                if form is not None:
                    value = form.get("code_verifier")
                    if isinstance(value, str) and value:
                        return value
            frame = frame.f_back
    finally:
        del frame
    return ""


def _oauth_token(issued: IssuedTokens) -> OAuthToken:
    return OAuthToken(
        access_token=issued.access_token,
        token_type="Bearer",
        expires_in=issued.expires_in,
        refresh_token=issued.refresh_token,
        scope=issued.scope,
    )


def _authorize_error(exc: CoreError) -> AuthorizeError:
    code = (
        exc.code
        if exc.code
        in {
            "invalid_request",
            "unauthorized_client",
            "access_denied",
            "unsupported_response_type",
            "invalid_scope",
            "server_error",
            "temporarily_unavailable",
            "invalid_target",
        }
        else "invalid_request"
    )
    return AuthorizeError(error=code, error_description=exc.description)  # type: ignore[arg-type]


def _token_error(exc: CoreError) -> TokenError:
    code = (
        exc.code
        if exc.code
        in {
            "invalid_request",
            "invalid_client",
            "invalid_grant",
            "unauthorized_client",
            "unsupported_grant_type",
            "invalid_scope",
            "invalid_target",
        }
        else "invalid_grant"
    )
    return TokenError(error=code, error_description=exc.description)  # type: ignore[arg-type]
