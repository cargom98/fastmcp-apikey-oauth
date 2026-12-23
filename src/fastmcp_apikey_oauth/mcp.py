"""Adapter for the official ``mcp`` SDK (2.x ``MCPServer`` and 1.x ``FastMCP``).

``mcp`` 2.3.0 and 1.30 both reject constructing a server with
``auth_server_provider`` and ``token_verifier`` together. Pass only
``auth_server_provider``. The SDK's ``ProviderTokenVerifier`` calls
``load_access_token``, which sets the context used by ``get_api_key()``.
``token_verifier()`` remains for a resource server that does not embed this
authorization server.

``mcp`` 1.x ``AuthSettings`` adds a trailing slash to a path-less issuer.
Call :func:`finalize_app` on the Starlette app so discovery documents use the
exact ``base_url`` string on both 1.x and 2.x.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import Any, Literal

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
    TokenVerifier,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from fastmcp_apikey_oauth.bindings import SdkState
from fastmcp_apikey_oauth.bindings import authorize as bind_authorize
from fastmcp_apikey_oauth.bindings import exchange_authorization_code as bind_exchange_code
from fastmcp_apikey_oauth.bindings import exchange_refresh_token as bind_exchange_refresh
from fastmcp_apikey_oauth.bindings import get_client as bind_get_client
from fastmcp_apikey_oauth.bindings import load_access_token as bind_load_access
from fastmcp_apikey_oauth.bindings import load_authorization_code as bind_load_code
from fastmcp_apikey_oauth.bindings import load_refresh_token as bind_load_refresh
from fastmcp_apikey_oauth.bindings import register_client as bind_register
from fastmcp_apikey_oauth.bindings import revoke_token as bind_revoke
from fastmcp_apikey_oauth.config import (
    FormOptions,
    RateLimit,
    RegistrationLimit,
    ValidateKey,
    parse_provider_args,
)
from fastmcp_apikey_oauth.core import OAuthCore
from fastmcp_apikey_oauth.discovery import (
    finalize_starlette_app,
    preserved_url,
    registration_options,
    revocation_options,
)
from fastmcp_apikey_oauth.errors import ApiKeyOAuthError
from fastmcp_apikey_oauth.http import connect_handlers, manage_handlers, wrap_oauth_rate_limits
from fastmcp_apikey_oauth.store import TokenStore


class ApiKeyOAuthProvider:
    """Embedded authorization server for ``MCPServer`` or ``mcp.server.fastmcp.FastMCP``."""

    def __init__(
        self,
        *,
        base_url: str,
        validate_key: ValidateKey,
        token_store: TokenStore | None = None,
        fernet_keys: Sequence[str] | None = None,
        keyring_id: str | None = None,
        resource_url: str | None = None,
        access_token_ttl: timedelta = timedelta(hours=1),
        refresh_token_ttl: timedelta = timedelta(days=30),
        auth_code_ttl: timedelta = timedelta(seconds=60),
        refresh_token_rotation: Literal["rotate", "reuse"] = "rotate",
        refresh_reuse_grace: timedelta = timedelta(seconds=30),
        accepted_scopes: frozenset[str] | None = None,
        form: FormOptions | None = None,
        rate_limit: RateLimit | None = None,
        allowed_redirects: Sequence[str] | None = None,
        allow_open_registration: bool = False,
        trusted_proxies: Sequence[str] | None = None,
        registration_limit: RegistrationLimit | None = None,
        list_tools: Any = None,
        mcp: Any = None,
        server: Any = None,
    ) -> None:
        config = parse_provider_args(
            base_url=base_url,
            validate_key=validate_key,
            token_store=token_store,
            fernet_keys=fernet_keys,
            keyring_id=keyring_id,
            resource_url=resource_url,
            access_token_ttl=access_token_ttl,
            refresh_token_ttl=refresh_token_ttl,
            auth_code_ttl=auth_code_ttl,
            refresh_token_rotation=refresh_token_rotation,
            refresh_reuse_grace=refresh_reuse_grace,
            accepted_scopes=accepted_scopes,
            form=form,
            rate_limit=rate_limit,
            allowed_redirects=allowed_redirects,
            allow_open_registration=allow_open_registration,
            trusted_proxies=trusted_proxies,
            registration_limit=registration_limit,
        )
        self.config = config
        self._state = SdkState(OAuthCore(config, list_tools=list_tools))
        source = mcp if mcp is not None else server
        if source is not None:
            from fastmcp_apikey_oauth.enforce import attach_tool_permissions

            attach_tool_permissions(source, self)

    async def create_manage_url(self, access_token: str | None = None) -> str:
        """Create a one-time ``/manage?txn=`` URL for an active access token."""

        from fastmcp_apikey_oauth.context import current_access_token

        token = access_token if access_token is not None else current_access_token()
        if not token:
            raise ApiKeyOAuthError("create_manage_url() needs an active access token")
        url = await self._state.core.create_manage_url(token)
        if not url:
            raise ApiKeyOAuthError("The access token cannot open an update page")
        return url

    def bind_tool_source(self, server: Any) -> None:
        """List tools from ``server`` on the two-step ``/connect`` page."""

        from fastmcp_apikey_oauth.enforce import list_server_tools

        self._state.core.set_list_tools(lambda: list_server_tools(server))

    def client_registration_options(self) -> ClientRegistrationOptions:
        """DCR on, with the accepted scopes. ``offline_access`` is in this list."""

        return registration_options(self.config.accepted_scopes)

    def auth_settings(self) -> AuthSettings:
        """Settings whose issuer string matches ``base_url`` on ``mcp`` 2.3+.

        On ``mcp`` 1.x the model may still add a trailing slash. :func:`finalize_app`
        rewrites the documents the client actually fetches.
        """

        return AuthSettings(
            issuer_url=preserved_url(self.config.base_url),
            resource_server_url=preserved_url(self.config.resource_url),
            client_registration_options=self.client_registration_options(),
            revocation_options=revocation_options(),
            validate_token_resource=True,
        )

    def token_verifier(self) -> TokenVerifier:
        """Verifier for a deployment that does not also pass ``auth_server_provider``."""

        return _CoreTokenVerifier(self)

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return await bind_get_client(self._state, client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        await bind_register(self._state, client_info)

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        return await bind_authorize(self._state, client, params)

    async def load_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: str,
    ) -> AuthorizationCode | None:
        return await bind_load_code(self._state, client, authorization_code)

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: AuthorizationCode,
    ) -> OAuthToken:
        return await bind_exchange_code(self._state, client, authorization_code)

    async def load_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: str,
    ) -> RefreshToken | None:
        return await bind_load_refresh(self._state, client, refresh_token)

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        return await bind_exchange_refresh(self._state, client, refresh_token, scopes)

    async def load_access_token(self, token: str) -> AccessToken | None:
        return await bind_load_access(self._state, token)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        await bind_revoke(self._state, token)

    async def exchange_identity_assertion(self, client: OAuthClientInformationFull, params: Any) -> OAuthToken:
        raise TokenError(
            error="unsupported_grant_type",
            error_description="The JWT bearer grant is not supported by this authorization server",
        )


class _CoreTokenVerifier:
    def __init__(self, provider: ApiKeyOAuthProvider) -> None:
        self._provider = provider

    async def verify_token(self, token: str) -> AccessToken | None:
        return await self._provider.load_access_token(token)


def attach_tool_permissions(
    mcp: Any,
    provider: ApiKeyOAuthProvider,
    *,
    register_manage_tool: bool = True,
) -> None:
    """Enable tool discovery on ``/connect`` and enforce saved tool permissions.

    Also registers ``update_api_key_and_permissions`` unless ``register_manage_tool``
    is false. That tool returns a one-time ``/manage`` URL and stays callable.
    """

    from fastmcp_apikey_oauth.enforce import attach_tool_permissions as attach

    attach(mcp, provider, register_manage_tool=register_manage_tool)


def add_manage_auth_tool(mcp: Any, provider: ApiKeyOAuthProvider) -> None:
    """Register the tool that returns a one-time ``/manage`` URL."""

    from fastmcp_apikey_oauth.enforce import add_manage_auth_tool as add_tool

    add_tool(mcp, provider)


def mount_key_form(mcp: Any, provider: ApiKeyOAuthProvider) -> None:
    """Register unauthenticated ``GET`` and ``POST`` ``/connect`` routes.

    CSRF, not the SDK's bearer check, protects the POST. The transaction id in
    the query string identifies the pending authorization. It is not the API key.
    """

    get_handler, post_handler = connect_handlers(provider._state.core)
    manage_get, manage_post = manage_handlers(provider._state.core)

    @mcp.custom_route("/connect", methods=["GET"])  # type: ignore[untyped-decorator]
    async def connect_get(request: Any) -> Any:
        return await get_handler(request)

    @mcp.custom_route("/connect", methods=["POST"])  # type: ignore[untyped-decorator]
    async def connect_post(request: Any) -> Any:
        return await post_handler(request)

    @mcp.custom_route("/manage", methods=["GET"])  # type: ignore[untyped-decorator]
    async def manage_get_route(request: Any) -> Any:
        return await manage_get(request)

    @mcp.custom_route("/manage", methods=["POST"])  # type: ignore[untyped-decorator]
    async def manage_post_route(request: Any) -> Any:
        return await manage_post(request)


def finalize_app(app: Any, provider: ApiKeyOAuthProvider) -> Any:
    """Make discovery documents use the exact issuer and omit ``offline_access``.

    Call this on the Starlette app returned by ``streamable_http_app()`` or
    ``sse_app()``. ``mcp`` 1.x normalizes a path-less issuer to a trailing slash
    inside ``AuthSettings``; this puts the operator's string back.
    """

    finalized = finalize_starlette_app(
        app,
        issuer=provider.config.base_url,
        resource=provider.config.resource_url,
        accepted_scopes=provider.config.accepted_scopes,
    )
    finalized.router.routes = wrap_oauth_rate_limits(list(finalized.router.routes), provider._state.core)
    return finalized
