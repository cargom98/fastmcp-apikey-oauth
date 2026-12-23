"""Adapter for standalone FastMCP 4.x.

Pass the provider as ``FastMCP(..., auth=provider)``. ``/connect`` is included
in the provider's routes. Discovery documents are rewritten so the issuer is
the exact ``base_url`` string (FastMCP's ``AnyHttpUrl`` would otherwise add a
trailing slash) and so ``offline_access`` is not advertised.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import Any, Literal

from fastmcp.server.auth.auth import AccessToken as FastAccessToken
from fastmcp.server.auth.auth import OAuthProvider
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.routing import Route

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
from fastmcp_apikey_oauth.discovery import registration_options, revocation_options, rewrite_discovery_routes
from fastmcp_apikey_oauth.enforce import add_manage_auth_tool as _add_manage_auth_tool
from fastmcp_apikey_oauth.enforce import attach_tool_permissions as _attach_tool_permissions
from fastmcp_apikey_oauth.errors import ApiKeyOAuthError
from fastmcp_apikey_oauth.http import connect_handlers, manage_handlers, wrap_oauth_rate_limits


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

    _attach_tool_permissions(mcp, provider, register_manage_tool=register_manage_tool)


def add_manage_auth_tool(mcp: Any, provider: ApiKeyOAuthProvider) -> None:
    """Register the tool that returns a one-time ``/manage`` URL."""

    _add_manage_auth_tool(mcp, provider)


class ApiKeyOAuthProvider(OAuthProvider):
    """``OAuthProvider`` that collects an API key on ``/connect``."""

    def __init__(
        self,
        *,
        base_url: str,
        validate_key: ValidateKey,
        token_store: Any = None,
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
        super().__init__(
            base_url=config.base_url,
            issuer_url=config.base_url,
            client_registration_options=registration_options(config.accepted_scopes),
            revocation_options=revocation_options(),
            required_scopes=[],
        )

    def bind_tool_source(self, server: Any) -> None:
        """List tools from ``server`` on the two-step ``/connect`` page."""

        from fastmcp_apikey_oauth.enforce import list_server_tools

        self._state.core.set_list_tools(lambda: list_server_tools(server))

    @property
    def scopes_supported(self) -> list[str]:
        """Protected-resource scopes. ``offline_access`` is accepted and not listed."""

        return self.config.advertised_scopes

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        routes = rewrite_discovery_routes(
            list(super().get_routes(mcp_path)),
            issuer=self.config.base_url,
            resource=self.config.resource_url,
            accepted_scopes=self.config.accepted_scopes,
        )
        get_handler, post_handler = connect_handlers(self._state.core)
        manage_get, manage_post = manage_handlers(self._state.core)
        routes.append(Route("/connect", endpoint=get_handler, methods=["GET"]))
        routes.append(Route("/connect", endpoint=post_handler, methods=["POST"]))
        routes.append(Route("/manage", endpoint=manage_get, methods=["GET"]))
        routes.append(Route("/manage", endpoint=manage_post, methods=["POST"]))
        return wrap_oauth_rate_limits(routes, self._state.core)  # type: ignore[return-value]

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

    async def load_access_token(self, token: str) -> FastAccessToken | None:
        loaded = await bind_load_access(self._state, token)
        if loaded is None:
            return None
        return FastAccessToken(
            token=loaded.token,
            client_id=loaded.client_id,
            scopes=list(loaded.scopes),
            expires_at=loaded.expires_at,
            resource=loaded.resource,
            claims={},
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        await bind_revoke(self._state, token)

    async def exchange_identity_assertion(self, client: OAuthClientInformationFull, params: Any) -> OAuthToken:
        raise TokenError(
            error="unsupported_grant_type",
            error_description="The JWT bearer grant is not supported by this authorization server",
        )
