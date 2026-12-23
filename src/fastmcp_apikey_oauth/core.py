"""Security-sensitive OAuth transitions. Adapters translate host SDK calls into these."""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import hmac
import inspect
import secrets
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlencode

from fastmcp_apikey_oauth.config import ApiKeyOAuthConfig
from fastmcp_apikey_oauth.context import register_core
from fastmcp_apikey_oauth.crypto import FernetSecretBox
from fastmcp_apikey_oauth.errors import CoreError, InvalidApiKey
from fastmcp_apikey_oauth.form import (
    KEY_REJECTED,
    MANAGE_EXPIRED,
    RATE_LIMITED,
    SIGN_IN_EXPIRED,
    TOOLS_UNAVAILABLE,
    UPDATE_KEY_REQUIRED,
    UPDATE_PERMISSIONS_INSTRUCTIONS,
    connect_page,
    error_payload,
    manage_key_page,
    permissions_page,
    permissions_payload,
    updated_page,
)
from fastmcp_apikey_oauth.permissions import (
    ToolPermissionPolicy,
    display_policy,
    enabled_names_from_form,
    normalize_tools,
    policy_from_selection,
    tools_from_payload,
    tools_to_payload,
)
from fastmcp_apikey_oauth.ratelimit import limiter_for
from fastmcp_apikey_oauth.redact import install_redacting_filter, logger, register_secret
from fastmcp_apikey_oauth.store import (
    AccessTokenRecord,
    AuthorizationCodeRecord,
    GrantCredentialUpdate,
    MemoryStore,
    PendingAuthorization,
    PendingManage,
    RefreshTokenRecord,
    TokenStore,
)
from fastmcp_apikey_oauth.urls import redirect_host, redirect_is_allowed, resources_match, with_query

ListTools = Callable[[], Awaitable[Sequence[object]] | Sequence[object]]

_PAYLOAD_VERSION = 1
_reuse_warned = False


@dataclass(frozen=True)
class ResolvedCredential:
    """In-memory view of a bearer token. Not stored on ``AccessToken.claims``."""

    api_key: str
    client_id: str
    resource: str
    scopes: tuple[str, ...]
    expires_at: int
    tool_permissions: ToolPermissionPolicy | None = None


@dataclass(frozen=True)
class IssuedTokens:
    """Access and refresh tokens just minted. ``expires_in`` is the access-token lifetime."""

    access_token: str
    refresh_token: str
    expires_in: int
    scope: str | None
    access_expires_at: int
    refresh_expires_at: int
    client_id: str
    resource: str
    scopes: tuple[str, ...]


@dataclass(frozen=True)
class RefreshView:
    """What ``load_refresh_token`` needs. The raw token is not logged."""

    token: str
    client_id: str
    scopes: tuple[str, ...]
    expires_at: int
    resource: str


@dataclass(frozen=True)
class _Grace:
    until: float
    issued: IssuedTokens
    client_id: str
    scopes: tuple[str, ...]
    expires_at: int
    resource: str


@dataclass(frozen=True)
class RenderedConnect:
    html: str
    csrf_token: str
    nonce: str | None = None


@dataclass(frozen=True)
class SubmitResult:
    kind: Literal["redirect", "form", "message", "json"]
    status_code: int
    html: str | None = None
    redirect_url: str | None = None
    csrf_token: str | None = None
    retry_after: int | None = None
    nonce: str | None = None
    payload: dict[str, Any] | None = None


class OAuthCore:
    """Codes, CSRF, PKCE material, and token wrapping."""

    def __init__(self, config: ApiKeyOAuthConfig, *, list_tools: ListTools | None = None) -> None:
        install_redacting_filter()
        self.config = config
        self.list_tools = list_tools
        for key in config.fernet_keys:
            register_secret(key)
        self.box = FernetSecretBox(config.fernet_keys)
        self.store: TokenStore = config.token_store if config.token_store is not None else MemoryStore()
        self.clock: Callable[[], float] = time.time
        self._grace: dict[bytes, _Grace] = {}
        self._siblings: dict[str, str] = {}
        self._limiter = limiter_for(self.store)
        self._lock = asyncio.Lock()
        register_core(self)
        if config.refresh_token_rotation == "reuse":
            _warn_reuse_once()

    @property
    def tool_discovery_enabled(self) -> bool:
        return self.list_tools is not None

    def set_list_tools(self, list_tools: ListTools | None) -> None:
        """Enable two-step ``/connect`` by providing a tool listing callable."""

        self.list_tools = list_tools

    async def begin_authorization(
        self,
        *,
        client_id: str,
        client_name: str | None,
        redirect_uri: str,
        registered_redirects: Sequence[str],
        redirect_uri_provided_explicitly: bool,
        state: str | None,
        code_challenge: str,
        code_challenge_method: str,
        resource: str | None,
        scopes: Sequence[str],
    ) -> str:
        """Persist the pending request and return the ``/connect?txn=`` URL."""

        if code_challenge_method != "S256" or not code_challenge:
            raise CoreError("invalid_request", "PKCE S256 is required")
        if resource is None or not resources_match(resource, self.config.resource_url):
            raise CoreError("invalid_target", "resource does not match this server")
        unknown = [scope for scope in scopes if scope not in self.config.accepted_scopes]
        if unknown:
            raise CoreError("invalid_scope", "unknown scope")
        if redirect_uri not in set(registered_redirects) or not redirect_is_allowed(
            redirect_uri,
            self.config.allowed_redirects,
        ):
            raise CoreError("invalid_request", "redirect_uri is not registered")
        now = self._now_dt()
        txn_id = secrets.token_urlsafe(32)
        pending = PendingAuthorization(
            txn_id=txn_id,
            client_id=client_id,
            client_name=client_name,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=code_challenge,
            code_challenge_method="S256",
            resource=self.config.resource_url,
            scopes=list(scopes),
            created_at=now,
            expires_at=self._after(self.config.txn_ttl.total_seconds()),
            redirect_uri_provided_explicitly=redirect_uri_provided_explicitly,
            csrf_token=None,
        )
        await self.store.put_transaction(pending)
        return self.config.base_url.rstrip("/") + "/connect?" + urlencode({"txn": txn_id})

    async def render_connect(self, txn_id: str | None) -> RenderedConnect:
        pending = await self._require_pending(txn_id)
        if pending.csrf_token is None:
            pending.csrf_token = secrets.token_urlsafe(32)
            await self.store.update_transaction(pending)
        assert pending.csrf_token is not None
        nonce = secrets.token_urlsafe(16)
        if pending.pending_secret:
            html = permissions_page(
                tools=tools_from_payload(pending.discovered_tools),
                csrf_token=pending.csrf_token,
                nonce=nonce,
                txn_id=pending.txn_id,
                client_name=pending.client_name,
                redirect_uri=pending.redirect_uri,
            )
            return RenderedConnect(html=html, csrf_token=pending.csrf_token, nonce=nonce)
        html = connect_page(
            form=self.config.form,
            txn_id=pending.txn_id,
            csrf_token=pending.csrf_token,
            client_name=pending.client_name,
            redirect_uri=pending.redirect_uri,
            nonce=nonce,
            two_step=self.tool_discovery_enabled,
        )
        return RenderedConnect(html=html, csrf_token=pending.csrf_token, nonce=nonce)

    async def submit_key(
        self,
        *,
        txn_id: str | None,
        api_key: str | None,
        form_csrf: str | None,
        cookie_csrf: str | None,
        client_ip: str,
        api_key_in_query: bool,
        wants_json: bool = False,
    ) -> SubmitResult:
        """Accept a key from the POST body, or reject it without echoing the key."""

        if api_key_in_query:
            logger.info("rejected API key submitted in the query string")
            return self._json_or_message(wants_json, SIGN_IN_EXPIRED, 400)
        pending = await self._pending_or_none(txn_id)
        if pending is None or not _csrf_matches(pending.csrf_token, form_csrf, cookie_csrf):
            logger.info("rejected connect submission")
            return self._json_or_message(wants_json, SIGN_IN_EXPIRED, 400)
        retry = await self._retry_after(client_ip)
        if retry is not None:
            logger.info("connect form rate limit reached")
            if wants_json:
                return SubmitResult(
                    kind="json",
                    status_code=429,
                    retry_after=retry,
                    payload=error_payload(RATE_LIMITED),
                )
            return SubmitResult(kind="message", status_code=429, retry_after=retry)
        if not api_key:
            await self._record_failure(client_ip)
            return await self._reject_key(pending, wants_json=wants_json)
        register_secret(api_key)
        try:
            await _invoke_validate_key(self.config.validate_key, api_key)
        except (InvalidApiKey, ValueError):
            logger.info("API key rejected")
            await self._record_failure(client_ip)
            return await self._reject_key(pending, wants_json=wants_json)
        if self.tool_discovery_enabled:
            return await self._begin_permissions(pending, api_key, wants_json=wants_json)
        return await self._issue_code(pending, api_key, permissions=None)

    async def submit_permissions(
        self,
        *,
        txn_id: str | None,
        enabled_tools: Sequence[str] | None,
        form_csrf: str | None,
        cookie_csrf: str | None,
        client_ip: str,
        api_key_in_query: bool,
    ) -> SubmitResult:
        """Accept the Step 2 permission choices and issue the authorization code."""

        if api_key_in_query:
            logger.info("rejected API key submitted in the query string")
            return SubmitResult(kind="message", status_code=400, html=None)
        pending = await self._pending_or_none(txn_id)
        if pending is None or not _csrf_matches(pending.csrf_token, form_csrf, cookie_csrf):
            logger.info("rejected connect permission submission")
            return SubmitResult(kind="message", status_code=400, html=None)
        retry = await self._retry_after(client_ip)
        if retry is not None:
            logger.info("connect form rate limit reached")
            return SubmitResult(kind="message", status_code=429, retry_after=retry)
        if not pending.pending_secret:
            return SubmitResult(kind="message", status_code=400, html=None)
        api_key = self._decrypt_secret(pending.pending_secret)
        if api_key is None:
            return SubmitResult(kind="message", status_code=400, html=None)
        tools = tools_from_payload(pending.discovered_tools)
        selected = enabled_names_from_form(list(enabled_tools or ()), tools)
        policy = policy_from_selection(tools, selected)
        return await self._issue_code(pending, api_key, permissions=policy)

    async def create_manage_url(self, access_token: str) -> str | None:
        """Return a single-use ``/manage?txn=`` URL for an active access token.

        The URL identifies the management transaction. It does not contain the
        API key or the bearer token. Returns ``None`` when ``access_token`` is
        not an active token for this server.
        """

        material = await self._manage_material(access_token)
        if material is None:
            return None
        grant_id, client_id, current_secret, permissions, update_keys = material
        txn_id = secrets.token_urlsafe(32)
        pending = PendingManage(
            txn_id=txn_id,
            grant_id=grant_id,
            client_id=client_id,
            created_at=self._now_dt(),
            expires_at=self._after(self.config.txn_ttl.total_seconds()),
            current_secret=current_secret,
            tool_permissions=permissions,
            update_keys=update_keys,
        )
        await self.store.put_manage(pending)
        return self.config.base_url.rstrip("/") + "/manage?" + urlencode({"txn": txn_id})

    async def render_manage(self, txn_id: str | None) -> RenderedConnect:
        pending = await self._require_manage(txn_id)
        if pending.csrf_token is None:
            pending.csrf_token = secrets.token_urlsafe(32)
            await self.store.update_manage(pending)
        assert pending.csrf_token is not None
        nonce = secrets.token_urlsafe(16)
        if pending.pending_secret:
            tools = tools_from_payload(pending.discovered_tools)
            html = permissions_page(
                tools=tools,
                csrf_token=pending.csrf_token,
                nonce=nonce,
                txn_id=pending.txn_id,
                policy=display_policy(ToolPermissionPolicy.from_dict(pending.tool_permissions), tools),
                instructions=UPDATE_PERMISSIONS_INSTRUCTIONS,
                action="/manage",
            )
            return RenderedConnect(html=html, csrf_token=pending.csrf_token, nonce=nonce)
        html = manage_key_page(
            txn_id=pending.txn_id,
            csrf_token=pending.csrf_token,
            nonce=nonce,
            two_step=self.tool_discovery_enabled,
        )
        return RenderedConnect(html=html, csrf_token=pending.csrf_token, nonce=nonce)

    async def submit_manage_key(
        self,
        *,
        txn_id: str | None,
        api_key: str | None,
        keep_current: bool,
        form_csrf: str | None,
        cookie_csrf: str | None,
        client_ip: str,
        api_key_in_query: bool,
        wants_json: bool = False,
    ) -> SubmitResult:
        """Keep the grant's key, or replace it after ``validate_key`` accepts the new one."""

        if api_key_in_query:
            logger.info("rejected API key submitted in the query string")
            return self._json_or_message(wants_json, MANAGE_EXPIRED, 400)
        pending = await self._manage_or_none(txn_id)
        if pending is None or not _csrf_matches(pending.csrf_token, form_csrf, cookie_csrf):
            logger.info("rejected manage submission")
            return self._json_or_message(wants_json, MANAGE_EXPIRED, 400)
        retry = await self._retry_after(client_ip)
        if retry is not None:
            logger.info("manage form rate limit reached")
            if wants_json:
                return SubmitResult(
                    kind="json",
                    status_code=429,
                    retry_after=retry,
                    payload=error_payload(RATE_LIMITED),
                )
            return SubmitResult(kind="message", status_code=429, retry_after=retry)
        submitted = api_key.strip() if isinstance(api_key, str) else ""
        if submitted:
            register_secret(submitted)
            try:
                await _invoke_validate_key(self.config.validate_key, submitted)
            except (InvalidApiKey, ValueError):
                logger.info("API key rejected")
                await self._record_failure(client_ip)
                return await self._reject_manage_key(pending, wants_json=wants_json)
            secret = self.box.encrypt(submitted.encode("utf-8"))
        elif keep_current and pending.current_secret:
            secret = pending.current_secret
        else:
            return await self._reject_manage_key(pending, error=UPDATE_KEY_REQUIRED, wants_json=wants_json)
        if self.tool_discovery_enabled:
            return await self._begin_manage_permissions(pending, secret, wants_json=wants_json)
        popped = await self.store.pop_manage(pending.txn_id)
        if popped is None:
            return self._json_or_message(wants_json, MANAGE_EXPIRED, 400)
        await self._apply_manage(popped, secret=secret, permissions=None, replace_permissions=False)
        return SubmitResult(kind="form", status_code=200, html=updated_page())

    async def submit_manage_permissions(
        self,
        *,
        txn_id: str | None,
        enabled_tools: Sequence[str] | None,
        form_csrf: str | None,
        cookie_csrf: str | None,
        client_ip: str,
        api_key_in_query: bool,
    ) -> SubmitResult:
        """Save tool permissions, and the key chosen on Step 1, onto the active grant."""

        if api_key_in_query:
            logger.info("rejected API key submitted in the query string")
            return SubmitResult(kind="message", status_code=400, html=None)
        pending = await self._manage_or_none(txn_id)
        if pending is None or not _csrf_matches(pending.csrf_token, form_csrf, cookie_csrf):
            logger.info("rejected manage permission submission")
            return SubmitResult(kind="message", status_code=400, html=None)
        retry = await self._retry_after(client_ip)
        if retry is not None:
            logger.info("manage form rate limit reached")
            return SubmitResult(kind="message", status_code=429, retry_after=retry)
        if not pending.pending_secret:
            return SubmitResult(kind="message", status_code=400, html=None)
        tools = tools_from_payload(pending.discovered_tools)
        selected = enabled_names_from_form(list(enabled_tools or ()), tools)
        policy = policy_from_selection(tools, selected)
        popped = await self.store.pop_manage(pending.txn_id)
        if popped is None or not popped.pending_secret:
            return SubmitResult(kind="message", status_code=400, html=None)
        await self._apply_manage(
            popped,
            secret=popped.pending_secret,
            permissions=policy,
            replace_permissions=True,
        )
        return SubmitResult(kind="form", status_code=200, html=updated_page())

    async def peek_authorization_code(self, code: str, client_id: str) -> AuthorizationCodeRecord | None:
        record = await self.store.peek_authorization_code(code)
        if record is None or record.client_id != client_id or self._expired(record.expires_at):
            return None
        if record.code_challenge_method != "S256" or not record.code_challenge:
            return None
        return record

    async def exchange_code(
        self,
        *,
        code: str,
        client_id: str,
        code_verifier: str | None = None,
        redirect_uri: str | None = None,
        resource: str | None = None,
    ) -> IssuedTokens:
        async with self._lock:
            peeked = await self.store.peek_authorization_code(code)
            if peeked is None or peeked.client_id != client_id or self._expired(peeked.expires_at):
                raise CoreError("invalid_grant", "authorization code is not valid")
            if peeked.code_challenge_method != "S256" or not peeked.code_challenge:
                raise CoreError("invalid_grant", "PKCE verification failed")
            if not isinstance(code_verifier, str) or not code_verifier:
                raise CoreError("invalid_grant", "PKCE verification failed")
            if not pkce_matches(code_verifier, peeked.code_challenge):
                raise CoreError("invalid_grant", "PKCE verification failed")
            if not isinstance(redirect_uri, str) or not redirect_uri or redirect_uri != peeked.redirect_uri:
                raise CoreError("invalid_grant", "redirect_uri does not match")
            if resource is not None and (
                not isinstance(resource, str) or not resources_match(resource, peeked.resource)
            ):
                raise CoreError("invalid_grant", "resource does not match this server")
            record = await self.store.take_authorization_code(code)
            if record is None:
                raise CoreError("invalid_grant", "authorization code is not valid")
            api_key = self._decrypt_secret(record.secret)
            if api_key is None:
                raise CoreError("invalid_grant", "authorization code is not valid")
            return await self._issue_pair(
                api_key=api_key,
                client_id=record.client_id,
                resource=record.resource,
                scopes=tuple(record.scopes),
                existing_refresh=None,
                permissions=ToolPermissionPolicy.from_dict(record.tool_permissions),
            )

    async def peek_refresh(self, token: str, client_id: str) -> RefreshView | None:
        digest = _token_hash(token)
        grace = self._grace.get(digest)
        now = self.clock()
        if grace is not None and now <= grace.until and grace.client_id == client_id:
            return RefreshView(
                token=token,
                client_id=grace.client_id,
                scopes=grace.scopes,
                expires_at=grace.expires_at,
                resource=grace.resource,
            )
        if grace is not None and now > grace.until:
            return None
        if self.config.option_a:
            record = await self.store.peek_refresh_token(digest)
            if record is None or record.client_id != client_id or self._expired(record.expires_at):
                return None
            if await self.store.jti_denied(record.jti):
                return None
            return RefreshView(
                token=token,
                client_id=record.client_id,
                scopes=tuple(record.scopes),
                expires_at=int(record.expires_at.timestamp()),
                resource=record.resource,
            )
        payload = self._decrypt_token(token, kind="refresh")
        if payload is None or payload.get("client_id") != client_id:
            return None
        if await self.store.jti_denied(str(payload["jti"])):
            return None
        return RefreshView(
            token=token,
            client_id=str(payload["client_id"]),
            scopes=tuple(str(payload.get("scope") or "").split()),
            expires_at=int(payload["exp"]),
            resource=str(payload["resource"]),
        )

    async def exchange_refresh(
        self,
        *,
        refresh_token: str,
        client_id: str,
        scopes: Sequence[str],
    ) -> IssuedTokens:
        async with self._lock:
            digest = _token_hash(refresh_token)
            now = self.clock()
            grace = self._grace.get(digest)
            if grace is not None:
                if now <= grace.until and grace.client_id == client_id:
                    return grace.issued
                raise CoreError("invalid_grant", "refresh token is no longer valid")
            if self.config.option_a:
                return await self._exchange_refresh_option_a(
                    refresh_token=refresh_token,
                    digest=digest,
                    client_id=client_id,
                    scopes=scopes,
                    now=now,
                )
            return await self._exchange_refresh_option_b(
                refresh_token=refresh_token,
                digest=digest,
                client_id=client_id,
                scopes=scopes,
                now=now,
            )

    async def resolve_bearer(self, token: str) -> ResolvedCredential | None:
        if self.config.option_a:
            return await self._resolve_option_a(token)
        return await self._resolve_option_b(token)

    def resolve_bearer_sync(self, token: str) -> ResolvedCredential | None:
        """Synchronous resolve for the ``get_api_key()`` fallback. Option B, or a MemoryStore."""

        now = self.clock()
        if not self.config.option_a:
            payload = self._decrypt_token(token, kind="access", now=now)
            if payload is None:
                return None
            denied = getattr(self.store, "jti_denied_sync", None)
            if callable(denied) and denied(str(payload["jti"]), self._dt(now)):
                return None
            return _credential_from_payload(self._overlay_payload_sync(payload))
        getter = getattr(self.store, "get_access_token_sync", None)
        denied = getattr(self.store, "jti_denied_sync", None)
        if not callable(getter) or not callable(denied):
            return None
        record = getter(_token_hash(token), self._dt(now))
        if record is None or denied(record.jti, self._dt(now)):
            return None
        if not resources_match(record.resource, self.config.resource_url):
            return None
        api_key = self._decrypt_secret(record.secret)
        if api_key is None:
            return None
        return ResolvedCredential(
            api_key=api_key,
            client_id=record.client_id,
            resource=record.resource,
            scopes=tuple(record.scopes),
            expires_at=int(record.expires_at.timestamp()),
            tool_permissions=ToolPermissionPolicy.from_dict(record.tool_permissions),
        )

    async def revoke(self, token: str) -> None:
        """Option A deletes the grant. Option B denies the presented token and its sibling until ``exp``.

        The default Option B denylist lives in process memory and is forgotten on restart.
        A persistent store keeps the denial until the token expires.
        """

        self._grace.pop(_token_hash(token), None)
        if self.config.option_a:
            await self.store.revoke(_token_hash(token))
            return
        sibling = self._siblings.pop(token, None)
        if sibling is not None:
            self._siblings.pop(sibling, None)
            self._grace.pop(_token_hash(sibling), None)
            await self._deny_wrapped(sibling)
        await self._deny_wrapped(token)

    async def _exchange_refresh_option_a(
        self,
        *,
        refresh_token: str,
        digest: bytes,
        client_id: str,
        scopes: Sequence[str],
        now: float,
    ) -> IssuedTokens:
        reuse = self.config.refresh_token_rotation == "reuse"
        if reuse:
            record = await self.store.peek_refresh_token(digest)
        else:
            record = await self.store.take_refresh_token(digest)
        if record is None or record.client_id != client_id or self._expired(record.expires_at):
            raise CoreError("invalid_grant", "refresh token is not valid")
        if not set(scopes).issubset(set(record.scopes)):
            if not reuse:
                await self.store.put_refresh_token(record)
            raise CoreError("invalid_scope", "unknown scope")
        api_key = self._decrypt_secret(record.secret)
        if api_key is None:
            raise CoreError("invalid_grant", "refresh token is not valid")
        issued = await self._issue_pair(
            api_key=api_key,
            client_id=record.client_id,
            resource=record.resource,
            scopes=tuple(scopes),
            existing_refresh=refresh_token if reuse else None,
            permissions=ToolPermissionPolicy.from_dict(record.tool_permissions),
        )
        if not reuse:
            self._grace[digest] = _Grace(
                until=now + self.config.refresh_reuse_grace.total_seconds(),
                issued=issued,
                client_id=record.client_id,
                scopes=tuple(record.scopes),
                expires_at=int(record.expires_at.timestamp()),
                resource=record.resource,
            )
        return issued

    async def _exchange_refresh_option_b(
        self,
        *,
        refresh_token: str,
        digest: bytes,
        client_id: str,
        scopes: Sequence[str],
        now: float,
    ) -> IssuedTokens:
        payload = self._decrypt_token(refresh_token, kind="refresh")
        if payload is None or payload.get("client_id") != client_id:
            raise CoreError("invalid_grant", "refresh token is not valid")
        if await self.store.jti_denied(str(payload["jti"])):
            raise CoreError("invalid_grant", "refresh token is not valid")
        granted = tuple(str(payload.get("scope") or "").split()) if payload.get("scope") else ()
        if not set(scopes).issubset(set(granted)):
            raise CoreError("invalid_scope", "unknown scope")
        overlaid = await self._overlay_payload(payload)
        api_key = overlaid.get("api_key")
        if not isinstance(api_key, str):
            raise CoreError("invalid_grant", "refresh token is not valid")
        reuse = self.config.refresh_token_rotation == "reuse"
        issued = await self._issue_pair(
            api_key=api_key,
            client_id=client_id,
            resource=str(payload["resource"]),
            scopes=tuple(scopes),
            existing_refresh=refresh_token if reuse else None,
            permissions=_policy_from_payload(overlaid),
        )
        if not reuse:
            await self.store.deny_jti(str(payload["jti"]), self._dt(float(payload["exp"])))
            self._grace[digest] = _Grace(
                until=now + self.config.refresh_reuse_grace.total_seconds(),
                issued=issued,
                client_id=client_id,
                scopes=granted,
                expires_at=int(payload["exp"]),
                resource=str(payload["resource"]),
            )
        return issued

    async def _issue_pair(
        self,
        *,
        api_key: str,
        client_id: str,
        resource: str,
        scopes: tuple[str, ...],
        existing_refresh: str | None,
        permissions: ToolPermissionPolicy | None = None,
    ) -> IssuedTokens:
        register_secret(api_key)
        now = self.clock()
        access_expires_at = int(now + self.config.access_token_ttl.total_seconds())
        refresh_expires_at = int(now + self.config.refresh_token_ttl.total_seconds())
        scope = " ".join(scopes) if scopes else None
        grant_id = secrets.token_hex(16)
        secret = self.box.encrypt(api_key.encode("utf-8"))
        stored_permissions = None if permissions is None else permissions.to_dict()
        if self.config.option_a:
            access_token = secrets.token_urlsafe(32)
            refresh_token = existing_refresh or secrets.token_urlsafe(32)
            access_jti = secrets.token_hex(16)
            await self.store.put_access_token(
                AccessTokenRecord(
                    token_hash=_token_hash(access_token),
                    client_id=client_id,
                    resource=resource,
                    scopes=list(scopes),
                    expires_at=self._dt(access_expires_at),
                    secret=secret,
                    jti=access_jti,
                    grant_id=grant_id,
                    tool_permissions=stored_permissions,
                )
            )
            if existing_refresh is None:
                await self.store.put_refresh_token(
                    RefreshTokenRecord(
                        token_hash=_token_hash(refresh_token),
                        client_id=client_id,
                        resource=resource,
                        scopes=list(scopes),
                        expires_at=self._dt(refresh_expires_at),
                        secret=secret,
                        jti=secrets.token_hex(16),
                        grant_id=grant_id,
                        tool_permissions=stored_permissions,
                    )
                )
        else:
            access_token = self._wrap(
                kind="access",
                api_key=api_key,
                client_id=client_id,
                resource=resource,
                scope=scope or "",
                exp=access_expires_at,
                iat=int(now),
                grant_id=grant_id,
                permissions=permissions,
            )
            if existing_refresh is None:
                refresh_token = self._wrap(
                    kind="refresh",
                    api_key=api_key,
                    client_id=client_id,
                    resource=resource,
                    scope=scope or "",
                    exp=refresh_expires_at,
                    iat=int(now),
                    grant_id=grant_id,
                    permissions=permissions,
                )
            else:
                refresh_token = existing_refresh
            self._siblings[access_token] = refresh_token
            self._siblings[refresh_token] = access_token
        return IssuedTokens(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=int(self.config.access_token_ttl.total_seconds()),
            scope=scope,
            access_expires_at=access_expires_at,
            refresh_expires_at=refresh_expires_at,
            client_id=client_id,
            resource=resource,
            scopes=scopes,
        )

    async def _resolve_option_a(self, token: str) -> ResolvedCredential | None:
        record = await self.store.get_access_token(_token_hash(token))
        if record is None or self._expired(record.expires_at):
            return None
        if not resources_match(record.resource, self.config.resource_url):
            return None
        if await self.store.jti_denied(record.jti):
            return None
        api_key = self._decrypt_secret(record.secret)
        if api_key is None:
            return None
        return ResolvedCredential(
            api_key=api_key,
            client_id=record.client_id,
            resource=record.resource,
            scopes=tuple(record.scopes),
            expires_at=int(record.expires_at.timestamp()),
            tool_permissions=ToolPermissionPolicy.from_dict(record.tool_permissions),
        )

    async def _resolve_option_b(self, token: str) -> ResolvedCredential | None:
        payload = self._decrypt_token(token, kind="access")
        if payload is None:
            return None
        if await self.store.jti_denied(str(payload["jti"])):
            return None
        return _credential_from_payload(await self._overlay_payload(payload))

    def _wrap(
        self,
        *,
        kind: str,
        api_key: str,
        client_id: str,
        resource: str,
        scope: str,
        exp: int,
        iat: int,
        grant_id: str,
        permissions: ToolPermissionPolicy | None = None,
    ) -> str:
        payload: dict[str, Any] = {
            "v": _PAYLOAD_VERSION,
            "kind": kind,
            "api_key": api_key,
            "client_id": client_id,
            "resource": resource,
            "scope": scope,
            "iat": iat,
            "exp": exp,
            "jti": secrets.token_hex(16),
            "grant_id": grant_id,
        }
        if permissions is not None:
            payload["tool_permissions"] = permissions.to_dict()
        return self.box.encrypt_json(payload)

    def _decrypt_token(
        self,
        token: str,
        *,
        kind: str,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        payload = self.box.decrypt_json(token)
        if payload is None:
            return None
        if payload.get("v") != _PAYLOAD_VERSION or payload.get("kind") != kind:
            return None
        resource = payload.get("resource")
        if not isinstance(resource, str) or not resources_match(resource, self.config.resource_url):
            return None
        exp = payload.get("exp")
        if not isinstance(exp, int | float):
            return None
        current = self.clock() if now is None else now
        if float(exp) <= current:
            return None
        if not isinstance(payload.get("jti"), str) or not isinstance(payload.get("api_key"), str):
            return None
        return payload

    async def _deny_wrapped(self, token: str) -> None:
        payload = self.box.decrypt_json(token)
        if not payload or "jti" not in payload or "exp" not in payload:
            return
        try:
            expires_at = float(payload["exp"])
        except (TypeError, ValueError):
            return
        await self.store.deny_jti(str(payload["jti"]), self._dt(expires_at))

    def _decrypt_secret(self, secret: str) -> str | None:
        raw = self.box.decrypt(secret)
        if raw is None:
            return None
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None

    async def _require_pending(self, txn_id: str | None) -> PendingAuthorization:
        pending = await self._pending_or_none(txn_id)
        if pending is None:
            raise CoreError("invalid_request", "sign-in expired")
        return pending

    async def _pending_or_none(self, txn_id: str | None) -> PendingAuthorization | None:
        if not txn_id:
            return None
        pending = await self.store.get_transaction(txn_id)
        if pending is None or self._expired(pending.expires_at):
            return None
        return pending

    async def _reject_key(self, pending: PendingAuthorization, *, wants_json: bool = False) -> SubmitResult:
        if pending.csrf_token is None:
            pending.csrf_token = secrets.token_urlsafe(32)
            await self.store.update_transaction(pending)
        assert pending.csrf_token is not None
        if wants_json:
            return SubmitResult(
                kind="json",
                status_code=400,
                csrf_token=pending.csrf_token,
                payload=error_payload(KEY_REJECTED),
            )
        nonce = secrets.token_urlsafe(16)
        html = connect_page(
            form=self.config.form,
            txn_id=pending.txn_id,
            csrf_token=pending.csrf_token,
            client_name=pending.client_name,
            redirect_uri=pending.redirect_uri,
            nonce=nonce,
            error=KEY_REJECTED,
            two_step=self.tool_discovery_enabled,
        )
        return SubmitResult(kind="form", status_code=401, html=html, csrf_token=pending.csrf_token, nonce=nonce)

    async def _begin_permissions(
        self,
        pending: PendingAuthorization,
        api_key: str,
        *,
        wants_json: bool = False,
    ) -> SubmitResult:
        try:
            discovered = await _invoke_list_tools(self.list_tools)
        except Exception:
            logger.info("tool listing failed")
            if pending.csrf_token is None:
                pending.csrf_token = secrets.token_urlsafe(32)
            if wants_json:
                return SubmitResult(
                    kind="json",
                    status_code=400,
                    csrf_token=pending.csrf_token,
                    payload=error_payload(TOOLS_UNAVAILABLE),
                )
            nonce = secrets.token_urlsafe(16)
            html = connect_page(
                form=self.config.form,
                txn_id=pending.txn_id,
                csrf_token=pending.csrf_token or "",
                client_name=pending.client_name,
                redirect_uri=pending.redirect_uri,
                nonce=nonce,
                error=TOOLS_UNAVAILABLE,
                two_step=True,
            )
            return SubmitResult(
                kind="form",
                status_code=502,
                html=html,
                csrf_token=pending.csrf_token,
                nonce=nonce,
            )
        tools = normalize_tools(discovered)
        pending.pending_secret = self.box.encrypt(api_key.encode("utf-8"))
        pending.discovered_tools = tools_to_payload(tools)
        if pending.csrf_token is None:
            pending.csrf_token = secrets.token_urlsafe(32)
        await self.store.update_transaction(pending)
        nonce = secrets.token_urlsafe(16)
        if wants_json:
            payload = permissions_payload(
                tools=tools,
                csrf_token=pending.csrf_token,
                txn_id=pending.txn_id,
                client_name=pending.client_name,
                redirect_host=redirect_host(pending.redirect_uri),
            )
            return SubmitResult(
                kind="json",
                status_code=200,
                csrf_token=pending.csrf_token,
                nonce=nonce,
                payload=payload,
            )
        html = permissions_page(
            tools=tools,
            csrf_token=pending.csrf_token,
            nonce=nonce,
            txn_id=pending.txn_id,
            client_name=pending.client_name,
            redirect_uri=pending.redirect_uri,
        )
        return SubmitResult(kind="form", status_code=200, html=html, csrf_token=pending.csrf_token, nonce=nonce)

    async def _issue_code(
        self,
        pending: PendingAuthorization,
        api_key: str,
        *,
        permissions: ToolPermissionPolicy | None,
    ) -> SubmitResult:
        popped = await self.store.pop_transaction(pending.txn_id)
        if popped is None:
            return SubmitResult(kind="message", status_code=400, html=None)
        code = secrets.token_urlsafe(32)
        record = AuthorizationCodeRecord(
            code=code,
            client_id=pending.client_id,
            redirect_uri=pending.redirect_uri,
            redirect_uri_provided_explicitly=popped.redirect_uri_provided_explicitly,
            scopes=list(pending.scopes),
            code_challenge=pending.code_challenge,
            code_challenge_method="S256",
            resource=pending.resource,
            expires_at=self._after(self.config.auth_code_ttl.total_seconds()),
            secret=self.box.encrypt(api_key.encode("utf-8")),
            tool_permissions=None if permissions is None else permissions.to_dict(),
        )
        await self.store.put_authorization_code(record)
        params: list[tuple[str, str]] = [("code", code)]
        if pending.state is not None:
            params.append(("state", pending.state))
        params.append(("iss", self.config.base_url))
        return SubmitResult(
            kind="redirect",
            status_code=302,
            redirect_url=with_query(pending.redirect_uri, params),
        )

    async def _manage_material(
        self,
        access_token: str,
    ) -> tuple[str, str, str, dict[str, Any] | None, tuple[str, ...]] | None:
        if not isinstance(access_token, str) or not access_token:
            return None
        if self.config.option_a:
            record = await self.store.get_access_token(_token_hash(access_token))
            if record is None or self._expired(record.expires_at):
                return None
            if not resources_match(record.resource, self.config.resource_url):
                return None
            if await self.store.jti_denied(record.jti):
                return None
            permissions = None if record.tool_permissions is None else dict(record.tool_permissions)
            return (record.grant_id, record.client_id, record.secret, permissions, (record.grant_id,))
        payload = self._decrypt_token(access_token, kind="access")
        if payload is None or await self.store.jti_denied(str(payload["jti"])):
            return None
        overlaid = await self._overlay_payload(payload)
        api_key = overlaid.get("api_key")
        if not isinstance(api_key, str):
            return None
        register_secret(api_key)
        grant_id = payload.get("grant_id")
        if not isinstance(grant_id, str) or not grant_id:
            grant_id = str(payload["jti"])
        keys = {grant_id, str(payload["jti"])}
        sibling = self._siblings.get(access_token)
        if isinstance(sibling, str):
            refresh_payload = self.box.decrypt_json(sibling)
            if isinstance(refresh_payload, dict):
                refresh_grant = refresh_payload.get("grant_id")
                refresh_jti = refresh_payload.get("jti")
                if isinstance(refresh_grant, str) and refresh_grant:
                    keys.add(refresh_grant)
                if isinstance(refresh_jti, str) and refresh_jti:
                    keys.add(refresh_jti)
        policy = overlaid.get("tool_permissions")
        stored_policy = dict(policy) if isinstance(policy, dict) else None
        current_secret = self.box.encrypt(api_key.encode("utf-8"))
        update = await self._grant_update_for(payload)
        if update is not None and update.secret:
            current_secret = update.secret
        return (grant_id, str(payload["client_id"]), current_secret, stored_policy, tuple(keys))

    async def _apply_manage(
        self,
        pending: PendingManage,
        *,
        secret: str,
        permissions: ToolPermissionPolicy | None,
        replace_permissions: bool,
    ) -> None:
        stored = None if permissions is None else permissions.to_dict()
        if self.config.option_a:
            await self.store.update_grant_credentials(
                pending.grant_id,
                secret=secret,
                tool_permissions=stored,
                replace_permissions=replace_permissions,
            )
            return
        update = GrantCredentialUpdate(
            secret=secret,
            tool_permissions=stored,
            permissions_replaced=replace_permissions,
            expires_at=self._after(self.config.refresh_token_ttl.total_seconds()),
        )
        await self.store.put_grant_update(pending.update_keys or (pending.grant_id,), update)

    async def _begin_manage_permissions(
        self,
        pending: PendingManage,
        secret: str,
        *,
        wants_json: bool = False,
    ) -> SubmitResult:
        try:
            discovered = await _invoke_list_tools(self.list_tools)
        except Exception:
            logger.info("tool listing failed")
            if pending.csrf_token is None:
                pending.csrf_token = secrets.token_urlsafe(32)
            if wants_json:
                return SubmitResult(
                    kind="json",
                    status_code=400,
                    csrf_token=pending.csrf_token,
                    payload=error_payload(TOOLS_UNAVAILABLE),
                )
            nonce = secrets.token_urlsafe(16)
            html = manage_key_page(
                txn_id=pending.txn_id,
                csrf_token=pending.csrf_token or "",
                nonce=nonce,
                error=TOOLS_UNAVAILABLE,
                two_step=True,
            )
            return SubmitResult(
                kind="form",
                status_code=502,
                html=html,
                csrf_token=pending.csrf_token,
                nonce=nonce,
            )
        tools = normalize_tools(discovered)
        pending.pending_secret = secret
        pending.discovered_tools = tools_to_payload(tools)
        if pending.csrf_token is None:
            pending.csrf_token = secrets.token_urlsafe(32)
        await self.store.update_manage(pending)
        assert pending.csrf_token is not None
        nonce = secrets.token_urlsafe(16)
        policy = display_policy(ToolPermissionPolicy.from_dict(pending.tool_permissions), tools)
        if wants_json:
            payload = permissions_payload(
                tools=tools,
                csrf_token=pending.csrf_token,
                policy=policy,
                txn_id=pending.txn_id,
                action="/manage",
                instructions=UPDATE_PERMISSIONS_INSTRUCTIONS,
            )
            return SubmitResult(
                kind="json",
                status_code=200,
                csrf_token=pending.csrf_token,
                nonce=nonce,
                payload=payload,
            )
        html = permissions_page(
            tools=tools,
            csrf_token=pending.csrf_token,
            nonce=nonce,
            txn_id=pending.txn_id,
            policy=policy,
            instructions=UPDATE_PERMISSIONS_INSTRUCTIONS,
            action="/manage",
        )
        return SubmitResult(kind="form", status_code=200, html=html, csrf_token=pending.csrf_token, nonce=nonce)

    async def _reject_manage_key(
        self,
        pending: PendingManage,
        error: str = KEY_REJECTED,
        *,
        wants_json: bool = False,
    ) -> SubmitResult:
        if pending.csrf_token is None:
            pending.csrf_token = secrets.token_urlsafe(32)
            await self.store.update_manage(pending)
        assert pending.csrf_token is not None
        if wants_json:
            return SubmitResult(
                kind="json",
                status_code=400,
                csrf_token=pending.csrf_token,
                payload=error_payload(error),
            )
        nonce = secrets.token_urlsafe(16)
        html = manage_key_page(
            txn_id=pending.txn_id,
            csrf_token=pending.csrf_token,
            nonce=nonce,
            error=error,
            two_step=self.tool_discovery_enabled,
        )
        return SubmitResult(kind="form", status_code=401, html=html, csrf_token=pending.csrf_token, nonce=nonce)

    def _json_or_message(self, wants_json: bool, message: str, status_code: int) -> SubmitResult:
        if wants_json:
            return SubmitResult(kind="json", status_code=status_code, payload=error_payload(message))
        return SubmitResult(kind="message", status_code=status_code, html=None)

    async def _require_manage(self, txn_id: str | None) -> PendingManage:
        pending = await self._manage_or_none(txn_id)
        if pending is None:
            raise CoreError("invalid_request", "update link expired")
        return pending

    async def _manage_or_none(self, txn_id: str | None) -> PendingManage | None:
        if not txn_id:
            return None
        pending = await self.store.get_manage(txn_id)
        if pending is None or self._expired(pending.expires_at):
            return None
        return pending

    async def _overlay_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        update = await self._grant_update_for(payload)
        return self._apply_overlay(payload, update)

    def _overlay_payload_sync(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._apply_overlay(payload, self._grant_update_for_sync(payload))

    def _apply_overlay(self, payload: dict[str, Any], update: GrantCredentialUpdate | None) -> dict[str, Any]:
        if update is None:
            return payload
        copied = dict(payload)
        if update.secret:
            api_key = self._decrypt_secret(update.secret)
            if api_key:
                register_secret(api_key)
                copied["api_key"] = api_key
        if update.permissions_replaced:
            copied["tool_permissions"] = update.tool_permissions
        return copied

    async def _grant_update_for(self, payload: dict[str, Any]) -> GrantCredentialUpdate | None:
        for key in _update_lookup_keys(payload):
            update = await self.store.get_grant_update(key)
            if update is not None:
                return update
        return None

    def _grant_update_for_sync(self, payload: dict[str, Any]) -> GrantCredentialUpdate | None:
        getter = getattr(self.store, "get_grant_update_sync", None)
        if not callable(getter):
            return None
        now = self._dt(self.clock())
        for key in _update_lookup_keys(payload):
            update = getter(key, now)
            if isinstance(update, GrantCredentialUpdate):
                return update
        return None

    async def retry_after_request(self, bucket: str, client_ip: str, max_hits: int) -> int | None:
        """Count this request and return ``Retry-After`` seconds when the bucket is full."""

        now = self.clock()
        window = self.config.rate_limit.window.total_seconds()
        retry = await self._limiter.retry_after(bucket, client_ip, max_hits=max_hits, window=window, now=now)
        if retry is not None:
            return retry
        await self._limiter.hit(bucket, client_ip, window=window, now=now)
        return None

    async def _retry_after(self, client_ip: str) -> int | None:
        now = self.clock()
        window = self.config.rate_limit.window.total_seconds()
        return await self._limiter.retry_after(
            "signin",
            client_ip,
            max_hits=self.config.rate_limit.max_failures,
            window=window,
            now=now,
        )

    async def _record_failure(self, client_ip: str) -> None:
        window = self.config.rate_limit.window.total_seconds()
        await self._limiter.hit("signin", client_ip, window=window, now=self.clock())

    def _expired(self, expires_at: datetime) -> bool:
        return expires_at.timestamp() <= self.clock()

    def _now_dt(self) -> datetime:
        return self._dt(self.clock())

    def _after(self, seconds: float) -> datetime:
        return self._dt(self.clock() + seconds)

    @staticmethod
    def _dt(unix: float) -> datetime:
        return datetime.fromtimestamp(unix, UTC)


def pkce_s256(verifier: str) -> str:
    """``base64url(sha256(verifier))`` without padding, as RFC 7636 defines S256."""

    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def pkce_matches(verifier: str, challenge: str) -> bool:
    try:
        actual = pkce_s256(verifier)
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(actual, challenge)


def _token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def _update_lookup_keys(payload: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    grant_id = payload.get("grant_id")
    if isinstance(grant_id, str) and grant_id:
        keys.append(grant_id)
    jti = payload.get("jti")
    if isinstance(jti, str) and jti and jti not in keys:
        keys.append(jti)
    return keys


def _credential_from_payload(payload: dict[str, Any]) -> ResolvedCredential:
    scope = str(payload.get("scope") or "")
    scopes = tuple(part for part in scope.split() if part)
    api_key = payload["api_key"]
    if not isinstance(api_key, str):
        raise CoreError("invalid_grant", "token is not valid")
    return ResolvedCredential(
        api_key=api_key,
        client_id=str(payload["client_id"]),
        resource=str(payload["resource"]),
        scopes=scopes,
        expires_at=int(payload["exp"]),
        tool_permissions=_policy_from_payload(payload),
    )


def _policy_from_payload(payload: dict[str, Any]) -> ToolPermissionPolicy | None:
    raw = payload.get("tool_permissions")
    if isinstance(raw, dict):
        return ToolPermissionPolicy.from_dict(raw)
    return None


def _csrf_matches(expected: str | None, form_value: str | None, cookie_value: str | None) -> bool:
    if not expected or not form_value or not cookie_value:
        return False
    if len(form_value) != len(expected) or len(cookie_value) != len(expected):
        return False
    return hmac.compare_digest(form_value, expected) and hmac.compare_digest(cookie_value, expected)


async def _invoke_validate_key(validate_key: object, api_key: str) -> None:
    fn = validate_key
    while isinstance(fn, functools.partial):
        fn = fn.func
    try:
        if inspect.iscoroutinefunction(fn):
            result = validate_key(api_key)  # type: ignore[operator]
            if inspect.isawaitable(result):
                await result
            return
        await asyncio.to_thread(_call_sync, validate_key, api_key)
    except (InvalidApiKey, ValueError):
        raise
    except Exception:
        raise InvalidApiKey() from None


def _call_sync(validate_key: object, api_key: str) -> None:
    if not callable(validate_key):
        raise InvalidApiKey()
    validate_key(api_key)


async def _invoke_list_tools(list_tools: ListTools | None) -> Sequence[object]:
    if list_tools is None:
        return []
    result = list_tools()
    if inspect.isawaitable(result):
        result = await result
    if result is None:
        return []
    return list(result)


def _warn_reuse_once() -> None:
    global _reuse_warned
    if _reuse_warned:
        return
    _reuse_warned = True
    logger.warning(
        "refresh_token_rotation='reuse' disables refresh-token rotation for public clients. "
        "This compatibility switch is for clients that do not persist rotated refresh tokens "
        "(Kiro issue 11850). Leave it off unless you need that workaround."
    )
