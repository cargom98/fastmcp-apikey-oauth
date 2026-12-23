from __future__ import annotations

import asyncio
import hashlib
import os
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from tests.conftest import API_KEY, BASE_URL, accept_key

from fastmcp_apikey_oauth.client_ip import parse_trusted_proxies, resolve_client_ip
from fastmcp_apikey_oauth.config import RateLimit, RegistrationLimit, parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore, pkce_s256
from fastmcp_apikey_oauth.http import connect_handlers
from fastmcp_apikey_oauth.sqlite_store import SqliteTokenStore, stored_record_ids
from fastmcp_apikey_oauth.store import AuthorizationCodeRecord, PendingAuthorization, PendingManage


def _hash_id(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


async def _pending_txn(store: SqliteTokenStore, txn_id: str) -> None:
    now = datetime.now(UTC)
    await store.put_transaction(
        PendingAuthorization(
            txn_id=txn_id,
            client_id="client",
            client_name="Catalog",
            redirect_uri="http://127.0.0.1:9/callback",
            state=None,
            code_challenge="challenge",
            code_challenge_method="S256",
            resource=BASE_URL + "/mcp",
            scopes=["openid"],
            created_at=now,
            expires_at=now + timedelta(minutes=10),
        )
    )


async def test_sqlite_txn_and_manage_ids_are_hashed(tmp_path: Path, fernet_key: str) -> None:
    path = tmp_path / "db" / "tokens.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key])
    txn_id = "capability-txn-id-not-for-disk"
    manage_id = "capability-manage-id-not-for-disk"
    await _pending_txn(store, txn_id)
    now = datetime.now(UTC)
    await store.put_manage(
        PendingManage(
            txn_id=manage_id,
            grant_id="grant",
            client_id="client",
            created_at=now,
            expires_at=now + timedelta(minutes=10),
        )
    )
    assert stored_record_ids(path, "txn") == [_hash_id(txn_id)]
    assert stored_record_ids(path, "manage") == [_hash_id(manage_id)]
    blob = path.read_bytes()
    wal = Path(str(path) + "-wal")
    if wal.exists():
        blob += wal.read_bytes()
    assert txn_id.encode() not in blob
    assert manage_id.encode() not in blob
    loaded = await store.get_transaction(txn_id)
    assert loaded is not None and loaded.txn_id == txn_id
    managed = await store.get_manage(manage_id)
    assert managed is not None and managed.txn_id == manage_id
    store.close()


async def test_sqlite_directory_is_private_and_expired_rows_are_purged(tmp_path: Path, fernet_key: str) -> None:
    directory = tmp_path / "store"
    path = directory / "tokens.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key], cleanup_interval=0.2)
    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    await store.put_authorization_code(
        AuthorizationCodeRecord(
            code="expired-code",
            client_id="client",
            redirect_uri="http://127.0.0.1:9/callback",
            redirect_uri_provided_explicitly=True,
            scopes=["openid"],
            code_challenge="challenge",
            code_challenge_method="S256",
            resource=BASE_URL + "/mcp",
            expires_at=datetime.now(UTC) - timedelta(seconds=1),
            secret="ciphertext",
        )
    )
    wal = Path(str(path) + "-wal")
    shm = Path(str(path) + "-shm")
    if wal.exists():
        assert stat.S_IMODE(os.stat(wal).st_mode) == 0o600
    if shm.exists():
        assert stat.S_IMODE(os.stat(shm).st_mode) == 0o600
    await asyncio.sleep(0.6)
    conn = sqlite3.connect(path)
    try:
        remaining = conn.execute("SELECT COUNT(*) FROM records WHERE kind = ?", ("code",)).fetchone()
    finally:
        conn.close()
    assert remaining is not None and int(remaining[0]) == 0
    store.close()


async def test_registration_cap_and_unused_expiry(fernet_key: str) -> None:
    from mcp.server.auth.provider import RegistrationError
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    store_clients = RegistrationLimit(max_clients=1, unused_ttl=timedelta(seconds=1))
    provider = ApiKeyOAuthProvider(
        base_url=BASE_URL,
        validate_key=accept_key(),
        fernet_keys=[fernet_key],
        registration_limit=store_clients,
    )
    first = OAuthClientInformationFull(
        client_id="one",
        redirect_uris=[AnyUrl("http://127.0.0.1:9/callback")],
    )
    second = OAuthClientInformationFull(
        client_id="two",
        redirect_uris=[AnyUrl("http://127.0.0.1:9/callback")],
    )
    await provider.register_client(first)
    with pytest.raises(RegistrationError, match="registration limit"):
        await provider.register_client(second)
    await asyncio.sleep(1.1)
    assert await provider.get_client("one") is None
    await provider.register_client(second)
    assert await provider.get_client("two") is not None


def test_forwarded_headers_are_ignored_unless_the_proxy_is_trusted() -> None:
    trusted = parse_trusted_proxies(["127.0.0.1"])

    async def show(request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "default": resolve_client_ip(request),
                "trusted": resolve_client_ip(request, trusted),
            }
        )

    app = Starlette(routes=[Route("/", show)])

    async def scenario() -> None:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
            spoofed = await client.get("/", headers={"X-Forwarded-For": "203.0.113.9"})
            body = spoofed.json()
            assert body["default"] == "127.0.0.1"
            assert body["trusted"] == "203.0.113.9"

    asyncio.run(scenario())


async def test_trusted_proxy_rate_limits_the_real_client(fernet_key: str) -> None:
    def validate(api_key: str) -> None:
        raise ValueError("rejected")

    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=validate,
            fernet_keys=[fernet_key],
            rate_limit=RateLimit(max_failures=1, window=timedelta(minutes=10)),
            trusted_proxies=["127.0.0.1"],
        )
    )
    url = await core.begin_authorization(
        client_id="client",
        client_name="Catalog",
        redirect_uri="http://127.0.0.1:9/callback",
        registered_redirects=["http://127.0.0.1:9/callback"],
        redirect_uri_provided_explicitly=True,
        state=None,
        code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
        code_challenge_method="S256",
        resource=BASE_URL + "/mcp",
        scopes=["openid"],
    )
    txn = url.split("txn=", 1)[1]
    get_handler, post_handler = connect_handlers(core)
    app = Starlette(
        routes=[
            Route("/connect", get_handler, methods=["GET"]),
            Route("/connect", post_handler, methods=["POST"]),
        ]
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        page = await client.get("/connect", params={"txn": txn})
        csrf = page.cookies["apikey_oauth_csrf"]
        first = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "api_key": "wrong-key-value-0001"},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        assert first.status_code == 401
        blocked_same = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "api_key": "wrong-key-value-0001"},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        assert blocked_same.status_code == 429
        other = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "api_key": "wrong-key-value-0001"},
            headers={"X-Forwarded-For": "203.0.113.11"},
        )
        assert other.status_code == 401


async def test_untrusted_forwarded_header_does_not_split_the_limit(fernet_key: str) -> None:
    def validate(api_key: str) -> None:
        raise ValueError("rejected")

    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=validate,
            fernet_keys=[fernet_key],
            rate_limit=RateLimit(max_failures=1, window=timedelta(minutes=10)),
        )
    )
    url = await core.begin_authorization(
        client_id="client",
        client_name="Catalog",
        redirect_uri="http://127.0.0.1:9/callback",
        registered_redirects=["http://127.0.0.1:9/callback"],
        redirect_uri_provided_explicitly=True,
        state=None,
        code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
        code_challenge_method="S256",
        resource=BASE_URL + "/mcp",
        scopes=["openid"],
    )
    txn = url.split("txn=", 1)[1]
    get_handler, post_handler = connect_handlers(core)
    app = Starlette(
        routes=[
            Route("/connect", get_handler, methods=["GET"]),
            Route("/connect", post_handler, methods=["POST"]),
        ]
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        page = await client.get("/connect", params={"txn": txn})
        csrf = page.cookies["apikey_oauth_csrf"]
        first = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "api_key": "wrong-key-value-0001"},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        assert first.status_code == 401
        blocked = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "api_key": "wrong-key-value-0001"},
            headers={"X-Forwarded-For": "203.0.113.11"},
        )
        assert blocked.status_code == 429


async def test_register_and_authorize_are_rate_limited(fernet_key: str) -> None:
    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider, finalize_app, mount_key_form

    provider = ApiKeyOAuthProvider(
        base_url=BASE_URL,
        validate_key=accept_key(),
        fernet_keys=[fernet_key],
        rate_limit=RateLimit(register_max=1, authorize_max=1, window=timedelta(minutes=10)),
    )
    try:
        from mcp.server import MCPServer as Server
    except ImportError:
        from mcp.server.fastmcp import FastMCP as Server

    server = Server("catalog", auth_server_provider=provider, auth=provider.auth_settings())
    mount_key_form(server, provider)
    import inspect

    signature = inspect.signature(server.streamable_http_app)
    if "stateless_http" in signature.parameters:
        app = server.streamable_http_app(stateless_http=True, json_response=True)
    else:
        server.settings.stateless_http = True
        server.settings.json_response = True
        app = server.streamable_http_app()
    app = finalize_app(app, provider)
    payload = {
        "redirect_uris": ["http://127.0.0.1:9/callback"],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_name": "Catalog",
    }
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        if getattr(app.router, "lifespan_context", None) is not None:
            lifespan = app.router.lifespan_context(app)
            await lifespan.__aenter__()
        else:
            lifespan = None
        try:
            first = await client.post("/register", json=payload)
            assert first.status_code == 201, first.text
            second = await client.post("/register", json=payload)
            assert second.status_code == 429
            authorize = await client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": first.json()["client_id"],
                    "redirect_uri": "http://127.0.0.1:9/callback",
                    "code_challenge": pkce_s256("verifier-value-which-is-long-enough"),
                    "code_challenge_method": "S256",
                    "resource": BASE_URL + "/mcp",
                },
            )
            assert authorize.status_code in {302, 400}
            blocked = await client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": first.json()["client_id"],
                    "redirect_uri": "http://127.0.0.1:9/callback",
                    "code_challenge": pkce_s256("verifier-value-which-is-long-enough"),
                    "code_challenge_method": "S256",
                    "resource": BASE_URL + "/mcp",
                },
            )
            assert blocked.status_code == 429
        finally:
            if lifespan is not None:
                await lifespan.__aexit__(None, None, None)


async def test_sqlite_rate_limit_is_shared_across_store_instances(tmp_path: Path, fernet_key: str) -> None:
    path = tmp_path / "tokens.sqlite"
    first = SqliteTokenStore(path, fernet_keys=[fernet_key])
    second = SqliteTokenStore(path, fernet_keys=[fernet_key])
    limiter_a = first.rate_limiter()
    limiter_b = second.rate_limiter()
    now = 1_000_000.0
    await limiter_a.hit("signin", "203.0.113.10", window=600, now=now)
    retry = await limiter_b.retry_after("signin", "203.0.113.10", max_hits=1, window=600, now=now + 1)
    assert retry is not None
    first.close()
    second.close()


def test_default_registration_and_proxy_settings_keep_loopback_open() -> None:
    config = parse_provider_args(base_url=BASE_URL, validate_key=accept_key(), fernet_keys=["key"])
    assert config.trusted_proxies == ()
    assert config.registration_limit.max_clients == 256
    assert config.registration_limit.unused_ttl == timedelta(days=30)
    assert config.rate_limit.register_max == 30
    assert config.rate_limit.authorize_max == 60
    assert API_KEY
