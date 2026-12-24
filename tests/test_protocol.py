"""OAuth 2.1 protocol tests against the official SDK and standalone FastMCP.

GUI clients (Kiro, Cursor, VS Code, Claude Code, Claude Desktop, Windsurf) are
not installed in CI. Those checklist rows stay unverified. This module is the
generic OAuth 2.1 client: discovery, DCR, PKCE S256, resource, iss, and a tool
call that reads ``get_api_key()``.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import logging
import secrets
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from tests.conftest import API_KEY

from fastmcp_apikey_oauth.context import bind_api_key

KIRO_SCOPES = "openid email profile offline_access"


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return verifier, challenge


def _provider(fernet_key: str, *, store: Any = None) -> Any:
    if _use_fastmcp_provider.current == "fastmcp":
        from fastmcp_apikey_oauth.fastmcp import ApiKeyOAuthProvider
    else:
        from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    def validate(api_key: str) -> None:
        if api_key != API_KEY:
            raise ValueError("rejected")

    return ApiKeyOAuthProvider(
        base_url="http://127.0.0.1:8765",
        validate_key=validate,
        fernet_keys=[fernet_key],
        token_store=store,
    )


class _Flag:
    current = "mcp"


_use_fastmcp_provider = _Flag()


def _official_app(fernet_key: str, *, store: Any = None) -> Any:
    _use_fastmcp_provider.current = "mcp"
    from fastmcp_apikey_oauth.mcp import finalize_app, mount_key_form

    provider = _provider(fernet_key, store=store)
    try:
        from mcp.server import MCPServer as Server
    except ImportError:
        from mcp.server.fastmcp import FastMCP as Server

    server = Server(
        "catalog",
        auth_server_provider=provider,
        auth=provider.auth_settings(),
    )
    mount_key_form(server, provider)

    @server.tool()
    async def whoami() -> str:
        from fastmcp_apikey_oauth import get_api_key

        key = get_api_key()
        return "ok:" + hashlib.sha256(key.encode()).hexdigest()[:12]

    import inspect

    signature = inspect.signature(server.streamable_http_app)
    if "stateless_http" in signature.parameters:
        app = server.streamable_http_app(stateless_http=True, json_response=True)
    else:
        # mcp 1.x reads these from settings instead of streamable_http_app kwargs.
        server.settings.stateless_http = True
        server.settings.json_response = True
        app = server.streamable_http_app()
    finalized = finalize_app(app, provider)
    finalized._test_provider = provider  # type: ignore[attr-defined]
    return finalized


def _fastmcp_app(fernet_key: str, *, store: Any = None) -> Any:
    _use_fastmcp_provider.current = "fastmcp"
    from fastmcp import FastMCP

    provider = _provider(fernet_key, store=store)
    server = FastMCP(name="catalog", auth=provider)

    @server.tool
    async def whoami() -> str:
        from fastmcp_apikey_oauth import get_api_key

        key = get_api_key()
        return "ok:" + hashlib.sha256(key.encode()).hexdigest()[:12]

    app = server.http_app(path="/mcp", stateless_http=True, json_response=True, transport="http")
    app._test_provider = provider  # type: ignore[attr-defined]
    return app


def _cases() -> list[Any]:
    cases = []
    has_official = False
    try:
        import mcp.server  # noqa: F401

        has_official = True
    except ImportError:
        try:
            import mcp.server.fastmcp  # noqa: F401

            has_official = True
        except ImportError:
            pass
    if has_official:
        cases.append(pytest.param(_official_app, id="official-mcp"))
    if importlib.util.find_spec("fastmcp") is not None:
        cases.append(pytest.param(_fastmcp_app, id="fastmcp"))
    if not cases:
        pytest.skip("neither mcp nor fastmcp is installed")
    return cases


async def _client(app: Any) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765")
    await client.__aenter__()
    if getattr(app.router, "lifespan_context", None) is not None:
        client._lifespan = app.router.lifespan_context(app)  # type: ignore[attr-defined]
        await client._lifespan.__aenter__()  # type: ignore[attr-defined]
    return client


async def _close(client: httpx.AsyncClient) -> None:
    lifespan = getattr(client, "_lifespan", None)
    if lifespan is not None:
        await lifespan.__aexit__(None, None, None)
    await client.aclose()


async def _dance(client: httpx.AsyncClient, *, verifier_ok: bool = True, scopes: str = KIRO_SCOPES) -> dict[str, Any]:
    unauthenticated = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers={"accept": "application/json, text/event-stream"},
    )
    assert unauthenticated.status_code == 401
    www = unauthenticated.headers["www-authenticate"]
    assert "resource_metadata=" in www

    prm = await client.get("/.well-known/oauth-protected-resource/mcp")
    assert prm.status_code == 200
    prm_body = prm.json()
    assert prm_body["resource"] == "http://127.0.0.1:8765/mcp"
    assert prm_body["authorization_servers"] == ["http://127.0.0.1:8765"]
    assert "offline_access" not in json.dumps(prm_body.get("scopes_supported"))

    metadata = await client.get("/.well-known/oauth-authorization-server")
    assert metadata.status_code == 200
    meta = metadata.json()
    assert meta["issuer"] == "http://127.0.0.1:8765"
    assert meta["issuer"] == prm_body["authorization_servers"][0]
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert "offline_access" not in (meta.get("scopes_supported") or [])
    assert "none" in meta["token_endpoint_auth_methods_supported"]
    assert meta["registration_endpoint"].endswith("/register")
    assert str(meta["revocation_endpoint"]).endswith("/revoke")

    registered = await client.post(
        "/register",
        json={
            "redirect_uris": ["http://127.0.0.1:9876/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "generic-test",
            "scope": scopes,
        },
    )
    assert registered.status_code == 201, registered.text
    client_info = registered.json()
    assert not client_info.get("client_secret")
    client_id = client_info["client_id"]

    verifier, challenge = _pkce()
    authorize = await client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "xyz",
            "scope": scopes,
            "resource": "http://127.0.0.1:8765/mcp",
        },
        follow_redirects=False,
    )
    assert authorize.status_code == 302, authorize.text
    connect = urlparse(authorize.headers["location"])
    assert connect.path == "/connect"
    page = await client.get(connect.path, params={"txn": parse_qs(connect.query)["txn"][0]})
    assert page.status_code == 200
    assert "127.0.0.1" in page.text
    csrf = page.cookies["apikey_oauth_csrf"]
    posted = await client.post(
        "/connect",
        data={
            "txn": parse_qs(connect.query)["txn"][0],
            "csrf_token": csrf,
            "api_key": API_KEY,
        },
        follow_redirects=False,
    )
    assert posted.status_code == 302, posted.text
    callback = urlparse(posted.headers["location"])
    query = parse_qs(callback.query)
    assert query["iss"] == ["http://127.0.0.1:8765"]
    assert query["state"] == ["xyz"]
    assert API_KEY not in posted.headers["location"]
    code = query["code"][0]

    missing = await client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "client_id": client_id,
            "resource": "http://127.0.0.1:8765/mcp",
        },
    )
    assert missing.status_code in {400, 401}
    assert missing.json()["error"] in {"invalid_grant", "invalid_request"}

    bad = await client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "client_id": client_id,
            "code_verifier": "definitely-not-the-verifier-value",
            "resource": "http://127.0.0.1:8765/mcp",
        },
    )
    assert bad.status_code in {400, 401}
    assert bad.json()["error"] == "invalid_grant"

    token_response = await client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "client_id": client_id,
            "code_verifier": verifier if verifier_ok else "nope",
            "resource": "http://127.0.0.1:8765/mcp",
        },
    )
    assert token_response.status_code == 200, token_response.text
    body = token_response.json()
    assert body["token_type"].lower() == "bearer"
    assert body["refresh_token"]
    assert API_KEY not in token_response.text
    body["client_id"] = client_id
    return body


async def _call_tool(client: httpx.AsyncClient, access_token: str) -> str:
    headers = {
        "authorization": f"Bearer {access_token}",
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
    }
    initialized = await client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "generic", "version": "0"},
            },
        },
    )
    assert initialized.status_code == 200, initialized.text
    session = initialized.headers.get("mcp-session-id")
    if session:
        headers["mcp-session-id"] = session
    await client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    called = await client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "whoami", "arguments": {}},
        },
    )
    assert called.status_code == 200, called.text
    payload = called.json()
    text = json.dumps(payload)
    assert API_KEY not in text
    return text


@pytest.mark.parametrize("factory", _cases())
async def test_oauth_discovery_dcr_pkce_and_tool_call(
    factory: Callable[..., Any],
    fernet_key: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    bind_api_key(None)
    app = factory(fernet_key)
    client = await _client(app)
    try:
        with caplog.at_level(logging.DEBUG, logger="fastmcp_apikey_oauth"):
            tokens = await _dance(client)
            text = await _call_tool(client, tokens["access_token"])
        digest = hashlib.sha256(API_KEY.encode()).hexdigest()[:12]
        assert digest in text
        assert API_KEY not in caplog.text
        refreshed = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": tokens["client_id"],
            },
        )
        assert refreshed.status_code == 200, refreshed.text
        rotated = refreshed.json()["refresh_token"]
        assert rotated != tokens["refresh_token"]
        grace = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": tokens["client_id"],
            },
        )
        assert grace.status_code == 200, grace.text
        assert grace.json()["refresh_token"] == rotated
    finally:
        await _close(client)
        bind_api_key(None)


@pytest.mark.parametrize("factory", _cases())
async def test_redirect_mismatch_and_bad_pkce_method(factory: Callable[..., Any], fernet_key: str) -> None:
    app = factory(fernet_key)
    client = await _client(app)
    try:
        registered = await client.post(
            "/register",
            json={
                "redirect_uris": ["http://127.0.0.1:9876/callback"],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        assert registered.status_code == 201, registered.text
        client_id = registered.json()["client_id"]
        mismatched = await client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": "http://localhost:9876/callback",
                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                "code_challenge_method": "S256",
                "resource": "http://127.0.0.1:8765/mcp",
            },
        )
        assert mismatched.status_code == 400
        assert "redirect" in mismatched.text.lower()
        plain = await client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": "http://127.0.0.1:9876/callback",
                "code_challenge": "plain-challenge",
                "code_challenge_method": "plain",
                "resource": "http://127.0.0.1:8765/mcp",
            },
            follow_redirects=False,
        )
        # A valid client and redirect receive the error on the redirect, not as a 400 page.
        assert plain.status_code in {302, 400}
        if plain.status_code == 302:
            assert "error=" in plain.headers["location"]
            assert "code=" not in parse_qs(urlparse(plain.headers["location"]).query)
        remote = await client.post(
            "/register",
            json={
                "redirect_uris": ["http://example.com/callback"],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        assert remote.status_code == 400
    finally:
        await _close(client)


@pytest.mark.parametrize("factory", _cases())
async def test_option_a_end_to_end(factory: Callable[..., Any], fernet_key: str) -> None:
    from fastmcp_apikey_oauth.store import MemoryStore

    store = MemoryStore()
    app = factory(fernet_key, store=store)
    client = await _client(app)
    try:
        tokens = await _dance(client, scopes="openid email profile offline_access")
        text = await _call_tool(client, tokens["access_token"])
        assert API_KEY not in text
        dumped = json.dumps(
            {
                "access": [record.secret for record in store._access.values()],
                "refresh": [record.secret for record in store._refresh.values()],
            }
        )
        assert API_KEY not in dumped
    finally:
        await _close(client)


def test_access_token_claims_do_not_contain_the_key(fernet_key: str) -> None:
    import asyncio

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    provider = ApiKeyOAuthProvider(
        base_url="http://127.0.0.1:8765",
        validate_key=lambda api_key: None if api_key == API_KEY else (_ for _ in ()).throw(ValueError("no")),
        fernet_keys=[fernet_key],
    )

    async def scenario() -> None:
        from fastmcp_apikey_oauth.core import pkce_s256

        url = await provider._state.core.begin_authorization(
            client_id="c",
            client_name="n",
            redirect_uri="http://127.0.0.1:9/cb",
            registered_redirects=["http://127.0.0.1:9/cb"],
            redirect_uri_provided_explicitly=True,
            state=None,
            code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
            code_challenge_method="S256",
            resource="http://127.0.0.1:8765/mcp",
            scopes=["openid"],
        )
        txn = url.split("txn=", 1)[1]
        rendered = await provider._state.core.render_connect(txn)
        submitted = await provider._state.core.submit_key(
            txn_id=txn,
            api_key=API_KEY,
            form_csrf=rendered.csrf_token,
            cookie_csrf=rendered.csrf_token,
            client_ip="127.0.0.1",
            api_key_in_query=False,
        )
        assert submitted.redirect_url is not None
        code = submitted.redirect_url.split("code=")[1].split("&")[0]
        issued = await provider._state.core.exchange_code(
            code=code,
            client_id="c",
            code_verifier="verifier-value-which-is-long-enough",
            redirect_uri="http://127.0.0.1:9/cb",
        )
        token = await provider.load_access_token(issued.access_token)
        assert token is not None
        dumped = token.model_dump_json()
        assert API_KEY not in dumped
        assert API_KEY not in json.dumps(token.claims)

    try:
        from mcp.server.auth.provider import AccessToken  # noqa: F401
    except ImportError:
        pytest.skip("mcp is not installed")
    asyncio.run(scenario())


def test_adapter_exchange_without_a_token_request_fails_closed(fernet_key: str) -> None:
    import asyncio

    from fastmcp_apikey_oauth.core import pkce_s256
    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    provider = ApiKeyOAuthProvider(
        base_url="http://127.0.0.1:8765",
        validate_key=lambda api_key: None if api_key == API_KEY else (_ for _ in ()).throw(ValueError("no")),
        fernet_keys=[fernet_key],
    )

    async def scenario() -> None:
        from mcp.server.auth.provider import TokenError
        from mcp.shared.auth import OAuthClientInformationFull
        from pydantic import AnyUrl

        url = await provider._state.core.begin_authorization(
            client_id="c",
            client_name="n",
            redirect_uri="http://127.0.0.1:9/cb",
            registered_redirects=["http://127.0.0.1:9/cb"],
            redirect_uri_provided_explicitly=True,
            state=None,
            code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
            code_challenge_method="S256",
            resource="http://127.0.0.1:8765/mcp",
            scopes=["openid"],
        )
        txn = url.split("txn=", 1)[1]
        rendered = await provider._state.core.render_connect(txn)
        submitted = await provider._state.core.submit_key(
            txn_id=txn,
            api_key=API_KEY,
            form_csrf=rendered.csrf_token,
            cookie_csrf=rendered.csrf_token,
            client_ip="127.0.0.1",
            api_key_in_query=False,
        )
        assert submitted.redirect_url is not None
        code = submitted.redirect_url.split("code=")[1].split("&")[0]
        client = OAuthClientInformationFull(
            client_id="c",
            redirect_uris=[AnyUrl("http://127.0.0.1:9/cb")],
        )
        loaded = await provider.load_authorization_code(client, code)
        assert loaded is not None
        with pytest.raises(TokenError) as raised:
            await provider.exchange_authorization_code(client, loaded)
        assert raised.value.error == "invalid_grant"
        assert raised.value.error_description == "PKCE verification failed"
        still = await provider.load_authorization_code(client, code)
        assert still is not None

    try:
        from mcp.server.auth.provider import AccessToken  # noqa: F401
    except ImportError:
        pytest.skip("mcp is not installed")
    asyncio.run(scenario())


async def _code_from_dance(client: httpx.AsyncClient) -> tuple[str, str, str]:
    registered = await client.post(
        "/register",
        json={
            "redirect_uris": ["http://127.0.0.1:9876/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "generic-test",
            "scope": "openid",
        },
    )
    assert registered.status_code == 201, registered.text
    client_id = registered.json()["client_id"]
    verifier, challenge = _pkce()
    authorize = await client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "xyz",
            "scope": "openid",
            "resource": "http://127.0.0.1:8765/mcp",
        },
        follow_redirects=False,
    )
    assert authorize.status_code == 302, authorize.text
    connect = urlparse(authorize.headers["location"])
    page = await client.get(connect.path, params={"txn": parse_qs(connect.query)["txn"][0]})
    csrf = page.cookies["apikey_oauth_csrf"]
    posted = await client.post(
        "/connect",
        data={
            "txn": parse_qs(connect.query)["txn"][0],
            "csrf_token": csrf,
            "api_key": API_KEY,
        },
        follow_redirects=False,
    )
    assert posted.status_code == 302, posted.text
    code = parse_qs(urlparse(posted.headers["location"]).query)["code"][0]
    return client_id, code, verifier


@pytest.mark.parametrize("factory", _cases())
async def test_token_request_redirect_and_resource_binding(factory: Callable[..., Any], fernet_key: str) -> None:
    app = factory(fernet_key)
    client = await _client(app)
    try:
        client_id, code, verifier = await _code_from_dance(client)
        mismatched_redirect = await client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://127.0.0.1:9876/other",
                "client_id": client_id,
                "code_verifier": verifier,
                "resource": "http://127.0.0.1:8765/mcp",
            },
        )
        assert mismatched_redirect.status_code in {400, 401}
        assert mismatched_redirect.json()["error"] in {"invalid_grant", "invalid_request"}

        missing_redirect = await client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": client_id,
                "code_verifier": verifier,
                "resource": "http://127.0.0.1:8765/mcp",
            },
        )
        assert missing_redirect.status_code in {400, 401}
        assert missing_redirect.json()["error"] in {"invalid_grant", "invalid_request"}

        mismatched_resource = await client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://127.0.0.1:9876/callback",
                "client_id": client_id,
                "code_verifier": verifier,
                "resource": "http://127.0.0.1:8765/other",
            },
        )
        assert mismatched_resource.status_code in {400, 401}
        assert mismatched_resource.json()["error"] in {"invalid_grant", "invalid_request", "invalid_target"}

        omitted_resource = await client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://127.0.0.1:9876/callback",
                "client_id": client_id,
                "code_verifier": verifier,
            },
        )
        assert omitted_resource.status_code == 200, omitted_resource.text
        assert omitted_resource.json()["access_token"]
    finally:
        await _close(client)


async def _revoke(
    client: httpx.AsyncClient,
    *,
    token: str,
    client_id: str,
    hint: str = "access_token",
) -> httpx.Response:
    response = await client.post(
        "/revoke",
        data={"token": token, "client_id": client_id, "token_type_hint": hint},
    )
    assert API_KEY not in response.text
    assert token not in response.text
    return response


def _mcp_json(response: httpx.Response) -> dict[str, Any]:
    text = response.text
    if "data:" in text:
        for line in text.splitlines():
            if line.startswith("data:"):
                loaded = json.loads(line[5:].strip())
                assert isinstance(loaded, dict)
                return loaded
        raise AssertionError(text)
    loaded = response.json()
    assert isinstance(loaded, dict)
    return loaded


async def _mcp_discover(client: httpx.AsyncClient, access_token: str | None) -> httpx.Response:
    headers = {
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
        "mcp-protocol-version": "2026-07-28",
        "mcp-method": "server/discover",
    }
    if access_token is not None:
        headers["authorization"] = f"Bearer {access_token}"
    return await client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {"name": "generic", "version": "0"},
                    "io.modelcontextprotocol/clientCapabilities": {},
                }
            },
        },
    )


async def _mcp_initialize_status(client: httpx.AsyncClient, access_token: str) -> int:
    initialized = await client.post(
        "/mcp",
        headers={
            "authorization": f"Bearer {access_token}",
            "accept": "application/json, text/event-stream",
            "content-type": "application/json",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "generic", "version": "0"},
            },
        },
    )
    return initialized.status_code


def _token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def _option_b_jti(fernet_key: str, token: str) -> str:
    from fastmcp_apikey_oauth.crypto import FernetSecretBox

    payload = FernetSecretBox([fernet_key]).decrypt_json(token)
    assert payload is not None
    jti = payload.get("jti")
    assert isinstance(jti, str) and jti
    return jti


@pytest.mark.parametrize("factory", _cases())
async def test_server_discover_is_clean_for_sdk_2_or_legacy_fallback(
    factory: Callable[..., Any],
    fernet_key: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from fastmcp_apikey_oauth.discovery import sdk_answers_discover

    app = factory(fernet_key)
    client = await _client(app)
    try:
        denied = await _mcp_discover(client, None)
        assert denied.status_code == 401
        tokens = await _dance(client)
        with caplog.at_level(logging.WARNING):
            discovered = await _mcp_discover(client, tokens["access_token"])
        assert discovered.status_code == 200, discovered.text
        payload = _mcp_json(discovered)
        assert API_KEY not in discovered.text
        assert tokens["access_token"] not in discovered.text
        if sdk_answers_discover():
            result = payload.get("result")
            assert isinstance(result, dict)
            assert "2026-07-28" in result.get("supportedVersions", [])
        else:
            error = payload.get("error")
            assert isinstance(error, dict)
            assert error.get("code") == -32601
            assert "validation errors for ClientRequest" not in caplog.text
            assert "Failed to validate request" not in caplog.text
        initialized = await _mcp_initialize_status(client, tokens["access_token"])
        assert initialized == 200
    finally:
        await _close(client)


@pytest.mark.parametrize("factory", _cases())
async def test_metadata_advertises_revocation_endpoint(factory: Callable[..., Any], fernet_key: str) -> None:
    app = factory(fernet_key)
    client = await _client(app)
    try:
        metadata = await client.get("/.well-known/oauth-authorization-server")
        assert metadata.status_code == 200
        meta = metadata.json()
        assert str(meta["revocation_endpoint"]).endswith("/revoke")
        openid = await client.get("/.well-known/openid-configuration")
        assert openid.status_code == 200
        assert str(openid.json()["revocation_endpoint"]).endswith("/revoke")
        missing = await client.post("/revoke", data={"token": "unused"})
        assert missing.status_code in {400, 401}
        assert API_KEY not in missing.text
    finally:
        await _close(client)


@pytest.mark.parametrize("factory", _cases())
async def test_revoke_option_a_deletes_the_grant(
    factory: Callable[..., Any],
    fernet_key: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from fastmcp_apikey_oauth.store import MemoryStore

    store = MemoryStore()
    app = factory(fernet_key, store=store)
    client = await _client(app)
    try:
        with caplog.at_level(logging.DEBUG, logger="fastmcp_apikey_oauth"):
            tokens = await _dance(client)
            assert await _mcp_initialize_status(client, tokens["access_token"]) == 200
            revoked = await _revoke(client, token=tokens["access_token"], client_id=tokens["client_id"])
        assert revoked.status_code == 200, revoked.text
        assert await store.get_access_token(_token_digest(tokens["access_token"])) is None
        assert await store.peek_refresh_token(_token_digest(tokens["refresh_token"])) is None
        assert await _mcp_initialize_status(client, tokens["access_token"]) == 401
        refreshed = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": tokens["client_id"],
            },
        )
        assert refreshed.status_code in {400, 401}
        assert API_KEY not in caplog.text
        assert tokens["access_token"] not in caplog.text
        assert tokens["refresh_token"] not in caplog.text
    finally:
        await _close(client)


@pytest.mark.parametrize("factory", _cases())
async def test_revoke_option_b_records_the_jti(
    factory: Callable[..., Any],
    fernet_key: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = factory(fernet_key)
    client = await _client(app)
    try:
        with caplog.at_level(logging.DEBUG, logger="fastmcp_apikey_oauth"):
            tokens = await _dance(client)
            access_jti = _option_b_jti(fernet_key, tokens["access_token"])
            refresh_jti = _option_b_jti(fernet_key, tokens["refresh_token"])
            revoked = await _revoke(client, token=tokens["access_token"], client_id=tokens["client_id"])
        assert revoked.status_code == 200, revoked.text
        store = app._test_provider._state.core.store
        assert await store.jti_denied(access_jti)
        assert await store.jti_denied(refresh_jti)
        assert await _mcp_initialize_status(client, tokens["access_token"]) == 401
        refreshed = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": tokens["client_id"],
            },
        )
        assert refreshed.status_code in {400, 401}
        assert API_KEY not in caplog.text
        assert tokens["access_token"] not in caplog.text
    finally:
        await _close(client)


@pytest.mark.parametrize("factory", _cases())
async def test_revoke_survives_sqlite_reopen(
    factory: Callable[..., Any],
    fernet_key: str,
    tmp_path: Any,
) -> None:
    from pathlib import Path

    from fastmcp_apikey_oauth.sqlite_store import SqliteTokenStore

    path = Path(tmp_path) / "tokens.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key])
    app = factory(fernet_key, store=store)
    client = await _client(app)
    try:
        tokens = await _dance(client)
        revoked = await _revoke(client, token=tokens["access_token"], client_id=tokens["client_id"])
        assert revoked.status_code == 200, revoked.text
        assert await store.get_access_token(_token_digest(tokens["access_token"])) is None
    finally:
        await _close(client)
        store.close()

    restored = SqliteTokenStore(path, fernet_keys=[fernet_key])
    restarted = factory(fernet_key, store=restored)
    client = await _client(restarted)
    try:
        assert await _mcp_initialize_status(client, tokens["access_token"]) == 401
        refreshed = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": tokens["client_id"],
            },
        )
        assert refreshed.status_code in {400, 401}
        metadata = await client.get("/.well-known/oauth-authorization-server")
        assert str(metadata.json()["revocation_endpoint"]).endswith("/revoke")
    finally:
        await _close(client)
        restored.close()


@pytest.mark.parametrize("which", ["official-mcp", "fastmcp"])
async def test_option_b_revocation_survives_sqlite_reopen(
    which: str,
    fernet_key: str,
    tmp_path: Any,
) -> None:
    from pathlib import Path

    from fastmcp_apikey_oauth.sqlite_store import SqliteTokenStore

    if which == "official-mcp":
        try:
            import mcp.server  # noqa: F401
        except ImportError:
            try:
                import mcp.server.fastmcp  # noqa: F401
            except ImportError:
                pytest.skip("mcp is not installed")
        factory = _official_app
    else:
        if importlib.util.find_spec("fastmcp") is None:
            pytest.skip("fastmcp is not installed")
        factory = _fastmcp_app

    path = Path(tmp_path) / "option-b.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key])
    app, provider = _option_b_sqlite_app(factory, fernet_key, store)
    client = await _client(app)
    try:
        tokens = await _dance(client)
        access_jti = _option_b_jti(fernet_key, tokens["access_token"])
        refresh_jti = _option_b_jti(fernet_key, tokens["refresh_token"])
        revoked = await _revoke(client, token=tokens["access_token"], client_id=tokens["client_id"])
        assert revoked.status_code == 200, revoked.text
        assert await store.jti_denied(access_jti)
        assert await store.jti_denied(refresh_jti)
        blob = path.read_bytes()
        wal = Path(str(path) + "-wal")
        if wal.exists():
            blob += wal.read_bytes()
        assert API_KEY.encode() not in blob
        assert tokens["access_token"].encode() not in blob
        assert tokens["refresh_token"].encode() not in blob
    finally:
        await _close(client)
        store.close()

    restored = SqliteTokenStore(path, fernet_keys=[fernet_key])
    restarted, _provider_again = _option_b_sqlite_app(factory, fernet_key, restored)
    client = await _client(restarted)
    try:
        assert await restored.jti_denied(access_jti)
        assert await restored.jti_denied(refresh_jti)
        assert await _mcp_initialize_status(client, tokens["access_token"]) == 401
        loaded = await _provider_again.load_access_token(tokens["access_token"])
        assert loaded is None
        refreshed = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": tokens["client_id"],
            },
        )
        assert refreshed.status_code in {400, 401}
    finally:
        await _close(client)
        restored.close()


def _option_b_sqlite_app(factory: Callable[..., Any], fernet_key: str, store: Any) -> tuple[Any, Any]:
    """Build an Option B app whose denylist lives in ``store``.

    Passing ``token_store`` to the provider selects Option A. Option B keeps
    Fernet-wrapped tokens, so the SQLite store is attached after construction
    and used for codes, clients, and the ``jti`` denylist.
    """

    app = factory(fernet_key)
    provider = app._test_provider
    provider._state.core.store = store
    return app, provider
