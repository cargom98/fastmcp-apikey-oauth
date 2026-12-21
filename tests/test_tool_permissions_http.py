"""Two-step /connect and runtime enforcement on FastMCP 4.x and the official SDK."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from tests.conftest import API_KEY
from tests.test_protocol import _cases, _client, _close, _pkce

from fastmcp_apikey_oauth.context import bind_api_key, current_tool_permissions


def _permission_app(factory_name: str, fernet_key: str) -> Any:
    def validate(api_key: str) -> None:
        if api_key != API_KEY:
            raise ValueError("rejected")

    if factory_name == "fastmcp":
        from fastmcp import FastMCP

        from fastmcp_apikey_oauth.fastmcp import ApiKeyOAuthProvider, attach_tool_permissions

        provider = ApiKeyOAuthProvider(
            base_url="http://127.0.0.1:8765",
            validate_key=validate,
            fernet_keys=[fernet_key],
        )
        server = FastMCP(name="catalog", auth=provider)

        @server.tool
        async def lookup_item() -> str:
            """Look up one item."""

            policy = current_tool_permissions()
            allowed = policy is not None and policy.allows("lookup_item")
            return "lookup:" + ("yes" if allowed else "no")

        @server.tool(annotations={"readOnlyHint": False, "destructiveHint": True})
        async def remove_item() -> str:
            """Remove one item."""

            return "removed"

        attach_tool_permissions(server, provider)
        return server.http_app(path="/mcp", stateless_http=True, json_response=True, transport="http")

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider, attach_tool_permissions, finalize_app, mount_key_form

    provider = ApiKeyOAuthProvider(
        base_url="http://127.0.0.1:8765",
        validate_key=validate,
        fernet_keys=[fernet_key],
    )
    try:
        from mcp.server import MCPServer as Server
    except ImportError:
        from mcp.server.fastmcp import FastMCP as Server

    server = Server("catalog", auth_server_provider=provider, auth=provider.auth_settings())
    mount_key_form(server, provider)

    @server.tool()
    async def lookup_item() -> str:
        """Look up one item."""

        policy = current_tool_permissions()
        allowed = policy is not None and policy.allows("lookup_item")
        return "lookup:" + ("yes" if allowed else "no")

    @server.tool()
    async def remove_item() -> str:
        """Remove one item."""

        return "removed"

    attach_tool_permissions(server, provider)
    import inspect

    signature = inspect.signature(server.streamable_http_app)
    if "stateless_http" in signature.parameters:
        app = server.streamable_http_app(stateless_http=True, json_response=True)
    else:
        server.settings.stateless_http = True
        server.settings.json_response = True
        app = server.streamable_http_app()
    return finalize_app(app, provider)


def _factories() -> list[Any]:
    factories = []
    for case in _cases():
        name = case.id or ""
        if name == "fastmcp":
            factories.append(pytest.param("fastmcp", id="fastmcp"))
        else:
            factories.append(pytest.param("mcp", id="official-mcp"))
    return factories


async def _headers(client: httpx.AsyncClient, access_token: str) -> dict[str, str]:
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
    return headers


async def _rpc(
    client: httpx.AsyncClient,
    headers: dict[str, str],
    msg_id: int,
    method: str,
    params: dict[str, Any],
) -> Any:
    response = await client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params},
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize("kind", _factories())
async def test_http_two_step_permissions_are_enforced(kind: str, fernet_key: str) -> None:
    bind_api_key(None)
    app = _permission_app(kind, fernet_key)
    client = await _client(app)
    try:
        registered = await client.post(
            "/register",
            json={
                "redirect_uris": ["http://127.0.0.1:9876/callback"],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "client_name": "permissions",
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
        txn = parse_qs(connect.query)["txn"][0]
        page = await client.get("/connect", params={"txn": txn})
        csrf = page.cookies["apikey_oauth_csrf"]
        probed = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "step": "key", "api_key": API_KEY},
        )
        assert probed.status_code == 200, probed.text
        assert API_KEY not in probed.text
        assert API_KEY not in str(probed.url)
        assert 'value="lookup_item"' in probed.text
        assert 'value="remove_item"' in probed.text
        assert "checked" in probed.text.split('value="lookup_item"', 1)[1].split(">", 1)[0]
        assert "checked" not in probed.text.split('value="remove_item"', 1)[1].split(">", 1)[0]
        client.cookies.clear()
        rejected = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
        )
        assert rejected.status_code == 400
        client.cookies.set("apikey_oauth_csrf", csrf)
        saved = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
            follow_redirects=False,
        )
        assert saved.status_code == 302, saved.text
        assert API_KEY not in saved.headers["location"]
        code = parse_qs(urlparse(saved.headers["location"]).query)["code"][0]
        token_response = await client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://127.0.0.1:9876/callback",
                "client_id": client_id,
                "code_verifier": verifier,
                "resource": "http://127.0.0.1:8765/mcp",
            },
        )
        assert token_response.status_code == 200, token_response.text
        body = token_response.json()
        assert API_KEY not in token_response.text
        headers = await _headers(client, body["access_token"])
        listed = await _rpc(client, headers, 2, "tools/list", {})
        names = _tool_names(listed)
        assert "lookup_item" in names
        assert "remove_item" not in names
        called = await _rpc(client, headers, 3, "tools/call", {"name": "lookup_item", "arguments": {}})
        called_text = json.dumps(called)
        assert "lookup:yes" in called_text
        assert API_KEY not in called_text
        blocked = await _rpc(client, headers, 4, "tools/call", {"name": "remove_item", "arguments": {}})
        blocked_text = json.dumps(blocked)
        assert "removed" not in blocked_text
        assert "not permitted" in blocked_text.lower() or blocked.get("error")
        refreshed = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": body["refresh_token"],
                "client_id": client_id,
                "resource": "http://127.0.0.1:8765/mcp",
            },
        )
        assert refreshed.status_code == 200, refreshed.text
        headers = await _headers(client, refreshed.json()["access_token"])
        again = await _rpc(client, headers, 5, "tools/call", {"name": "lookup_item", "arguments": {}})
        assert "lookup:yes" in json.dumps(again)
        still_blocked = await _rpc(client, headers, 6, "tools/call", {"name": "remove_item", "arguments": {}})
        assert "removed" not in json.dumps(still_blocked)
    finally:
        await _close(client)
        bind_api_key(None)


def _tool_names(payload: Any) -> list[str]:
    result = payload.get("result", payload)
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        return []
    return [tool["name"] for tool in tools if isinstance(tool, dict) and isinstance(tool.get("name"), str)]


def test_factories_cover_installed_sdks() -> None:
    if importlib.util.find_spec("fastmcp") is None and importlib.util.find_spec("mcp") is None:
        pytest.skip("no MCP SDK installed")
    assert _factories()
    assert hashlib.sha256(API_KEY.encode()).hexdigest()
