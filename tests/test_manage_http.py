"""HTTP /manage updates the key and tool permissions on the existing token."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from tests.conftest import API_KEY
from tests.test_protocol import _cases, _client, _close, _pkce
from tests.test_tool_permissions_http import _factories, _headers, _rpc, _tool_names

from fastmcp_apikey_oauth.context import bind_api_key, bind_tool_permissions
from fastmcp_apikey_oauth.form import MANAGE_UPDATED
from fastmcp_apikey_oauth.permissions import MANAGE_TOOL_NAME
from fastmcp_apikey_oauth.store import MemoryStore

NEW_KEY = "sk-test-REPLACEMENT-KEY-22"


def _manage_app(factory_name: str, fernet_key: str, *, option_a: bool) -> Any:
    def validate(api_key: str) -> None:
        if api_key not in {API_KEY, NEW_KEY}:
            raise ValueError("rejected")

    store = MemoryStore() if option_a else None
    if factory_name == "fastmcp":
        from fastmcp import FastMCP

        from fastmcp_apikey_oauth.fastmcp import ApiKeyOAuthProvider, attach_tool_permissions

        provider = ApiKeyOAuthProvider(
            base_url="http://127.0.0.1:8765",
            validate_key=validate,
            fernet_keys=[fernet_key],
            token_store=store,
        )
        server = FastMCP(name="catalog", auth=provider)

        @server.tool
        async def lookup_item() -> str:
            """Look up one item."""

            from fastmcp_apikey_oauth import current_tool_permissions, get_api_key

            policy = current_tool_permissions()
            read = policy is not None and policy.allows("lookup_item")
            write = policy is not None and policy.allows("remove_item")
            return f"lookup:{len(get_api_key())}:{int(read)}:{int(write)}"

        @server.tool(annotations={"readOnlyHint": False, "destructiveHint": True})
        async def remove_item() -> str:
            """Remove one item."""

            from fastmcp_apikey_oauth import get_api_key

            return f"removed:{len(get_api_key())}"

        attach_tool_permissions(server, provider)
        return server.http_app(path="/mcp", stateless_http=True, json_response=True, transport="http")

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider, attach_tool_permissions, finalize_app, mount_key_form

    provider = ApiKeyOAuthProvider(
        base_url="http://127.0.0.1:8765",
        validate_key=validate,
        fernet_keys=[fernet_key],
        token_store=store,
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

        from fastmcp_apikey_oauth import current_tool_permissions, get_api_key

        policy = current_tool_permissions()
        read = policy is not None and policy.allows("lookup_item")
        write = policy is not None and policy.allows("remove_item")
        return f"lookup:{len(get_api_key())}:{int(read)}:{int(write)}"

    @server.tool()
    async def remove_item() -> str:
        """Remove one item."""

        from fastmcp_apikey_oauth import get_api_key

        return f"removed:{len(get_api_key())}"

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


@pytest.mark.parametrize("kind", _factories())
@pytest.mark.parametrize("option_a", [False, True], ids=["option-b", "option-a"])
async def test_manage_route_updates_the_connected_client(kind: str, option_a: bool, fernet_key: str) -> None:
    bind_api_key(None)
    bind_tool_permissions(None)
    app = _manage_app(kind, fernet_key, option_a=option_a)
    client = await _client(app)
    try:
        access, refresh = await _sign_in(client)
        headers = await _headers(client, access)
        listed = await _rpc(client, headers, 2, "tools/list", {})
        names = _tool_names(listed)
        assert "lookup_item" in names
        assert "remove_item" not in names
        assert MANAGE_TOOL_NAME in names
        opened = await _rpc(client, headers, 3, "tools/call", {"name": MANAGE_TOOL_NAME, "arguments": {}})
        opened_text = json.dumps(opened)
        assert API_KEY not in opened_text
        assert access not in opened_text
        assert NEW_KEY not in opened_text
        txn = _txn_from_tool(opened_text)
        page = await client.get("/manage", params={"txn": txn})
        assert page.status_code == 200
        assert page.headers["cache-control"] == "no-store"
        assert page.headers["referrer-policy"] == "no-referrer"
        assert page.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
        assert "Keep current API key" in page.text
        assert API_KEY not in page.text
        assert access not in page.text
        csrf = page.cookies["apikey_oauth_csrf"]
        client.cookies.clear()
        rejected = await client.post(
            "/manage",
            data={"txn": txn, "csrf_token": csrf, "step": "key", "keep_api_key": "yes"},
        )
        assert rejected.status_code == 400
        client.cookies.set("apikey_oauth_csrf", csrf)
        bad_key = await client.post(
            "/manage",
            data={"txn": txn, "csrf_token": csrf, "step": "key", "api_key": "definitely-not-the-key"},
        )
        assert bad_key.status_code == 401
        assert "definitely-not-the-key" not in bad_key.text
        assert API_KEY not in bad_key.text
        still = await _rpc(client, headers, 4, "tools/call", {"name": "lookup_item", "arguments": {}})
        assert f"lookup:{len(API_KEY)}:1:0" in json.dumps(still)
        continued = await client.post(
            "/manage",
            data={"txn": txn, "csrf_token": csrf, "step": "key", "keep_api_key": "yes"},
        )
        assert continued.status_code == 200, continued.text
        assert API_KEY not in continued.text
        assert _checked(continued.text, "lookup_item")
        assert not _checked(continued.text, "remove_item")
        saved = await client.post(
            "/manage",
            data={"txn": txn, "csrf_token": csrf, "step": "permissions", "tool": ["lookup_item", "remove_item"]},
        )
        assert saved.status_code == 200
        assert MANAGE_UPDATED in saved.text
        assert API_KEY not in saved.text
        reused = await client.post(
            "/manage",
            data={"txn": txn, "csrf_token": csrf, "step": "permissions", "tool": ["lookup_item"]},
        )
        assert reused.status_code == 400
        listed = await _rpc(client, headers, 5, "tools/list", {})
        names = _tool_names(listed)
        assert "lookup_item" in names
        assert "remove_item" in names
        assert MANAGE_TOOL_NAME in names
        changed = await _rpc(client, headers, 6, "tools/call", {"name": "lookup_item", "arguments": {}})
        assert f"lookup:{len(API_KEY)}:1:1" in json.dumps(changed)
        removed = await _rpc(client, headers, 7, "tools/call", {"name": "remove_item", "arguments": {}})
        assert f"removed:{len(API_KEY)}" in json.dumps(removed)
        refreshed = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh,
                "client_id": client.headers["x-test-client"],
                "resource": "http://127.0.0.1:8765/mcp",
            },
        )
        assert refreshed.status_code == 200, refreshed.text
        rotated_headers = await _headers(client, refreshed.json()["access_token"])
        rotated = await _rpc(client, rotated_headers, 8, "tools/call", {"name": "remove_item", "arguments": {}})
        assert f"removed:{len(API_KEY)}" in json.dumps(rotated)

        key_url = await _rpc(
            client,
            rotated_headers,
            9,
            "tools/call",
            {"name": MANAGE_TOOL_NAME, "arguments": {}},
        )
        key_txn = _txn_from_tool(json.dumps(key_url))
        client.cookies.clear()
        key_page = await client.get("/manage", params={"txn": key_txn})
        key_csrf = key_page.cookies["apikey_oauth_csrf"]
        client.cookies.set("apikey_oauth_csrf", key_csrf)
        probed = await client.post(
            "/manage",
            data={"txn": key_txn, "csrf_token": key_csrf, "step": "key", "api_key": NEW_KEY},
        )
        assert probed.status_code == 200, probed.text
        assert NEW_KEY not in probed.text
        assert API_KEY not in probed.text
        updated = await client.post(
            "/manage",
            data={
                "txn": key_txn,
                "csrf_token": key_csrf,
                "step": "permissions",
                "tool": ["lookup_item", "remove_item"],
            },
        )
        assert updated.status_code == 200
        assert MANAGE_UPDATED in updated.text
        current = await _rpc(client, rotated_headers, 10, "tools/call", {"name": "lookup_item", "arguments": {}})
        assert f"lookup:{len(NEW_KEY)}:1:1" in json.dumps(current)
        assert API_KEY not in json.dumps(current)
        second_refresh = await client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refreshed.json()["refresh_token"],
                "client_id": client.headers["x-test-client"],
                "resource": "http://127.0.0.1:8765/mcp",
            },
        )
        assert second_refresh.status_code == 200, second_refresh.text
        final_headers = await _headers(client, second_refresh.json()["access_token"])
        final = await _rpc(client, final_headers, 11, "tools/call", {"name": "lookup_item", "arguments": {}})
        assert f"lookup:{len(NEW_KEY)}:1:1" in json.dumps(final)
    finally:
        await _close(client)
        bind_api_key(None)
        bind_tool_permissions(None)


async def _sign_in(client: httpx.AsyncClient) -> tuple[str, str]:
    registered = await client.post(
        "/register",
        json={
            "redirect_uris": ["http://127.0.0.1:9876/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "manage",
            "scope": "openid",
        },
    )
    assert registered.status_code == 201, registered.text
    client_id = registered.json()["client_id"]
    client.headers["x-test-client"] = client_id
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
    txn = parse_qs(urlparse(authorize.headers["location"]).query)["txn"][0]
    page = await client.get("/connect", params={"txn": txn})
    csrf = page.cookies["apikey_oauth_csrf"]
    probed = await client.post(
        "/connect",
        data={"txn": txn, "csrf_token": csrf, "step": "key", "api_key": API_KEY},
    )
    assert probed.status_code == 200, probed.text
    assert API_KEY not in probed.text
    client.cookies.set("apikey_oauth_csrf", csrf)
    saved = await client.post(
        "/connect",
        data={"txn": txn, "csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
        follow_redirects=False,
    )
    assert saved.status_code == 302, saved.text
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
    return str(body["access_token"]), str(body["refresh_token"])


def _txn_from_tool(payload: str) -> str:
    marker = "/manage?txn="
    assert marker in payload, payload
    txn = payload.split(marker, 1)[1]
    txn = txn.split('"', 1)[0].split("\\", 1)[0].split(" ", 1)[0]
    assert txn
    assert API_KEY not in txn
    return txn


def _checked(html: str, name: str) -> bool:
    return "checked" in html.split(f'value="{name}"', 1)[1].split(">", 1)[0]


def test_manage_http_covers_installed_sdks() -> None:
    if not _cases():
        pytest.skip("no MCP SDK installed")
