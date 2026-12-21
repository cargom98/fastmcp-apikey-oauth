"""Dark connect/manage pages, CSP nonces, password toggles, and JSON Step 1."""

from __future__ import annotations

import json
import sys
import threading

import httpx
import pytest
from starlette.applications import Starlette
from starlette.routing import Route
from tests.conftest import API_KEY, BASE_URL
from tests.test_manage import _issued
from tests.test_permissions import _permission_core, _txn
from tests.test_stdio_cli import ENV_VAR, SERVICE, MemoryKeyring, _fake_mcp_command

from fastmcp_apikey_oauth.config import FormOptions
from fastmcp_apikey_oauth.form import (
    KEY_REJECTED,
    PROBE_FAILED,
    connect_page,
    manage_key_page,
    message_page,
    permissions_page,
    stdio_connect_page,
    stdio_connected_page,
    updated_page,
)
from fastmcp_apikey_oauth.http import connect_handlers, manage_handlers
from fastmcp_apikey_oauth.permissions import ToolInfo
from fastmcp_apikey_oauth.stdio import prompt_for_stdio_connect

WRONG_KEY = "sk-wrong-VERY-UNIQUE-KEY-aa11"
SECOND_ENV = "OTHER_API_KEY"
JSON_ACCEPT = {"Accept": "application/json"}


def _nonce(html: str) -> str:
    return html.split('<script nonce="', 1)[1].split('"', 1)[0]


def _assert_csp(headers: httpx.Headers, nonce: str) -> None:
    csp = headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "style-src 'unsafe-inline'" in csp
    assert f"script-src 'nonce-{nonce}'" in csp
    assert "connect-src 'self'" in csp
    assert "img-src 'none'" in csp
    assert headers["cache-control"] == "no-store"


def _assert_dark_page(html: str) -> None:
    assert "#0b0f17" in html
    assert "#121826" in html
    assert "rgba(148, 163, 184, 0.16)" in html
    assert "#f8fafc" in html
    assert "#94a3b8" in html
    assert '"Inter", ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif' in html
    assert '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace' in html
    assert "<svg" in html
    assert "fmcp-logo-grad" in html
    assert 'class="logo"' in html
    assert "fonts.googleapis.com" not in html
    assert "cdn." not in html


def _assert_secret_toggle(html: str, *, count: int) -> None:
    assert html.count('type="password"') == count
    assert html.count('class="toggle-secret"') == count
    assert html.count('aria-label="Show value"') == count
    assert html.count('aria-pressed="false"') == count
    assert html.count('autocomplete="off"') >= count
    assert html.count('autocapitalize="off"') == count
    assert html.count('spellcheck="false"') == count
    assert 'type="button"' in html
    assert API_KEY not in html
    assert WRONG_KEY not in html


def test_stdio_page_renders_dark_theme_logo_and_independent_toggles() -> None:
    html = stdio_connect_page(
        service_name=SERVICE,
        env_var=[ENV_VAR, SECOND_ENV],
        command="python fake.py",
        csrf_token="csrf-token",
        nonce="page-nonce",
    )
    _assert_dark_page(html)
    _assert_secret_toggle(html, count=2)
    assert 'id="secret-0"' in html
    assert 'id="secret-1"' in html
    assert 'data-target="secret-0"' in html
    assert 'data-target="secret-1"' in html
    assert 'data-ajax="step1"' in html
    assert 'id="back-to-keys"' in html
    nonce = _nonce(html)
    assert nonce == "page-nonce"
    connected = stdio_connected_page()
    _assert_dark_page(connected)


def test_http_pages_render_toggles_and_completion_logo() -> None:
    connect = connect_page(
        form=FormOptions(),
        txn_id="txn",
        csrf_token="csrf",
        client_name="Catalog",
        redirect_uri="http://127.0.0.1:9/callback",
        nonce="n1",
        two_step=True,
    )
    manage = manage_key_page(txn_id="txn", csrf_token="csrf", nonce="n2", two_step=True)
    permissions = permissions_page(
        tools=[ToolInfo("lookup_item", "Look up", "read"), ToolInfo("remove_item", "Remove", "write")],
        csrf_token="csrf",
        nonce="n3",
        txn_id="txn",
    )
    for html in (connect, manage, permissions, updated_page(), message_page("Sign-in expired.")):
        _assert_dark_page(html)
    _assert_secret_toggle(connect, count=1)
    _assert_secret_toggle(manage, count=1)
    assert "badge read" in permissions
    assert "badge write" in permissions
    assert API_KEY not in permissions


def _connect_app(core: object) -> Starlette:
    get_handler, post_handler = connect_handlers(core)  # type: ignore[arg-type]
    return Starlette(
        routes=[
            Route("/connect", get_handler, methods=["GET"]),
            Route("/connect", post_handler, methods=["POST"]),
        ]
    )


def _manage_app(core: object) -> Starlette:
    get_handler, post_handler = manage_handlers(core)  # type: ignore[arg-type]
    return Starlette(
        routes=[
            Route("/manage", get_handler, methods=["GET"]),
            Route("/manage", post_handler, methods=["POST"]),
        ]
    )


async def test_http_connect_csp_json_step1_and_html_fallback(fernet_key: str) -> None:
    core = _permission_core(fernet_key)
    txn = await _txn(core)
    app = _connect_app(core)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        page = await client.get("/connect", params={"txn": txn})
        nonce = _nonce(page.text)
        _assert_csp(page.headers, nonce)
        _assert_dark_page(page.text)
        _assert_secret_toggle(page.text, count=1)
        csrf = page.cookies["apikey_oauth_csrf"]
        failed = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "step": "key", "api_key": WRONG_KEY},
            headers=JSON_ACCEPT,
        )
        assert failed.status_code == 400
        assert failed.headers["content-type"].startswith("application/json")
        payload = failed.json()
        assert payload["ok"] is False
        assert payload["error"] == KEY_REJECTED
        assert WRONG_KEY not in failed.text
        assert API_KEY not in failed.text
        probed = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "step": "key", "api_key": API_KEY},
            headers=JSON_ACCEPT,
        )
        assert probed.status_code == 200
        body = probed.json()
        assert body["ok"] is True
        assert body["step"] == "permissions"
        names = {tool["name"]: tool for tool in body["tools"]}
        assert names["lookup_item"]["category"] == "read"
        assert names["lookup_item"]["enabled"] is True
        assert names["remove_item"]["category"] == "write"
        assert names["remove_item"]["enabled"] is False
        assert API_KEY not in probed.text
        assert WRONG_KEY not in json.dumps(body)
        saved = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
        )
        assert saved.status_code == 302
        assert API_KEY not in saved.headers["location"]

    core_html = _permission_core(fernet_key)
    txn_html = await _txn(core_html)
    app_html = _connect_app(core_html)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_html), base_url=BASE_URL) as client:
        page = await client.get("/connect", params={"txn": txn_html})
        csrf = page.cookies["apikey_oauth_csrf"]
        probed = await client.post(
            "/connect",
            data={"txn": txn_html, "csrf_token": csrf, "step": "key", "api_key": API_KEY},
        )
        assert probed.status_code == 200
        assert "text/html" in probed.headers["content-type"]
        assert "Choose tool permissions" in probed.text
        assert API_KEY not in probed.text
        saved = await client.post(
            "/connect",
            data={"txn": txn_html, "csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
        )
        assert saved.status_code == 302


async def test_http_manage_json_step1_and_html_fallback(fernet_key: str) -> None:
    core, issued = await _issued(fernet_key, option_a=True)
    url = await core.create_manage_url(issued.access_token)
    assert url is not None
    txn = url.split("txn=", 1)[1]
    app = _manage_app(core)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        page = await client.get("/manage", params={"txn": txn})
        nonce = _nonce(page.text)
        _assert_csp(page.headers, nonce)
        _assert_secret_toggle(page.text, count=1)
        csrf = page.cookies["apikey_oauth_csrf"]
        failed = await client.post(
            "/manage",
            data={"txn": txn, "csrf_token": csrf, "step": "key", "api_key": WRONG_KEY},
            headers=JSON_ACCEPT,
        )
        assert failed.status_code == 400
        assert failed.json()["error"] == KEY_REJECTED
        assert WRONG_KEY not in failed.text
        assert API_KEY not in failed.text
        probed = await client.post(
            "/manage",
            data={"txn": txn, "csrf_token": csrf, "step": "key", "keep_api_key": "yes"},
            headers=JSON_ACCEPT,
        )
        assert probed.status_code == 200
        body = probed.json()
        assert body["ok"] is True
        assert body["action"] == "/manage"
        names = {tool["name"]: tool for tool in body["tools"]}
        assert names["lookup_item"]["enabled"] is True
        assert API_KEY not in probed.text
        saved = await client.post(
            "/manage",
            data={"txn": txn, "csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
        )
        assert saved.status_code == 200
        assert API_KEY not in saved.text

    core_html, issued_html = await _issued(fernet_key, option_a=False)
    url_html = await core_html.create_manage_url(issued_html.access_token)
    assert url_html is not None
    txn_html = url_html.split("txn=", 1)[1]
    app_html = _manage_app(core_html)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_html), base_url=BASE_URL) as client:
        page = await client.get("/manage", params={"txn": txn_html})
        csrf = page.cookies["apikey_oauth_csrf"]
        probed = await client.post(
            "/manage",
            data={"txn": txn_html, "csrf_token": csrf, "step": "key", "keep_api_key": "yes"},
        )
        assert probed.status_code == 200
        assert "Choose tool permissions" in probed.text
        assert API_KEY not in probed.text


def test_stdio_json_step1_and_html_fallback(memory_keyring: MemoryKeyring) -> None:
    _ = memory_keyring
    port_box: dict[str, int] = {}
    ready = threading.Event()
    outcome: dict[str, object] = {}

    def on_listen(port: int) -> None:
        port_box["port"] = port
        ready.set()

    def run_prompt() -> None:
        outcome["result"] = prompt_for_stdio_connect(
            service_name=SERVICE,
            env_var=[ENV_VAR, SECOND_ENV],
            command=_fake_mcp_command(),
            timeout=12,
            open_browser=False,
            on_listen=on_listen,
        )

    thread = threading.Thread(target=run_prompt)
    thread.start()
    assert ready.wait(5)
    base = f"http://127.0.0.1:{port_box['port']}"
    with httpx.Client(base_url=base, timeout=8) as client:
        page = client.get("/connect")
        nonce = _nonce(page.text)
        _assert_csp(page.headers, nonce)
        _assert_secret_toggle(page.text, count=2)
        csrf = page.cookies["apikey_oauth_csrf"]
        failed = client.post(
            "/connect",
            data={"csrf_token": csrf, "step": "key", "api_key": "   ", f"api_key__{SECOND_ENV}": API_KEY},
            headers=JSON_ACCEPT,
        )
        assert failed.status_code == 400
        assert failed.json()["ok"] is False
        assert WRONG_KEY not in failed.text
        assert API_KEY not in failed.text
        probed = client.post(
            "/connect",
            data={
                "csrf_token": csrf,
                "step": "key",
                "api_key": API_KEY,
                f"api_key__{SECOND_ENV}": API_KEY,
            },
            headers=JSON_ACCEPT,
        )
        assert probed.status_code == 200
        body = probed.json()
        assert body["ok"] is True
        names = {tool["name"]: tool for tool in body["tools"]}
        assert names["lookup_item"]["enabled"] is True
        assert names["remove_item"]["enabled"] is False
        assert API_KEY not in probed.text
        saved = client.post(
            "/connect",
            data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
        )
        assert saved.status_code == 200
        assert API_KEY not in saved.text
    thread.join(5)
    assert not thread.is_alive()

    port_box = {}
    ready = threading.Event()

    def run_probe_fail() -> None:
        try:
            prompt_for_stdio_connect(
                service_name="demo-fail",
                env_var=ENV_VAR,
                command=[sys.executable, "-c", "raise SystemExit(3)"],
                timeout=4,
                open_browser=False,
                on_listen=on_listen,
            )
        except Exception:
            return

    thread = threading.Thread(target=run_probe_fail)
    thread.start()
    assert ready.wait(5)
    base = f"http://127.0.0.1:{port_box['port']}"
    with httpx.Client(base_url=base, timeout=8) as client:
        page = client.get("/connect")
        csrf = page.cookies["apikey_oauth_csrf"]
        failed = client.post(
            "/connect",
            data={"csrf_token": csrf, "step": "key", "api_key": WRONG_KEY},
            headers=JSON_ACCEPT,
        )
        assert failed.status_code == 400
        assert failed.json()["error"] == PROBE_FAILED
        assert WRONG_KEY not in failed.text
        retry = client.get("/connect")
        assert 'type="password"' in retry.text
        assert WRONG_KEY not in retry.text
    thread.join(6)
    assert not thread.is_alive()

    port_box = {}
    ready = threading.Event()
    outcome = {}

    def run_html() -> None:
        outcome["result"] = prompt_for_stdio_connect(
            service_name="demo-html",
            env_var=ENV_VAR,
            command=_fake_mcp_command(),
            timeout=12,
            open_browser=False,
            on_listen=on_listen,
        )

    thread = threading.Thread(target=run_html)
    thread.start()
    assert ready.wait(5)
    base = f"http://127.0.0.1:{port_box['port']}"
    with httpx.Client(base_url=base, timeout=8) as client:
        page = client.get("/connect")
        csrf = page.cookies["apikey_oauth_csrf"]
        probed = client.post("/connect", data={"csrf_token": csrf, "step": "key", "api_key": API_KEY})
        assert probed.status_code == 200
        assert "text/html" in probed.headers["content-type"]
        assert "Choose tool permissions" in probed.text
        assert API_KEY not in probed.text
        saved = client.post(
            "/connect",
            data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
        )
        assert saved.status_code == 200
    thread.join(5)
    assert not thread.is_alive()


@pytest.fixture
def memory_keyring() -> MemoryKeyring:
    import keyring

    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    try:
        yield backend
    finally:
        keyring.set_keyring(previous)
