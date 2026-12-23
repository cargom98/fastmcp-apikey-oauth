"""Capability URL and Host checks on the stdio and proxy loopback form."""

from __future__ import annotations

from io import StringIO
from urllib.parse import parse_qs, urlsplit

import httpx
import keyring
import pytest
from tests.test_stdio_cli import ENV_VAR, SERVICE, MemoryKeyring, _fake_mcp_command

from fastmcp_apikey_oauth.form import CONNECT_PAGE_DENIED, LOOPBACK_HOST_REQUIRED
from fastmcp_apikey_oauth.keychain import KEYRING_SERVICE, credential_username
from fastmcp_apikey_oauth.stdio import begin_stdio_connect

API_KEY = "sk-stdio-VERY-UNIQUE-API-KEY-7c21"


@pytest.fixture
def memory_keyring() -> MemoryKeyring:
    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    try:
        yield backend
    finally:
        keyring.set_keyring(previous)


def test_connect_without_capability_hides_form_and_csrf_cookie(memory_keyring: MemoryKeyring) -> None:
    _ = memory_keyring
    session = begin_stdio_connect(
        service_name=SERVICE,
        env_var=ENV_VAR,
        command=_fake_mcp_command(),
        open_browser=False,
    )
    try:
        parsed = urlsplit(session.url)
        assert parsed.path == "/connect"
        txn = parse_qs(parsed.query)["txn"][0]
        assert txn
        assert API_KEY not in session.url
        base = f"{parsed.scheme}://{parsed.netloc}"
        with httpx.Client(timeout=5) as client:
            bare = client.get(f"{base}/connect")
            assert bare.status_code == 400
            assert CONNECT_PAGE_DENIED in bare.text
            assert 'type="password"' not in bare.text
            assert "apikey_oauth_csrf" not in bare.cookies
            assert "set-cookie" not in {key.lower() for key in bare.headers}

            wrong = client.get(f"{base}/connect", params={"txn": "not-the-capability"})
            assert wrong.status_code == 400
            assert 'type="password"' not in wrong.text
            assert "apikey_oauth_csrf" not in wrong.cookies

            posted = client.post(f"{base}/connect", data={"csrf_token": "x", "api_key": API_KEY, "step": "key"})
            assert posted.status_code == 400
            assert "apikey_oauth_csrf" not in posted.cookies
            assert API_KEY not in posted.text

            allowed = client.get(session.url)
            assert allowed.status_code == 200
            assert 'type="password"' in allowed.text
            csrf = allowed.cookies["apikey_oauth_csrf"]
            assert csrf
            replay = client.post(
                f"{base}/connect",
                data={"csrf_token": csrf, "api_key": API_KEY, "step": "key"},
            )
            assert replay.status_code == 400
            assert CONNECT_PAGE_DENIED in replay.text
    finally:
        session.close()


def test_connect_rejects_unexpected_host(memory_keyring: MemoryKeyring) -> None:
    _ = memory_keyring
    session = begin_stdio_connect(
        service_name=SERVICE,
        env_var=ENV_VAR,
        command=_fake_mcp_command(),
        open_browser=False,
    )
    try:
        parsed = urlsplit(session.url)
        port = parsed.port
        assert port is not None
        with httpx.Client(timeout=5) as client:
            rebound = client.get(session.url, headers={"Host": f"evil.example:{port}"})
            assert rebound.status_code == 400
            assert LOOPBACK_HOST_REQUIRED in rebound.text
            assert 'type="password"' not in rebound.text
            assert "apikey_oauth_csrf" not in rebound.cookies

            missing_port = client.get(session.url, headers={"Host": "127.0.0.1"})
            assert missing_port.status_code == 400
            assert "apikey_oauth_csrf" not in missing_port.cookies

            local = client.get(session.url, headers={"Host": f"localhost:{port}"})
            assert local.status_code == 200
            assert 'type="password"' in local.text
            assert local.cookies["apikey_oauth_csrf"]

            posted = client.post(
                session.url,
                data={"csrf_token": "x", "step": "key", "api_key": API_KEY},
                headers={"Host": f"attacker.test:{port}"},
            )
            assert posted.status_code == 400
            assert LOOPBACK_HOST_REQUIRED in posted.text
            assert "apikey_oauth_csrf" not in posted.cookies
    finally:
        session.close()


def test_update_mode_url_keeps_capability(memory_keyring: MemoryKeyring) -> None:
    memory_keyring.set_password(KEYRING_SERVICE, credential_username(SERVICE, ENV_VAR), API_KEY)
    session = begin_stdio_connect(
        service_name=SERVICE,
        env_var=ENV_VAR,
        command=_fake_mcp_command(),
        open_browser=False,
        existing_secrets={ENV_VAR: API_KEY},
        allow_keep=True,
        live_update=True,
        announce=False,
    )
    try:
        assert "txn=" in session.url
        assert API_KEY not in session.url
        session.enter_update_mode({ENV_VAR: API_KEY}, None)
        with httpx.Client(timeout=5) as client:
            page = client.get(session.url)
            assert page.status_code == 200
            assert "Keep stored API key" in page.text
            assert API_KEY not in page.text
            bare = client.get(session.url.split("?", 1)[0])
            assert bare.status_code == 400
            assert "apikey_oauth_csrf" not in bare.cookies
    finally:
        session.close()


def test_query_string_api_key_is_absent_from_launcher_stderr(memory_keyring: MemoryKeyring) -> None:
    _ = memory_keyring
    stderr = StringIO()
    session = begin_stdio_connect(
        service_name=SERVICE,
        env_var=ENV_VAR,
        command=_fake_mcp_command(),
        open_browser=False,
        stderr=stderr,
    )
    try:
        parsed = urlsplit(session.url)
        txn = parse_qs(parsed.query)["txn"][0]
        base = f"{parsed.scheme}://{parsed.netloc}"
        leaked = f"{base}/connect?txn={txn}&api_key={API_KEY}"
        with httpx.Client(timeout=5) as client:
            rejected = client.get(leaked)
            assert rejected.status_code == 400
            posted = client.post(leaked, data={"csrf_token": "x", "api_key": API_KEY, "step": "key"})
            assert posted.status_code == 400
        logged = stderr.getvalue()
        assert API_KEY not in logged
        assert "api_key=" not in logged
        assert "GET /connect" in logged
        assert "POST /connect" in logged
    finally:
        session.close()
