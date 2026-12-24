from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from tests.fake_mcp_http import FakeHttpMcp
from tests.test_stdio_cli import MemoryKeyring

from fastmcp_apikey_oauth.cli import main
from fastmcp_apikey_oauth.http_mcp import (
    ProxyUrlError,
    StreamableHttpClient,
    format_header_value,
    probe_http_tools,
    resolve_header_prefix,
    validate_header_name,
    validate_header_value,
    validate_remote_mcp_url,
)
from fastmcp_apikey_oauth.keychain import KEYRING_SERVICE, proxy_credential_username
from fastmcp_apikey_oauth.proxy import url_slug

API_KEY = "sk-proxy-VERY-UNIQUE-API-KEY-4e77"
SERVICE = "remote-catalog"
HEADER = "Authorization"


@pytest.fixture
def memory_keyring() -> Any:
    import keyring

    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    try:
        yield backend
    finally:
        keyring.set_keyring(previous)


def test_remote_url_requires_https_off_loopback() -> None:
    assert validate_remote_mcp_url("https://mcp.example.com/mcp") == "https://mcp.example.com/mcp"
    assert validate_remote_mcp_url("http://127.0.0.1:8765/mcp") == "http://127.0.0.1:8765/mcp"
    assert validate_remote_mcp_url("http://localhost:8765/mcp") == "http://localhost:8765/mcp"
    with pytest.raises(ProxyUrlError, match="https"):
        validate_remote_mcp_url("http://mcp.example.com/mcp")
    with pytest.raises(ProxyUrlError, match="https"):
        validate_remote_mcp_url("http://app.localhost:8765/mcp")
    with pytest.raises(ProxyUrlError, match="userinfo"):
        validate_remote_mcp_url("https://user:pass@mcp.example.com/mcp")
    with pytest.raises(ProxyUrlError, match="query"):
        validate_remote_mcp_url("https://mcp.example.com/mcp?api_key=secret")
    with pytest.raises(ProxyUrlError):
        validate_remote_mcp_url("ftp://mcp.example.com/mcp")


def test_header_prefix_defaults() -> None:
    assert validate_header_name("X-API-Key") == "X-API-Key"
    assert resolve_header_prefix("Authorization", None, raw_header=False) == "Bearer"
    assert resolve_header_prefix("X-API-Key", None, raw_header=False) == ""
    assert resolve_header_prefix("Authorization", None, raw_header=True) == ""
    assert resolve_header_prefix("Authorization", "Token", raw_header=False) == "Token"
    assert format_header_value(API_KEY, "Bearer") == f"Bearer {API_KEY}"
    assert format_header_value(API_KEY, "") == API_KEY
    with pytest.raises(ProxyUrlError):
        resolve_header_prefix("Authorization", "Bearer", raw_header=True)
    with pytest.raises(ProxyUrlError):
        validate_header_name("bad header")


def test_header_values_reject_control_bytes() -> None:
    assert validate_header_value(f"Bearer {API_KEY}") == f"Bearer {API_KEY}"
    for bad in ("Bearer\r\nX-Injected: 1", "Token\n", "pre\x00fix", "tab\x7f"):
        with pytest.raises(ProxyUrlError, match="control bytes"):
            validate_header_value(bad)
        with pytest.raises(ProxyUrlError, match="control bytes"):
            resolve_header_prefix("Authorization", bad, raw_header=False)
        with pytest.raises(ProxyUrlError, match="control bytes"):
            format_header_value(API_KEY, bad)
    with pytest.raises(ProxyUrlError, match="control bytes"):
        format_header_value(f"{API_KEY}\r\nX-Injected: 1", "Bearer")
    with pytest.raises(ProxyUrlError, match="control bytes"):
        StreamableHttpClient(
            "https://mcp.example.com/mcp",
            header="Authorization",
            header_value=f"Bearer {API_KEY}\n",
        )


def test_url_slug_is_deterministic() -> None:
    assert url_slug("https://mcp.example.com/mcp") == "mcp-example-com-mcp"


def test_probe_http_tools_json_and_sse() -> None:
    for sse in (False, True):
        server = FakeHttpMcp(api_key=API_KEY, sse=sse).start()
        try:
            tools = probe_http_tools(
                server.url,
                header="Authorization",
                prefix="Bearer",
                api_key=API_KEY,
                timeout=5,
            )
            names = [tool.name for tool in tools]
            assert names == ["lookup_item", "remove_item"]
            assert API_KEY not in json.dumps(names)
            assert any(value == f"Bearer {API_KEY}" for value in server.seen_headers)
        finally:
            server.close()


def test_probe_rejects_wrong_key_without_leaking_it() -> None:
    server = FakeHttpMcp(api_key=API_KEY).start()
    try:
        with pytest.raises(Exception) as raised:
            probe_http_tools(
                server.url,
                header="Authorization",
                prefix="Bearer",
                api_key="sk-proxy-WRONG-KEY-VALUE-0001",
                timeout=5,
            )
        assert API_KEY not in str(raised.value)
        assert "sk-proxy-WRONG-KEY-VALUE-0001" not in str(raised.value)
    finally:
        server.close()


def test_proxy_cli_rejects_non_loopback_http(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["proxy", "http://mcp.example.com/mcp", "--no-browser"])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "https" in captured.err
    assert API_KEY not in captured.err


def test_key_status_and_delete_never_print_proxy_key(
    memory_keyring: MemoryKeyring, capsys: pytest.CaptureFixture[str]
) -> None:
    memory_keyring.set_password(KEYRING_SERVICE, proxy_credential_username(SERVICE, HEADER), API_KEY)
    code = main(["key", "status", "--header", HEADER, "--service", SERVICE])
    captured = capsys.readouterr()
    assert code == 0
    assert f"API key stored for {SERVICE} ({HEADER})." in captured.out
    assert API_KEY not in captured.out
    assert API_KEY not in captured.err
    code = main(["key", "delete", "--header", HEADER, "--service", SERVICE])
    captured = capsys.readouterr()
    assert code == 0
    assert f"Deleted API key for {SERVICE} ({HEADER})." in captured.out
    assert API_KEY not in captured.out
    assert memory_keyring.get_password(KEYRING_SERVICE, proxy_credential_username(SERVICE, HEADER)) is None


def test_proxy_discover_falls_back_without_calling_remote(tmp_path: Path) -> None:
    server = FakeHttpMcp(api_key=API_KEY).start()
    keyring_file = tmp_path / "keyring.json"
    _seed_proxy_keyring(keyring_file, API_KEY, service=SERVICE, header=HEADER)
    process = _start_proxy(tmp_path, server.url, keyring_file, service=SERVICE)
    try:
        started = time.monotonic()
        _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    }
                },
            },
        )
        reply = _read_until_id(process, 9, timeout=2)
        assert time.monotonic() - started < 1.5
        assert reply["error"]["code"] == -32601
        _handshake(process)
        _send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _read_until_id(process, 2, timeout=5)
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert "lookup_item" in names
        assert API_KEY not in json.dumps([reply, listed])
    finally:
        _stop(process)
        server.close()


def test_proxy_fast_path_forwards_header_and_enforces_permissions(tmp_path: Path) -> None:
    server = FakeHttpMcp(api_key=API_KEY).start()
    keyring_file = tmp_path / "keyring.json"
    _seed_proxy_keyring(keyring_file, API_KEY, service=SERVICE, header=HEADER)
    process = _start_proxy(tmp_path, server.url, keyring_file, service=SERVICE)
    try:
        _handshake(process)
        _send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _read_until_id(process, 2, timeout=5)
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert "lookup_item" in names
        assert "update_api_key_and_permissions" in names
        _send(
            process,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        called = _read_until_id(process, 3, timeout=5)
        text = called["result"]["content"][0]["text"]
        assert text == f"called:lookup_item:key={len(API_KEY)}"
        stdout_blob = json.dumps([listed, called])
        assert API_KEY not in stdout_blob
        assert f"Bearer {API_KEY}" not in stdout_blob
    finally:
        _stop(process)
        server.close()


def test_proxy_deferred_connect_hot_swaps(tmp_path: Path) -> None:
    server = FakeHttpMcp(api_key=API_KEY, header="X-API-Key", prefix="").start()
    keyring_file = tmp_path / "keyring.json"
    keyring_file.write_text("{}", encoding="utf-8")
    process = _start_proxy(
        tmp_path,
        server.url,
        keyring_file,
        service=SERVICE,
        extra=["--header", "X-API-Key"],
    )
    try:
        started = time.monotonic()
        _send(process, _initialize())
        reply = _read_rpc(process, timeout=2)
        assert time.monotonic() - started < 1.5
        assert reply["result"]["serverInfo"]["name"] == "fastmcp-apikey-oauth"
        _send(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        _send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _read_rpc(process, timeout=2)
        assert [tool["name"] for tool in listed["result"]["tools"]] == ["connect_api_key"]
        url = _wait_for_connect_url(process)
        assert "txn=" in url
        assert API_KEY not in url
        with httpx.Client(timeout=5) as client:
            page = client.get(url)
            assert page.status_code == 200
            assert "Remote URL" in page.text
            assert "X-API-Key" in page.text
            assert API_KEY not in page.text
        _submit_connect(url, API_KEY, enabled=["lookup_item"])
        changed = _read_rpc(process, timeout=8)
        assert changed == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        _send(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
        real = _read_until_id(process, 3, timeout=5)
        names = [tool["name"] for tool in real["result"]["tools"]]
        assert names == ["lookup_item", "update_api_key_and_permissions"]
        _send(
            process,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        allowed = _read_until_id(process, 4, timeout=5)
        assert f"key={len(API_KEY)}" in allowed["result"]["content"][0]["text"]
        _send(
            process,
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "remove_item", "arguments": {}}},
        )
        blocked = _read_until_id(process, 5, timeout=5)
        assert "not permitted" in json.dumps(blocked)
        stored = json.loads(keyring_file.read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{proxy_credential_username(SERVICE, 'X-API-Key')}"] == API_KEY
        blob = json.dumps([changed, real, allowed, blocked])
        assert API_KEY not in blob
        assert API_KEY not in url
    finally:
        _stop(process)
        server.close()


def test_proxy_update_tool_returns_connect_url(tmp_path: Path) -> None:
    server = FakeHttpMcp(api_key=API_KEY).start()
    keyring_file = tmp_path / "keyring.json"
    _seed_proxy_keyring(keyring_file, API_KEY, service=SERVICE, header=HEADER)
    process = _start_proxy(tmp_path, server.url, keyring_file, service=SERVICE)
    try:
        _handshake(process)
        _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "update_api_key_and_permissions", "arguments": {}},
            },
        )
        called = _read_until_id(process, 2, timeout=5)
        text = called["result"]["content"][0]["text"]
        assert "http://127.0.0.1:" in text
        assert "/connect" in text
        assert "txn=" in text
        assert API_KEY not in text
    finally:
        _stop(process)
        server.close()


def _seed_proxy_keyring(path: Path, value: str, *, service: str, header: str) -> None:
    username = proxy_credential_username(service, header)
    path.write_text(json.dumps({f"{KEYRING_SERVICE}\0{username}": value}), encoding="utf-8")
    policy_user = f"{service}:__tool_permissions__"
    data = json.loads(path.read_text(encoding="utf-8"))
    data[f"{KEYRING_SERVICE}\0{policy_user}"] = json.dumps(
        {
            "v": 1,
            "allow_read": True,
            "allow_write": True,
            "tools": {"lookup_item": True, "remove_item": True},
            "known": ["lookup_item", "remove_item"],
        }
    )
    path.write_text(json.dumps(data), encoding="utf-8")


def _start_proxy(
    tmp_path: Path,
    url: str,
    keyring_file: Path,
    *,
    service: str,
    extra: list[str] | None = None,
) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path.cwd())
    env["PYTHON_KEYRING_BACKEND"] = "tests.stdio_keyring.FileKeyring"
    env["FASTMCP_TEST_KEYRING_FILE"] = str(keyring_file)
    command = [
        sys.executable,
        "-m",
        "fastmcp_apikey_oauth.cli",
        "proxy",
        url,
        "--service",
        service,
        "--no-browser",
        "--probe-timeout",
        "5",
    ]
    if extra:
        command.extend(extra)
    return subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=Path.cwd(),
    )


def _initialize(protocol: str = "2025-06-18") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol,
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"},
        },
    }


def _handshake(process: subprocess.Popen[bytes]) -> None:
    _send(process, _initialize())
    reply = _read_rpc(process, timeout=5)
    assert reply["id"] == 1
    _send(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})


def _send(process: subprocess.Popen[bytes], message: dict[str, Any]) -> None:
    assert process.stdin is not None
    process.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
    process.stdin.flush()


def _read_rpc(process: subprocess.Popen[bytes], timeout: float) -> dict[str, Any]:
    assert process.stdout is not None
    box: dict[str, Any] = {}

    def reader() -> None:
        line = process.stdout.readline() if process.stdout is not None else b""
        box["line"] = line

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    thread.join(timeout=timeout)
    line = box.get("line")
    if not line:
        raise AssertionError("timed out waiting for a JSON-RPC frame")
    loaded = json.loads(line.decode("utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _read_until_id(process: subprocess.Popen[bytes], msg_id: int, timeout: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        message = _read_rpc(process, timeout=max(deadline - time.monotonic(), 0.1))
        if message.get("id") == msg_id:
            return message
    raise AssertionError(f"timed out waiting for response id {msg_id}")


def _wait_for_connect_url(process: subprocess.Popen[bytes]) -> str:
    assert process.stderr is not None
    deadline = time.monotonic() + 5
    collected = ""
    while time.monotonic() < deadline:
        line = process.stderr.readline().decode("utf-8", errors="replace")
        collected += line
        if "http://127.0.0.1:" in line and "/connect" in line:
            start = line.index("http://127.0.0.1:")
            rest = line[start:]
            url = rest.split(" ...", 1)[0].strip()
            assert "txn=" in url
            return url
        if not line and process.poll() is not None:
            break
    raise AssertionError(f"connect URL not found in stderr: {collected}")


def _submit_connect(url: str, api_key: str, *, enabled: list[str]) -> None:
    with httpx.Client(timeout=10) as client:
        page = client.get(url)
        csrf = page.cookies["apikey_oauth_csrf"]
        probed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": api_key})
        assert probed.status_code == 200, probed.text
        assert api_key not in probed.text
        saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": enabled})
        assert saved.status_code == 200, saved.text
        assert api_key not in saved.text


def _stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
