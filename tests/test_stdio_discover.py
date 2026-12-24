"""``server/discover`` must not hang the stdio launcher or reach a 1.x child."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from tests.test_stdio_cli import (
    API_KEY,
    ENV_VAR,
    SERVICE,
    _fake_mcp_command,
    _read_until_cli_id,
    _seed_file_keyring,
    _send_cli,
    _subprocess_env,
)

DISCOVER = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "server/discover",
    "params": {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "mcptidy", "version": "0.4.0"},
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    },
}


def _sdk_stdio_command() -> list[str]:
    pytest.importorskip("mcp")
    return [sys.executable, str(Path(__file__).with_name("sdk_mcp_stdio.py"))]


def _start_stdio(
    tmp_path: Path,
    command: list[str],
    *,
    extra_env: dict[str, str] | None = None,
) -> subprocess.Popen[bytes]:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    env = _subprocess_env(keyring_file)
    if extra_env:
        env.update(extra_env)
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "stdio",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--no-browser",
            "--",
            *command,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=Path.cwd(),
    )


def _stop(process: subprocess.Popen[bytes]) -> str:
    if process.stdin is not None:
        process.stdin.close()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)
    stderr = b"" if process.stderr is None else process.stderr.read()
    return stderr.decode("utf-8", "replace")


def _initialize() -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"},
        },
    }


def _assert_discover_fallback(reply: dict[str, Any]) -> None:
    assert reply["id"] == 1
    error = reply.get("error")
    assert isinstance(error, dict)
    assert error.get("code") == -32601
    assert error.get("message") == "Method not found"


def _handshake_after_discover(process: subprocess.Popen[bytes]) -> dict[str, Any]:
    started = time.monotonic()
    _send_cli(process, DISCOVER)
    discover = _read_until_cli_id(process, 1, timeout=2)
    assert time.monotonic() - started < 1.5
    _assert_discover_fallback(discover)
    _send_cli(process, _initialize())
    initialized = _read_until_cli_id(process, 2, timeout=5)
    assert "result" in initialized
    _send_cli(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})
    _send_cli(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
    listed = _read_until_cli_id(process, 3, timeout=5)
    assert "result" in listed
    return listed


def test_stored_key_discover_falls_back_without_forwarding(tmp_path: Path) -> None:
    method_log = tmp_path / "methods.log"
    process = _start_stdio(
        tmp_path,
        _fake_mcp_command(),
        extra_env={"FAKE_MCP_METHOD_LOG": str(method_log)},
    )
    try:
        listed = _handshake_after_discover(process)
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert "lookup_item" in names
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        called = _read_until_cli_id(process, 4, timeout=5)
        text = called["result"]["content"][0]["text"]
        assert f"key={len(API_KEY)}" in text
        assert API_KEY not in text
    finally:
        stderr = _stop(process)
    methods = method_log.read_text(encoding="utf-8") if method_log.exists() else ""
    assert "server/discover" not in methods
    assert "initialize" in methods
    assert "validation errors for ClientRequest" not in stderr
    assert API_KEY not in stderr
    assert API_KEY not in json.dumps(listed)


def test_setup_discover_falls_back_before_connect(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    keyring_file.write_text("{}", encoding="utf-8")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "stdio",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--no-browser",
            "--",
            *_fake_mcp_command(),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_subprocess_env(keyring_file),
        cwd=Path.cwd(),
    )
    try:
        started = time.monotonic()
        _send_cli(process, DISCOVER)
        reply = _read_until_cli_id(process, 1, timeout=2)
        assert time.monotonic() - started < 1.5
        _assert_discover_fallback(reply)
        _send_cli(process, _initialize())
        initialized = _read_until_cli_id(process, 2, timeout=2)
        assert initialized["result"]["serverInfo"]["name"] == "fastmcp-apikey-oauth"
    finally:
        stderr = _stop(process)
    assert API_KEY not in stderr
    assert "validation errors for ClientRequest" not in stderr


def test_sdk_child_discover_then_initialize(tmp_path: Path) -> None:
    process = _start_stdio(tmp_path, _sdk_stdio_command())
    try:
        listed = _handshake_after_discover(process)
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert "ping_tool" in names
    finally:
        stderr = _stop(process)
    assert "validation errors for ClientRequest" not in stderr
    assert "Failed to validate request" not in stderr
    assert API_KEY not in stderr
