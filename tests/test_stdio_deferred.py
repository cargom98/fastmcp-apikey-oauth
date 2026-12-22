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
from tests.test_stdio_cli import (
    API_KEY,
    ENV_VAR,
    SERVICE,
    _fake_mcp_command,
    _seed_file_keyring,
    _subprocess_env,
    _username,
    _wait_for_connect_url,
)

from fastmcp_apikey_oauth.cli import main
from fastmcp_apikey_oauth.form import PROBE_TIMEOUT
from fastmcp_apikey_oauth.keychain import KEYRING_SERVICE, permissions_username
from fastmcp_apikey_oauth.permissions import ToolPermissionPolicy


def test_initialize_returns_while_connect_is_pending(tmp_path: Path) -> None:
    process, url = _start_deferred(tmp_path)
    try:
        started = time.monotonic()
        _send(process, _initialize(protocol="2024-11-05"))
        reply = _read_rpc(process, timeout=2)
        elapsed = time.monotonic() - started
        assert elapsed < 1.0
        assert reply["id"] == 1
        result = reply["result"]
        assert result["protocolVersion"] == "2024-11-05"
        assert result["capabilities"] == {"tools": {"listChanged": True}}
        assert result["serverInfo"]["name"] == "fastmcp-apikey-oauth"
        _send(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        _send(process, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        pong = _read_rpc(process, timeout=2)
        assert pong == {"jsonrpc": "2.0", "id": 2, "result": {}}
        with httpx.Client(timeout=5) as client:
            page = client.get(url)
            assert page.status_code == 200
            assert API_KEY not in page.text
        assert process.poll() is None
    finally:
        _stop(process)


def test_setup_tool_lists_and_returns_connect_url(tmp_path: Path) -> None:
    process, url = _start_deferred(tmp_path)
    try:
        _handshake(process)
        _send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _read_rpc(process, timeout=2)
        tools = listed["result"]["tools"]
        assert [tool["name"] for tool in tools] == ["connect_api_key"]
        assert tools[0]["annotations"]["readOnlyHint"] is True
        assert "setup is pending" in tools[0]["description"].lower()
        _send(
            process,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "connect_api_key", "arguments": {}}},
        )
        called = _read_rpc(process, timeout=2)
        text = called["result"]["content"][0]["text"]
        assert url in text
        assert API_KEY not in text
        assert called["result"].get("isError") is not True
        _send(
            process,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        denied = _read_rpc(process, timeout=2)
        assert denied["result"]["isError"] is True
        assert url in denied["result"]["content"][0]["text"]
        assert API_KEY not in json.dumps(denied)
    finally:
        _stop(process)


def test_connect_submit_hot_swaps_and_enforces_permissions(tmp_path: Path) -> None:
    process, url = _start_deferred(tmp_path)
    try:
        _handshake(process)
        _send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _read_rpc(process, timeout=2)
        assert listed["result"]["tools"][0]["name"] == "connect_api_key"
        _submit_connect(url, enabled=["lookup_item"])
        changed = _read_rpc(process, timeout=8)
        assert changed == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        _send(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
        real = _read_until_id(process, 3, timeout=5)
        names = [tool["name"] for tool in real["result"]["tools"]]
        assert names == ["lookup_item", "update_api_key_and_permissions"]
        assert "remove_item" not in names
        assert "connect_api_key" not in names
        _send(
            process,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        allowed = _read_until_id(process, 4, timeout=5)
        assert "called:lookup_item:" in allowed["result"]["content"][0]["text"]
        assert f"key={len(API_KEY)}" in allowed["result"]["content"][0]["text"]
        _send(
            process,
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "remove_item", "arguments": {}}},
        )
        blocked = _read_until_id(process, 5, timeout=5)
        assert "not permitted" in json.dumps(blocked)
        stdout_so_far = json.dumps([changed, real, allowed, blocked])
        assert API_KEY not in stdout_so_far
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == API_KEY
        policy = stored[f"{KEYRING_SERVICE}\0{permissions_username(SERVICE)}"]
        assert "lookup_item" in policy
        assert API_KEY not in policy
    finally:
        _stop(process)


def test_early_stdin_eof_keeps_connect_and_persists_without_child(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    env_extra = {"FAKE_MCP_PID_FILE": str(pid_file), "FAKE_MCP_STAY_ALIVE": "1"}
    process, url = _start_deferred(tmp_path, extra_env=env_extra)
    try:
        _handshake(process)
        assert process.stdin is not None
        process.stdin.close()
        process.stdin = None
        time.sleep(0.3)
        assert process.poll() is None
        with httpx.Client(timeout=5) as client:
            page = client.get(url)
            assert page.status_code == 200
        _submit_connect(url, enabled=["lookup_item"])
        deadline = time.time() + 8
        while time.time() < deadline and process.poll() is None:
            time.sleep(0.05)
        assert process.poll() == 0
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == API_KEY
        assert permissions_username(SERVICE) in "".join(stored)
        time.sleep(0.3)
        if pid_file.exists():
            pid = int(pid_file.read_text(encoding="utf-8"))
            assert not _pid_running(pid)
        stderr = b"" if process.stderr is None else process.stderr.read()
        assert API_KEY not in stderr.decode()
        stdout = b"" if process.stdout is None else process.stdout.read()
        assert API_KEY not in stdout.decode()
        for line in stdout.decode().splitlines():
            if line.strip():
                json.loads(line)
    finally:
        _stop(process)


def test_form_timeout_while_client_connected_still_launches_on_late_save(tmp_path: Path) -> None:
    process, url = _start_deferred(tmp_path, timeout=1.0)
    try:
        _handshake(process)
        time.sleep(1.4)
        assert process.poll() is None
        with httpx.Client(timeout=5) as client:
            page = client.get(url)
            assert page.status_code == 200
            assert API_KEY not in page.text
        _send(
            process,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "connect_api_key", "arguments": {}}},
        )
        called = _read_rpc(process, timeout=2)
        text = called["result"]["content"][0]["text"]
        assert url in text
        assert API_KEY not in text
        _submit_connect(url, enabled=["lookup_item"])
        changed = _read_rpc(process, timeout=8)
        assert changed == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        _send(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
        real = _read_until_id(process, 3, timeout=5)
        names = [tool["name"] for tool in real["result"]["tools"]]
        assert names == ["lookup_item", "update_api_key_and_permissions"]
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == API_KEY
        assert API_KEY not in json.dumps([called, changed, real])
    finally:
        _stop(process)


def test_early_client_eof_still_honors_timeout_and_exits(tmp_path: Path) -> None:
    process, url = _start_deferred(tmp_path, timeout=1.0)
    try:
        _handshake(process)
        assert process.stdin is not None
        process.stdin.close()
        process.stdin = None
        time.sleep(0.2)
        assert process.poll() is None
        with httpx.Client(timeout=5) as client:
            page = client.get(url)
            assert page.status_code == 200
        deadline = time.time() + 5
        while time.time() < deadline and process.poll() is None:
            time.sleep(0.05)
        assert process.poll() is not None
        assert process.returncode == 1
        stderr = b"" if process.stderr is None else process.stderr.read()
        assert b"Timed out after" in stderr
        assert API_KEY not in stderr.decode()
        stdout = b"" if process.stdout is None else process.stdout.read()
        assert API_KEY not in stdout.decode()
        for line in stdout.decode().splitlines():
            if line.strip():
                json.loads(line)
        with pytest.raises(httpx.HTTPError):
            httpx.get(url, timeout=0.4)
    finally:
        _stop(process)


def test_child_start_timeout_after_save_stays_in_setup_and_retries(tmp_path: Path) -> None:
    count_file = tmp_path / "starts.txt"
    pid_file = tmp_path / "child.pid"
    process, url = _start_deferred(
        tmp_path,
        timeout=8,
        probe_timeout=0.6,
        extra_env={
            "FAKE_MCP_START_COUNT_FILE": str(count_file),
            "FAKE_MCP_HANG_STARTS": "2",
            "FAKE_MCP_PID_FILE": str(pid_file),
        },
    )
    try:
        _handshake(process)
        _submit_connect(url, enabled=["lookup_item"])
        _wait_for_start_count(count_file, 2, timeout=4)
        failed_pid = _wait_for_pid(pid_file, timeout=4)
        deadline = time.time() + 6
        recovered = False
        while time.time() < deadline:
            _send(
                process,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "connect_api_key", "arguments": {}},
                },
            )
            called = _read_until_id(process, 2, timeout=2)
            text = called["result"]["content"][0]["text"]
            if "failed or timed out" in text:
                recovered = True
                assert url in text
                assert API_KEY not in text
                break
            time.sleep(0.1)
        assert recovered
        assert process.poll() is None
        dead_deadline = time.time() + 3
        while time.time() < dead_deadline and _pid_running(failed_pid):
            time.sleep(0.05)
        assert not _pid_running(failed_pid)
        with httpx.Client(timeout=5) as client:
            page = client.get(url)
            assert page.status_code == 200
            assert API_KEY not in page.text
        _send(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
        listed = _read_until_id(process, 3, timeout=3)
        assert listed["result"]["tools"][0]["name"] == "connect_api_key"
        _submit_connect(url, enabled=["lookup_item"])
        changed = _read_until_method(process, "notifications/tools/list_changed", timeout=8)
        assert changed["method"] == "notifications/tools/list_changed"
        _send(process, {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}})
        real = _read_until_id(process, 4, timeout=5)
        names = [tool["name"] for tool in real["result"]["tools"]]
        assert names == ["lookup_item", "update_api_key_and_permissions"]
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == API_KEY
        assert API_KEY not in json.dumps([called, listed, changed, real])
    finally:
        _stop(process)


def test_child_start_error_after_save_stays_in_setup_and_retries(tmp_path: Path) -> None:
    count_file = tmp_path / "starts.txt"
    process, url = _start_deferred(
        tmp_path,
        timeout=8,
        extra_env={
            "FAKE_MCP_START_COUNT_FILE": str(count_file),
            "FAKE_MCP_FAIL_STARTS": "2",
        },
    )
    try:
        _handshake(process)
        _submit_connect(url, enabled=["lookup_item"])
        deadline = time.time() + 6
        recovered = False
        called: dict[str, Any] = {}
        while time.time() < deadline:
            _send(
                process,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "connect_api_key", "arguments": {}},
                },
            )
            called = _read_until_id(process, 2, timeout=2)
            text = called["result"]["content"][0]["text"]
            if "failed or timed out" in text:
                recovered = True
                assert url in text
                break
            time.sleep(0.1)
        assert recovered
        assert process.poll() is None
        _submit_connect(url, enabled=["lookup_item"])
        changed = _read_until_method(process, "notifications/tools/list_changed", timeout=8)
        assert changed == {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        _send(process, {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})
        real = _read_until_id(process, 3, timeout=5)
        assert [tool["name"] for tool in real["result"]["tools"]] == [
            "lookup_item",
            "update_api_key_and_permissions",
        ]
        assert API_KEY not in json.dumps([called, changed, real])
    finally:
        _stop(process)


def test_fast_path_skips_connect_when_key_and_policy_are_stored(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    policy = ToolPermissionPolicy(
        allow_read=True,
        allow_write=False,
        tools={"lookup_item": True, "remove_item": False, "mystery_action": False},
        known=("lookup_item", "remove_item", "mystery_action"),
    )
    stored = json.loads(keyring_file.read_text(encoding="utf-8"))
    stored[f"{KEYRING_SERVICE}\0{permissions_username(SERVICE)}"] = policy.to_json()
    keyring_file.write_text(json.dumps(stored), encoding="utf-8")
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
        _handshake(process)
        _send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _read_until_id(process, 2, timeout=5)
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert names == ["lookup_item", "update_api_key_and_permissions"]
        assert process.poll() is None
        _stop(process)
        stderr = b"" if process.stderr is None else process.stderr.read()
        assert b"Opening http://127.0.0.1:" not in stderr
        assert API_KEY not in stderr.decode()
    finally:
        _stop(process)


def test_probe_timeout_validation_and_form_message(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(
        [
            "stdio",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--probe-timeout",
            "0",
            "--no-browser",
            "--",
            *_fake_mcp_command(),
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "--probe-timeout must be greater than 0" in captured.err

    update_code = main(
        [
            "key",
            "update",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--probe-timeout",
            "-2",
            "--no-browser",
            "--",
            *_fake_mcp_command(),
        ]
    )
    captured = capsys.readouterr()
    assert update_code == 1
    assert captured.out == ""
    assert "--probe-timeout must be greater than 0" in captured.err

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
            "--timeout",
            "12",
            "--probe-timeout",
            "0.4",
            "--",
            sys.executable,
            "-c",
            "import time; time.sleep(30)",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_subprocess_env(keyring_file),
        cwd=Path.cwd(),
    )
    try:
        url = _wait_for_connect_url(process)
        with httpx.Client(timeout=8) as client:
            page = client.get(url)
            csrf = page.cookies["apikey_oauth_csrf"]
            failed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": API_KEY})
            assert failed.status_code == 400
            assert PROBE_TIMEOUT in failed.text
            assert "timed out" in failed.text.lower()
            assert "--probe-timeout" in failed.text
            assert API_KEY not in failed.text
        stored = json.loads(keyring_file.read_text(encoding="utf-8") or "{}")
        assert stored == {}
    finally:
        _stop(process)


def test_probe_timeout_passthrough_allows_slow_start(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    slow = [
        sys.executable,
        "-c",
        (
            "import runpy,sys,time;"
            "time.sleep(1.2);"
            f"sys.argv=[{str(Path(__file__).with_name('fake_mcp_stdio.py'))!r}];"
            "runpy.run_path(sys.argv[0], run_name='__main__')"
        ),
    ]
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "key",
            "update",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--no-browser",
            "--timeout",
            "15",
            "--probe-timeout",
            "8",
            "--",
            *slow,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_subprocess_env(keyring_file),
        cwd=Path.cwd(),
    )
    try:
        url = _wait_for_connect_url(process)
        with httpx.Client(timeout=12) as client:
            page = client.get(url)
            csrf = page.cookies["apikey_oauth_csrf"]
            probed = client.post(
                url,
                data={"csrf_token": csrf, "step": "key", "keep_api_key": "yes", "api_key": ""},
            )
            assert probed.status_code == 200, probed.text
            assert "Choose tool permissions" in probed.text
            saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"})
            assert saved.status_code == 200
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode == 0
        assert stdout == b""
        assert API_KEY not in stderr.decode()
    finally:
        _stop(process)


def _start_deferred(
    tmp_path: Path,
    extra_env: dict[str, str] | None = None,
    timeout: float = 20,
    probe_timeout: float | None = None,
) -> tuple[subprocess.Popen[bytes], str]:
    keyring_file = tmp_path / "keyring.json"
    keyring_file.write_text("{}", encoding="utf-8")
    env = _subprocess_env(keyring_file)
    if extra_env:
        env.update(extra_env)
    command = [
        sys.executable,
        "-m",
        "fastmcp_apikey_oauth.cli",
        "stdio",
        "--env-var",
        ENV_VAR,
        "--service",
        SERVICE,
        "--no-browser",
        "--timeout",
        str(timeout),
    ]
    if probe_timeout is not None:
        command.extend(["--probe-timeout", str(probe_timeout)])
    command.extend(["--", *_fake_mcp_command()])
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=Path.cwd(),
    )
    url = _wait_for_connect_url(process)
    return process, url


def _handshake(process: subprocess.Popen[bytes]) -> None:
    _send(process, _initialize())
    reply = _read_rpc(process, timeout=3)
    assert reply["id"] == 1
    assert "result" in reply
    _send(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})


def _initialize(*, protocol: str = "2025-06-18") -> dict[str, Any]:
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


def _send(process: subprocess.Popen[bytes], message: dict[str, Any]) -> None:
    assert process.stdin is not None
    process.stdin.write(json.dumps(message).encode() + b"\n")
    process.stdin.flush()


def _read_rpc(process: subprocess.Popen[bytes], timeout: float) -> dict[str, Any]:
    assert process.stdout is not None
    box: dict[str, Any] = {}

    def _reader() -> None:
        line = process.stdout.readline() if process.stdout is not None else b""
        box["line"] = line

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise AssertionError("timed out waiting for a JSON-RPC frame")
    line = box.get("line", b"")
    if not line:
        stderr = b"" if process.stderr is None else process.stderr.read()
        raise AssertionError(f"stdio closed stdout: {stderr.decode()}")
    loaded = json.loads(line.decode())
    assert isinstance(loaded, dict)
    return loaded


def _read_until_id(process: subprocess.Popen[bytes], msg_id: int, timeout: float) -> dict[str, Any]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        message = _read_rpc(process, timeout=max(0.1, deadline - time.time()))
        if message.get("id") == msg_id:
            return message
    raise AssertionError(f"did not receive JSON-RPC id {msg_id}")


def _read_until_method(process: subprocess.Popen[bytes], method: str, timeout: float) -> dict[str, Any]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        message = _read_rpc(process, timeout=max(0.1, deadline - time.time()))
        if message.get("method") == method:
            return message
    raise AssertionError(f"did not receive JSON-RPC method {method}")


def _wait_for_start_count(count_file: Path, expected: int, timeout: float) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if count_file.exists():
            text = count_file.read_text(encoding="utf-8").strip()
            if text.isdigit() and int(text) >= expected:
                return
        time.sleep(0.05)
    raise AssertionError(f"child start count did not reach {expected}")


def _wait_for_pid(pid_file: Path, timeout: float) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pid_file.exists():
            text = pid_file.read_text(encoding="utf-8").strip()
            if text:
                return int(text)
        time.sleep(0.05)
    raise AssertionError("child pid file was not written")


def _submit_connect(url: str, *, enabled: list[str]) -> None:
    with httpx.Client(timeout=8) as client:
        page = client.get(url)
        csrf = page.cookies["apikey_oauth_csrf"]
        probed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": API_KEY})
        assert probed.status_code == 200, probed.text
        assert API_KEY not in probed.text
        saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": enabled})
        assert saved.status_code == 200, saved.text
        assert API_KEY not in saved.text


def _pid_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if process.stdin is not None:
        try:
            process.stdin.close()
        except Exception:
            pass
        process.stdin = None
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
