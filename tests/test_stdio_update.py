from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
from tests.test_stdio_cli import (
    API_KEY,
    ENV_VAR,
    NEW_KEY,
    SERVICE,
    _fake_mcp_command,
    _handshake_cli,
    _read_until_cli_id,
    _seed_file_keyring,
    _send_cli,
    _stop_cli,
    _subprocess_env,
    _username,
)
from tests.test_stdio_deferred import _read_until_method, _start_deferred, _submit_connect

from fastmcp_apikey_oauth.form import STDIO_UPDATED, UPDATE_RESTART_FAILED
from fastmcp_apikey_oauth.keychain import KEYRING_SERVICE, permissions_username
from fastmcp_apikey_oauth.permissions import ToolPermissionPolicy

UPDATE_TOOL = "update_api_key_and_permissions"


def test_update_tool_listed_after_deferred_setup(tmp_path: Path) -> None:
    process, url = _start_deferred(tmp_path)
    try:
        _handshake_cli(process)
        _submit_connect(url, enabled=["lookup_item"])
        changed = _read_until_method(process, "notifications/tools/list_changed", timeout=8)
        assert changed["method"] == "notifications/tools/list_changed"
        names = _list_tool_names(process, 3)
        assert names == ["lookup_item", UPDATE_TOOL]
        assert "connect_api_key" not in names
        called = _call_update_tool(process, 4)
        text = _tool_text(called)
        assert "http://127.0.0.1:" in text
        assert "/connect" in text
        assert "txn=" in text
        assert API_KEY not in text
        assert called["result"].get("isError") is not True
        update_url = _url_from_text(text)
        with httpx.Client(timeout=5) as client:
            page = client.get(update_url)
            assert page.status_code == 200
            assert "Keep stored API key" in page.text
            assert "checked" in page.text.split("Keep stored API key", 1)[0][-80:]
            assert API_KEY not in page.text
        stdout_blob = json.dumps([changed, called])
        assert API_KEY not in stdout_blob
        for line in stdout_blob.splitlines():
            if line.strip().startswith("{"):
                json.loads(line)
    finally:
        _stop_cli(process)


def test_update_tool_listed_on_fast_path_and_survives_restrictive_policy(tmp_path: Path) -> None:
    process = _start_ready(tmp_path, lookup=False, remove=False)
    try:
        _handshake_cli(process)
        names = _list_tool_names(process, 2)
        assert names == [UPDATE_TOOL]
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": UPDATE_TOOL, "arguments": {}}},
        )
        called = _read_until_cli_id(process, 3, timeout=5)
        text = _tool_text(called)
        assert "/connect" in text
        assert API_KEY not in text
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        denied = _read_until_cli_id(process, 4, timeout=5)
        assert "not permitted" in json.dumps(denied)
        assert process.poll() is None
    finally:
        _stop_cli(process)


def test_update_keep_replace_restart_and_list_changed(tmp_path: Path) -> None:
    process = _start_ready(tmp_path, lookup=True, remove=False)
    try:
        _handshake_cli(process)
        called = _call_update_tool(process, 2)
        url = _url_from_text(_tool_text(called))
        with httpx.Client(timeout=8) as client:
            page = client.get(url)
            assert "Keep stored API key" in page.text
            assert API_KEY not in page.text
            csrf = page.cookies["apikey_oauth_csrf"]
            probed = client.post(
                url,
                data={"csrf_token": csrf, "step": "key", "api_key": "", "keep_api_key": "yes"},
            )
            assert probed.status_code == 200, probed.text
            assert _checked(probed.text, "lookup_item")
            assert not _checked(probed.text, "remove_item")
            assert API_KEY not in probed.text
            saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"})
            assert saved.status_code == 200, saved.text
            assert STDIO_UPDATED in saved.text
        changed = _read_until_method(process, "notifications/tools/list_changed", timeout=8)
        assert changed["method"] == "notifications/tools/list_changed"
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        kept = _read_until_cli_id(process, 3, timeout=5)
        assert f"key={len(API_KEY)}" in _tool_text(kept)

        called_again = _call_update_tool(process, 4)
        url = _url_from_text(_tool_text(called_again))
        with httpx.Client(timeout=8) as client:
            page = client.get(url)
            csrf = page.cookies["apikey_oauth_csrf"]
            probed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": NEW_KEY})
            assert probed.status_code == 200, probed.text
            assert NEW_KEY not in probed.text
            saved = client.post(
                url,
                data={"csrf_token": csrf, "step": "permissions", "tool": ["lookup_item", "remove_item"]},
            )
            assert saved.status_code == 200, saved.text
        changed = _read_until_method(process, "notifications/tools/list_changed", timeout=8)
        assert changed["method"] == "notifications/tools/list_changed"
        names = _list_tool_names(process, 5)
        assert "lookup_item" in names
        assert "remove_item" in names
        assert UPDATE_TOOL in names
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        replaced = _read_until_cli_id(process, 6, timeout=5)
        assert f"key={len(NEW_KEY)}" in _tool_text(replaced)
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == NEW_KEY
        blob = json.dumps([called, kept, called_again, replaced, changed])
        assert API_KEY not in blob
        assert NEW_KEY not in blob
    finally:
        _stop_cli(process)


def test_failed_update_keeps_old_key_and_child(tmp_path: Path) -> None:
    count_file = tmp_path / "starts.txt"
    process = _start_ready(
        tmp_path,
        lookup=True,
        remove=False,
        extra_env={"FAKE_MCP_START_COUNT_FILE": str(count_file), "FAKE_MCP_FAIL_STARTS": "3"},
    )
    try:
        _handshake_cli(process)
        called = _call_update_tool(process, 2)
        url = _url_from_text(_tool_text(called))
        with httpx.Client(timeout=8) as client:
            page = client.get(url)
            csrf = page.cookies["apikey_oauth_csrf"]
            probed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": NEW_KEY})
            assert probed.status_code == 200, probed.text
            failed = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"})
            assert failed.status_code == 500
            assert UPDATE_RESTART_FAILED in failed.text
            assert NEW_KEY not in failed.text
            assert API_KEY not in failed.text
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == API_KEY
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        still = _read_until_cli_id(process, 3, timeout=5)
        assert f"key={len(API_KEY)}" in _tool_text(still)
        assert process.poll() is None
    finally:
        _stop_cli(process)


def test_stored_key_auth_failure_keeps_key_and_points_at_update_tool(tmp_path: Path) -> None:
    process = _start_ready(tmp_path, lookup=True, remove=False, extra_env={"FAKE_MCP_AUTH_ERROR": "1"})
    try:
        _handshake_cli(process)
        names = _list_tool_names(process, 2)
        assert UPDATE_TOOL in names
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        failed = _read_until_cli_id(process, 3, timeout=5)
        text = _tool_text(failed)
        assert "401 unauthorized" in text
        assert UPDATE_TOOL in text
        assert API_KEY not in text
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == API_KEY
        assert process.poll() is None
    finally:
        _stop_cli(process)


def test_ordinary_tool_error_is_not_treated_as_credential_failure(tmp_path: Path) -> None:
    process = _start_ready(tmp_path, lookup=True, remove=False, extra_env={"FAKE_MCP_TOOL_ERROR": "1"})
    try:
        _handshake_cli(process)
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        _read_until_cli_id(process, 2, timeout=5)
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        failed = _read_until_cli_id(process, 3, timeout=5)
        text = _tool_text(failed)
        assert text == "item not found"
        assert UPDATE_TOOL not in text
    finally:
        _stop_cli(process)


def test_stored_credentials_child_start_failure_stays_recoverable(tmp_path: Path) -> None:
    count_file = tmp_path / "starts.txt"
    process = _start_ready(
        tmp_path,
        lookup=True,
        remove=False,
        extra_env={
            "FAKE_MCP_START_COUNT_FILE": str(count_file),
            "FAKE_MCP_FAIL_STARTS": "1",
            "FAKE_MCP_REQUIRE_KEY": NEW_KEY,
        },
        probe_timeout=1.0,
    )
    try:
        _handshake_cli(process)
        names = _list_tool_names(process, 2)
        assert names == [UPDATE_TOOL]
        assert process.poll() is None
        called = _call_update_tool(process, 3)
        url = _url_from_text(_tool_text(called))
        with httpx.Client(timeout=8) as client:
            page = client.get(url)
            assert "Keep stored API key" in page.text
            csrf = page.cookies["apikey_oauth_csrf"]
            probed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": NEW_KEY})
            assert probed.status_code == 200, probed.text
            saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"})
            assert saved.status_code == 200, saved.text
        changed = _read_until_method(process, "notifications/tools/list_changed", timeout=8)
        assert changed["method"] == "notifications/tools/list_changed"
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        recovered = _read_until_cli_id(process, 4, timeout=5)
        assert f"key={len(NEW_KEY)}" in _tool_text(recovered)
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == NEW_KEY
        assert API_KEY not in json.dumps([called, changed, recovered])
    finally:
        _stop_cli(process)


def test_update_tool_name_collision_keeps_the_child_tool(tmp_path: Path) -> None:
    process = _start_ready(
        tmp_path,
        lookup=True,
        remove=False,
        extra_env={"FAKE_MCP_COLLIDE_UPDATE_TOOL": "1"},
        allow_update_name=True,
    )
    try:
        _handshake_cli(process)
        names = _list_tool_names(process, 2)
        assert "update_api_key_and_permissions" in names
        assert "fastmcp_update_api_key_and_permissions" in names
        _send_cli(
            process,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "update_api_key_and_permissions", "arguments": {}},
            },
        )
        child = _read_until_cli_id(process, 3, timeout=5)
        assert "called:update_api_key_and_permissions:" in _tool_text(child)
        _send_cli(
            process,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "fastmcp_update_api_key_and_permissions", "arguments": {}},
            },
        )
        wrapper = _read_until_cli_id(process, 4, timeout=5)
        assert "/connect" in _tool_text(wrapper)
    finally:
        _stop_cli(process)


def test_successful_replacement_after_auth_failure(tmp_path: Path) -> None:
    process = _start_ready(
        tmp_path,
        lookup=True,
        remove=False,
        extra_env={"FAKE_MCP_REQUIRE_KEY": NEW_KEY},
    )
    try:
        _handshake_cli(process)
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        failed = _read_until_cli_id(process, 2, timeout=5)
        assert UPDATE_TOOL in _tool_text(failed)
        called = _call_update_tool(process, 3)
        url = _url_from_text(_tool_text(called))
        with httpx.Client(timeout=8) as client:
            page = client.get(url)
            csrf = page.cookies["apikey_oauth_csrf"]
            probed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": NEW_KEY})
            assert probed.status_code == 200, probed.text
            saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"})
            assert saved.status_code == 200, saved.text
        _read_until_method(process, "notifications/tools/list_changed", timeout=8)
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        ok = _read_until_cli_id(process, 4, timeout=5)
        assert f"key={len(NEW_KEY)}" in _tool_text(ok)
        stored = json.loads((tmp_path / "keyring.json").read_text(encoding="utf-8"))
        assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == NEW_KEY
    finally:
        _stop_cli(process)


def _start_ready(
    tmp_path: Path,
    *,
    lookup: bool,
    remove: bool,
    extra_env: dict[str, str] | None = None,
    probe_timeout: float | None = None,
    allow_update_name: bool = False,
) -> subprocess.Popen[bytes]:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    tools = {"lookup_item": lookup, "remove_item": remove, "mystery_action": False}
    if allow_update_name:
        tools[UPDATE_TOOL] = True
    policy = ToolPermissionPolicy(
        allow_read=lookup,
        allow_write=remove,
        tools=tools,
        known=tuple(tools),
    )
    stored = json.loads(keyring_file.read_text(encoding="utf-8"))
    stored[f"{KEYRING_SERVICE}\0{permissions_username(SERVICE)}"] = policy.to_json()
    keyring_file.write_text(json.dumps(stored), encoding="utf-8")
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
        "12",
    ]
    if probe_timeout is not None:
        command.extend(["--probe-timeout", str(probe_timeout)])
    command.extend(["--", *_fake_mcp_command()])
    return subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=Path.cwd(),
    )


def _list_tool_names(process: subprocess.Popen[bytes], msg_id: int) -> list[str]:
    _send_cli(process, {"jsonrpc": "2.0", "id": msg_id, "method": "tools/list", "params": {}})
    listed = _read_until_cli_id(process, msg_id, timeout=5)
    tools = listed["result"]["tools"]  # type: ignore[index]
    assert isinstance(tools, list)
    return [str(tool["name"]) for tool in tools]


def _call_update_tool(process: subprocess.Popen[bytes], msg_id: int) -> dict[str, Any]:
    _send_cli(
        process,
        {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": {"name": UPDATE_TOOL, "arguments": {}}},
    )
    return _read_until_cli_id(process, msg_id, timeout=5)  # type: ignore[return-value]


def _tool_text(message: dict[str, Any]) -> str:
    return str(message["result"]["content"][0]["text"])


def _url_from_text(text: str) -> str:
    for part in text.split():
        cleaned = part.rstrip(".,)")
        if cleaned.startswith("http://127.0.0.1:") and "/connect?" in cleaned and "txn=" in cleaned:
            return cleaned
    raise AssertionError(f"no loopback /connect URL in {text!r}")


def _checked(html: str, name: str) -> bool:
    return "checked" in html.split(f'value="{name}"', 1)[1].split(">", 1)[0]
