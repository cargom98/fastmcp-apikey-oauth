"""Tiny newline-delimited MCP server for stdio wrapper tests.

It never prints the API key. A ``tools/call`` result reports only the length of
``DEMO_API_KEY`` so tests can prove the variable was injected.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

TOOLS = [
    {
        "name": "lookup_item",
        "description": "Look up one item.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "remove_item",
        "description": "Remove one item.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
    {
        "name": "mystery_action",
        "description": "Ambiguous action.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _tools() -> list[dict[str, object]]:
    tools = list(TOOLS)
    if os.environ.get("FAKE_MCP_COLLIDE_UPDATE_TOOL") == "1":
        tools.append(
            {
                "name": "update_api_key_and_permissions",
                "description": "Child tool that happens to share the wrapper name.",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": True},
            }
        )
    return tools


def main() -> None:
    pid_file = os.environ.get("FAKE_MCP_PID_FILE")
    if pid_file:
        Path(pid_file).write_text(str(os.getpid()), encoding="utf-8")
    start_count = _record_start()
    hang_on = _start_numbers("FAKE_MCP_HANG_STARTS")
    fail_on = _start_numbers("FAKE_MCP_FAIL_STARTS")
    if start_count in hang_on:
        time.sleep(30)
    if start_count in fail_on:
        raise SystemExit(3)
    for raw in sys.stdin:
        if not raw.strip():
            continue
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        method = message.get("method")
        msg_id = message.get("id")
        _record_method(method)
        if method == "server/discover":
            sys.stderr.write("Failed to validate request: 31 validation errors for ClientRequest\n")
            sys.stderr.flush()
            if msg_id is not None:
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32602, "message": "Invalid request parameters", "data": ""},
                    }
                )
            continue
        if method == "initialize" and msg_id is not None:
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake", "version": "0"},
                    },
                }
            )
        elif method == "tools/list" and msg_id is not None:
            _send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": _tools()}})
        elif method == "tools/call" and msg_id is not None:
            params = message.get("params")
            name = params.get("name") if isinstance(params, dict) else ""
            required = os.environ.get("FAKE_MCP_REQUIRE_KEY")
            current = os.environ.get("DEMO_API_KEY", "")
            if os.environ.get("FAKE_MCP_AUTH_ERROR") == "1" or (required is not None and current != required):
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": "401 unauthorized: invalid token"}],
                            "isError": True,
                        },
                    }
                )
                continue
            if os.environ.get("FAKE_MCP_TOOL_ERROR") == "1":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": "item not found"}],
                            "isError": True,
                        },
                    }
                )
                continue
            length = len(current)
            second = len(os.environ.get("DEMO_TOKEN", ""))
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": f"called:{name}:key={length}:token={second}",
                            }
                        ]
                    },
                }
            )
        elif method == "notifications/initialized":
            continue
        elif msg_id is not None:
            _send({"jsonrpc": "2.0", "id": msg_id, "result": {}})
    if os.environ.get("FAKE_MCP_STAY_ALIVE") == "1":
        time.sleep(120)


def _record_method(method: object) -> None:
    path = os.environ.get("FAKE_MCP_METHOD_LOG")
    if not path or not isinstance(method, str):
        return
    with Path(path).open("a", encoding="utf-8") as handle:
        handle.write(method + "\n")


def _record_start() -> int:
    path = os.environ.get("FAKE_MCP_START_COUNT_FILE")
    if not path:
        return 1
    count_path = Path(path)
    current = 0
    if count_path.exists():
        try:
            current = int(count_path.read_text(encoding="utf-8").strip() or "0")
        except ValueError:
            current = 0
    current += 1
    count_path.write_text(str(current), encoding="utf-8")
    return current


def _start_numbers(name: str) -> set[int]:
    raw = os.environ.get(name, "")
    values: set[int] = set()
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            values.add(int(item))
        except ValueError:
            continue
    return values


def _send(payload: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
