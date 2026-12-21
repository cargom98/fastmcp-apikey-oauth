"""MCP JSON-RPC framing, a stdio tools probe, and a permission-enforcing proxy.

The wrapper never writes to stdout except forwarded or synthesized JSON-RPC
frames. Probe and proxy logs stay on stderr.
"""

from __future__ import annotations

import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from types import FrameType
from typing import IO, Any

from fastmcp_apikey_oauth.permissions import ToolInfo, ToolPermissionPolicy, filter_listed_tools, normalize_tools
from fastmcp_apikey_oauth.redact import register_secret, scrub

_PROTOCOL_VERSION = "2025-06-18"
_PROBE_TIMEOUT = 20.0
_DENIED = "Tool is not permitted"


class StdioProbeError(Exception):
    """The child MCP server could not be started or did not list tools."""


def probe_stdio_tools(
    command: Sequence[str],
    secrets: Mapping[str, str],
    *,
    timeout: float = _PROBE_TIMEOUT,
    stderr: IO[str] | None = None,
) -> list[ToolInfo]:
    """Spawn ``command``, run ``initialize`` + ``tools/list``, then stop the child."""

    if not command:
        raise StdioProbeError("stdio requires a command after --")
    for value in secrets.values():
        register_secret(value)
    child_env = dict(os.environ)
    child_env.update(secrets)
    try:
        process = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
        )
    except FileNotFoundError as exc:
        raise StdioProbeError(f"Command not found: {command[0]}") from exc
    except OSError as exc:
        raise StdioProbeError(f"Could not start {command[0]}: {exc}") from exc

    stderr_thread = threading.Thread(
        target=_drain_stderr,
        args=(process.stderr, stderr),
        name="stdio-probe-stderr",
        daemon=True,
    )
    stderr_thread.start()
    deadline = time.monotonic() + max(timeout, 1.0)
    try:
        assert process.stdin is not None
        assert process.stdout is not None
        frames: queue.Queue[dict[str, Any] | None] = queue.Queue()
        reader_thread = threading.Thread(
            target=_enqueue_frames,
            args=(process.stdout, frames),
            name="stdio-probe-stdout",
            daemon=True,
        )
        reader_thread.start()
        writer = _FrameWriter(process.stdin)
        writer.send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": _PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "fastmcp-apikey-oauth", "version": "0.5.0"},
                },
            }
        )
        initialized = _wait_for_id(frames, 1, deadline)
        if initialized.get("error"):
            raise StdioProbeError("The MCP server rejected initialize")
        writer.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        writer.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _wait_for_id(frames, 2, deadline)
        if listed.get("error"):
            raise StdioProbeError("The MCP server rejected tools/list")
        result = listed.get("result")
        tools_raw: object
        if isinstance(result, dict):
            tools_raw = result.get("tools")
        else:
            tools_raw = None
        if not isinstance(tools_raw, list):
            raise StdioProbeError("The MCP server did not return a tool list")
        return normalize_tools(tools_raw)
    except StdioProbeError:
        raise
    except Exception as exc:
        raise StdioProbeError("The MCP server could not be started or did not list tools") from exc
    finally:
        _stop_process(process)


def run_permission_proxy(
    command: Sequence[str],
    secrets: Mapping[str, str],
    policy: ToolPermissionPolicy,
    environ: Mapping[str, str] | None = None,
    *,
    client_stdin: IO[bytes] | None = None,
    client_stdout: IO[bytes] | None = None,
) -> int:
    """Proxy JSON-RPC between this process and the child, enforcing ``policy``."""

    if not command:
        raise StdioProbeError("stdio requires a command after --")
    child_env = dict(os.environ if environ is None else environ)
    child_env.update(secrets)
    try:
        process = subprocess.Popen(
            list(command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
        )
    except FileNotFoundError as exc:
        raise StdioProbeError(f"Command not found: {command[0]}") from exc
    except OSError as exc:
        raise StdioProbeError(f"Could not start {command[0]}: {exc}") from exc

    assert process.stdin is not None
    assert process.stdout is not None
    stderr_thread = threading.Thread(
        target=_drain_stderr,
        args=(process.stderr, None),
        name="stdio-proxy-stderr",
        daemon=True,
    )
    stderr_thread.start()
    client_in = sys.stdin.buffer if client_stdin is None else client_stdin
    client_out = sys.stdout.buffer if client_stdout is None else client_stdout
    child_in = process.stdin
    child_out = process.stdout
    list_ids: set[Any] = set()
    lock = threading.Lock()
    stop = threading.Event()

    def pump_client() -> None:
        reader = _FrameReader(client_in)
        writer = _FrameWriter(child_in)
        client_writer = _FrameWriter(client_out)
        try:
            while not stop.is_set():
                message = reader.read()
                if message is None:
                    break
                method = message.get("method")
                msg_id = message.get("id")
                if method == "tools/call":
                    params = message.get("params")
                    name = params.get("name") if isinstance(params, dict) else None
                    if not isinstance(name, str) or not policy.allows(name):
                        if msg_id is not None:
                            client_writer.send(_error(msg_id, _DENIED))
                        continue
                if method == "tools/list" and msg_id is not None:
                    with lock:
                        list_ids.add(_id_key(msg_id))
                writer.send(message)
        except Exception:
            pass
        finally:
            try:
                child_in.close()
            except Exception:
                pass

    def pump_child() -> None:
        reader = _FrameReader(child_out)
        writer = _FrameWriter(client_out)
        try:
            while not stop.is_set():
                message = reader.read()
                if message is None:
                    break
                msg_id = message.get("id")
                if msg_id is not None:
                    key = _id_key(msg_id)
                    with lock:
                        listed = key in list_ids
                        if listed:
                            list_ids.discard(key)
                    if listed:
                        message = _filter_list_response(message, policy)
                writer.send(message)
        except Exception:
            pass

    inbound = threading.Thread(target=pump_client, name="stdio-proxy-in", daemon=True)
    outbound = threading.Thread(target=pump_child, name="stdio-proxy-out", daemon=True)
    inbound.start()
    outbound.start()

    def _forward(signum: int, _frame: FrameType | None) -> None:
        if process.poll() is None:
            process.send_signal(signum)

    previous: dict[signal.Signals, Any] = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[signum] = signal.signal(signum, _forward)
        except (ValueError, OSError):
            continue
    try:
        returncode = process.wait()
    finally:
        stop.set()
        for signum, handler in previous.items():
            try:
                signal.signal(signum, handler)
            except (ValueError, OSError):
                continue
        inbound.join(timeout=2)
        outbound.join(timeout=2)
    if returncode is None:
        return 1
    if returncode < 0:
        return 128 + abs(returncode)
    return returncode


class _FrameReader:
    def __init__(self, stream: IO[bytes]) -> None:
        self._stream = stream
        self._mode: str | None = None

    def read(self) -> dict[str, Any] | None:
        while True:
            line = self._stream.readline()
            if not line:
                return None
            if self._mode == "headers" or (self._mode is None and line.lower().startswith(b"content-length:")):
                self._mode = "headers"
                message = self._read_headers(line)
                if message is not None:
                    return message
                continue
            self._mode = "ndjson"
            parsed = _parse_json_line(line)
            if parsed is not None:
                return parsed

    def _read_headers(self, first: bytes) -> dict[str, Any] | None:
        headers = [first]
        while True:
            line = self._stream.readline()
            if not line:
                return None
            if line in {b"\r\n", b"\n"}:
                break
            headers.append(line)
        length = 0
        for header in headers:
            if header.lower().startswith(b"content-length:"):
                try:
                    length = int(header.split(b":", 1)[1].strip())
                except ValueError:
                    return None
        if length <= 0:
            return None
        body = self._stream.read(length)
        if not body:
            return None
        try:
            loaded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return loaded if isinstance(loaded, dict) else None


class _FrameWriter:
    def __init__(self, stream: IO[bytes]) -> None:
        self._stream = stream
        self._lock = threading.Lock()

    def send(self, message: Mapping[str, Any]) -> None:
        payload = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        with self._lock:
            self._stream.write(payload)
            self._stream.flush()


def _parse_json_line(line: bytes) -> dict[str, Any] | None:
    text = line.strip()
    if not text:
        return None
    try:
        loaded = json.loads(text.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _enqueue_frames(stream: IO[bytes], frames: queue.Queue[dict[str, Any] | None]) -> None:
    reader = _FrameReader(stream)
    try:
        while True:
            message = reader.read()
            frames.put(message)
            if message is None:
                return
    except Exception:
        frames.put(None)


def _wait_for_id(
    frames: queue.Queue[dict[str, Any] | None],
    msg_id: int,
    deadline: float,
) -> dict[str, Any]:
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            message = frames.get(timeout=min(remaining, 0.2))
        except queue.Empty:
            continue
        if message is None:
            raise StdioProbeError("The MCP server exited before listing tools")
        if message.get("id") == msg_id:
            return message
    raise StdioProbeError("Timed out waiting for the MCP server")


def _filter_list_response(message: dict[str, Any], policy: ToolPermissionPolicy) -> dict[str, Any]:
    result = message.get("result")
    if not isinstance(result, dict):
        return message
    tools = result.get("tools")
    if not isinstance(tools, list):
        return message
    filtered = dict(message)
    filtered_result = dict(result)
    filtered_result["tools"] = filter_listed_tools(tools, policy)
    filtered["result"] = filtered_result
    return filtered


def _error(msg_id: Any, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32001, "message": message}}


def _id_key(msg_id: Any) -> Any:
    if isinstance(msg_id, bool):
        return ("bool", msg_id)
    return msg_id


def _drain_stderr(stream: IO[bytes] | None, target: IO[str] | None) -> None:
    if stream is None:
        return
    sink = sys.stderr if target is None else target
    try:
        for line in iter(stream.readline, b""):
            text = scrub(line.decode("utf-8", errors="replace"))
            sink.write(text)
            sink.flush()
    except Exception:
        return


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=2)
    except Exception:
        try:
            process.kill()
        except Exception:
            return
