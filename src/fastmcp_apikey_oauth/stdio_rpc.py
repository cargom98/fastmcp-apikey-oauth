"""MCP JSON-RPC framing, a stdio tools probe, and a permission-enforcing proxy.

The wrapper never writes to stdout except forwarded or synthesized JSON-RPC
frames. Probe and proxy logs stay on stderr.
"""

from __future__ import annotations

import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from types import FrameType
from typing import IO, Any

from fastmcp_apikey_oauth import __version__
from fastmcp_apikey_oauth.permissions import (
    MANAGE_TOOL_NAME,
    ToolInfo,
    ToolPermissionPolicy,
    filter_listed_tools,
    normalize_tools,
)
from fastmcp_apikey_oauth.redact import register_secret, scrub

_PROTOCOL_VERSION = "2025-06-18"
_PROBE_TIMEOUT = 30.0
_DENIED = "Tool is not permitted"
_DISCOVER = "server/discover"
_METHOD_NOT_FOUND = -32601
_SETUP_TOOL = "connect_api_key"
_UPDATE_TOOL = MANAGE_TOOL_NAME
_UPDATE_TOOL_FALLBACK = "fastmcp_update_api_key_and_permissions"
_UPDATE_TOOL_FALLBACK_2 = "fastmcp_apikey_oauth_update_api_key_and_permissions"
_INTERNAL_INIT_ID = "__fastmcp_apikey_oauth_initialize__"
_SETUP_TOOL_DESCRIPTION = (
    "API key setup is pending. Call this tool to get the local /connect URL. "
    "Opening that page lets you enter the key and choose tool permissions."
)
_UPDATE_TOOL_DESCRIPTION = (
    "Replace the stored API key or tool permissions. Call this tool to get the local "
    "/connect URL. The page can keep each stored secret or accept a replacement, and "
    "it starts from the saved Read/Write choices. This tool stays available even when "
    "other tools are turned off."
)
_CREDENTIAL_HINT = " The stored credentials were rejected. Call {tool} to replace the API key and permissions."
_AUTH_FAILURE = re.compile(
    r"(?:\b401\b|\bunauthorized\b|\binvalid token\b|\bexpired token\b|\btoken expired\b|"
    r"\bauthentication failed\b|\binvalid api key\b|\binvalid_api_key\b|"
    r"\bapi key expired\b|\bexpired api key\b|\binvalid credentials\b)",
    re.IGNORECASE,
)


class StdioProbeError(Exception):
    """The child MCP server could not be started or did not list tools."""


class StdioProbeTimeout(StdioProbeError):
    """The child MCP server did not finish initialize and tools/list in time."""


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
                    "clientInfo": {"name": "fastmcp-apikey-oauth", "version": __version__},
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
                if _answer_discover(message, client_writer):
                    continue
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
    raise StdioProbeTimeout("Timed out waiting for the MCP server")


def _filter_list_response(message: dict[str, Any], policy: ToolPermissionPolicy | None) -> dict[str, Any]:
    result = message.get("result")
    if not isinstance(result, dict):
        return message
    tools = result.get("tools")
    if not isinstance(tools, list):
        return message
    filtered = dict(message)
    filtered_result = dict(result)
    filtered_result["tools"] = tools if policy is None else filter_listed_tools(tools, policy)
    filtered["result"] = filtered_result
    return filtered


def _error(msg_id: Any, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32001, "message": message}}


def _answer_discover(message: Mapping[str, Any], writer: _FrameWriter) -> bool:
    """Keep ``server/discover`` off a handshake-era child.

    MCP Python SDK 2.4.1 probes this method first. SDK 1.x does not know it, so
    forwarding the probe makes that child print one validation error per known
    request type. This wrapper speaks the initialize handshake, so it answers
    Method not found and lets a ``mode='auto'`` client fall back cleanly.
    """

    if message.get("method") != _DISCOVER:
        return False
    msg_id = message.get("id")
    if msg_id is not None:
        writer.send(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": _METHOD_NOT_FOUND, "message": "Method not found"},
            }
        )
    return True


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


def _stop_process(process: Any) -> None:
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


def run_deferred_stdio_connect(
    command: Sequence[str],
    *,
    connect_url: str,
    submitted: threading.Event,
    load_credentials: Callable[[], tuple[Mapping[str, str], ToolPermissionPolicy]],
    timeout: float,
    open_browser: bool,
    probe_timeout: float = _PROBE_TIMEOUT,
    reopen_connect: Callable[[], None] | None = None,
    reset_connect: Callable[[], None] | None = None,
    close_connect: Callable[[], None] | None = None,
    client_stdin: IO[bytes] | None = None,
    client_stdout: IO[bytes] | None = None,
) -> int:
    """Answer MCP setup RPCs while ``/connect`` is pending, then hot-swap to the child.

    While the MCP client stdin pipe stays open, ``timeout`` does not end setup.
    If the client closes stdin before the form is submitted, this keeps waiting
    until submit or ``timeout`` from disconnect and returns without spawning a
    long-lived child. A failed child start after Save returns to setup mode.
    """

    if not command:
        raise StdioProbeError("stdio requires a command after --")
    client_in = sys.stdin.buffer if client_stdin is None else client_stdin
    client_out = sys.stdout.buffer if client_stdout is None else client_stdout
    client_writer = _FrameWriter(client_out)
    state = _DeferredState()
    stop = threading.Event()
    child_box: dict[str, subprocess.Popen[bytes]] = {}

    def handle_setup(message: dict[str, Any]) -> None:
        _handle_setup_message(
            message,
            writer=client_writer,
            connect_url=connect_url,
            open_browser=open_browser,
            reopen_connect=reopen_connect,
            saved_initialize=state,
        )

    def pump_client() -> None:
        reader = _FrameReader(client_in)
        try:
            while not stop.is_set():
                message = reader.read()
                if message is None:
                    state.client_eof.set()
                    with state.lock:
                        mode = state.mode
                    if mode == "proxy":
                        child = child_box.get("process")
                        if child is not None and child.stdin is not None:
                            try:
                                child.stdin.close()
                            except Exception:
                                pass
                    return
                with state.lock:
                    mode = state.mode
                    if mode == "switching":
                        state.queued.append(message)
                        continue
                    child_writer = state.child_writer
                    policy = state.policy
                if mode == "setup":
                    handle_setup(message)
                    continue
                if child_writer is None or policy is None:
                    continue
                _forward_client_message(message, child_writer, client_writer, policy, state.list_ids, state.lock)
        except Exception:
            state.client_eof.set()

    inbound = threading.Thread(target=pump_client, name="stdio-deferred-in", daemon=True)
    inbound.start()
    try:
        while True:
            submitted_ok = _wait_for_form_submit(submitted, state.client_eof, timeout)
            if not submitted_ok:
                stop.set()
                raise StdioProbeError(f"Timed out after {timeout:g} seconds waiting for the API key form")
            if state.client_eof.is_set():
                stop.set()
                inbound.join(timeout=2)
                return 0

            secrets, policy = load_credentials()
            for value in secrets.values():
                register_secret(str(value))
            with state.lock:
                state.mode = "switching"
                state.policy = policy

            process: subprocess.Popen[bytes] | None = None
            frames: queue.Queue[dict[str, Any] | None] = queue.Queue()
            child_writer: _FrameWriter | None = None
            held: list[dict[str, Any]] = []
            try:
                process = _spawn_piped_child(command, secrets)
                child_box["process"] = process
                if process.stdin is None or process.stdout is None:
                    raise StdioProbeError("The MCP server could not be started or did not list tools")
                stderr_thread = threading.Thread(
                    target=_drain_stderr,
                    args=(process.stderr, None),
                    name="stdio-deferred-stderr",
                    daemon=True,
                )
                stderr_thread.start()
                reader_thread = threading.Thread(
                    target=_enqueue_frames,
                    args=(process.stdout, frames),
                    name="stdio-deferred-stdout",
                    daemon=True,
                )
                reader_thread.start()
                child_writer = _FrameWriter(process.stdin)
                held = _initialize_child(
                    child_writer,
                    frames,
                    state.initialize_params,
                    time.monotonic() + max(probe_timeout, 1.0),
                )
            except (StdioProbeError, OSError) as exc:
                _recover_failed_child_start(
                    process,
                    child_box=child_box,
                    state=state,
                    submitted=submitted,
                    reset_connect=reset_connect,
                    handle_setup=handle_setup,
                    error=exc,
                )
                if state.client_eof.is_set():
                    stop.set()
                    inbound.join(timeout=2)
                    return 0
                continue

            assert process is not None
            assert child_writer is not None
            if close_connect is not None:
                threading.Thread(target=close_connect, name="stdio-connect-close", daemon=True).start()
            return _run_deferred_proxy(
                process,
                frames=frames,
                held=held,
                child_writer=child_writer,
                policy=policy,
                state=state,
                client_writer=client_writer,
                stop=stop,
                inbound=inbound,
            )
    finally:
        stop.set()
        leftover = child_box.get("process")
        if leftover is not None:
            _stop_process(leftover)
        inbound.join(timeout=2)


class _DeferredState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.mode = "setup"
        self.queued: list[dict[str, Any]] = []
        self.list_ids: set[Any] = set()
        self.client_eof = threading.Event()
        self.initialize_params: dict[str, Any] | None = None
        self.child_writer: _FrameWriter | None = None
        self.policy: ToolPermissionPolicy | None = None
        self.start_failed = False


def _run_deferred_proxy(
    process: subprocess.Popen[bytes],
    *,
    frames: queue.Queue[dict[str, Any] | None],
    held: list[dict[str, Any]],
    child_writer: _FrameWriter,
    policy: ToolPermissionPolicy,
    state: _DeferredState,
    client_writer: _FrameWriter,
    stop: threading.Event,
    inbound: threading.Thread,
) -> int:
    def pump_child() -> None:
        try:
            for held_message in held:
                _emit_child_message(held_message, client_writer, policy, state.list_ids, state.lock)
            while not stop.is_set():
                try:
                    message = frames.get(timeout=0.2)
                except queue.Empty:
                    if process.poll() is not None:
                        break
                    continue
                if message is None:
                    break
                if message.get("id") == _INTERNAL_INIT_ID:
                    continue
                _emit_child_message(message, client_writer, policy, state.list_ids, state.lock)
        except Exception:
            pass

    outbound = threading.Thread(target=pump_child, name="stdio-deferred-out", daemon=True)
    outbound.start()
    with state.lock:
        state.child_writer = child_writer
        state.mode = "proxy"
        queued = list(state.queued)
        state.queued.clear()
    for message in queued:
        _forward_client_message(message, child_writer, client_writer, policy, state.list_ids, state.lock)
    if not state.client_eof.is_set():
        client_writer.send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})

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
        if state.client_eof.is_set() and process.stdin is not None:
            try:
                process.stdin.close()
            except Exception:
                pass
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
        _stop_process(process)
    if returncode is None:
        return 1
    if returncode < 0:
        return 128 + abs(returncode)
    return returncode


def _wait_for_form_submit(
    submitted: threading.Event,
    client_eof: threading.Event,
    timeout: float,
) -> bool:
    """Wait for Save. After client EOF, bound the wait by ``timeout``.

    While stdin is still open the form stays available past ``timeout``.
    Returns False only when the client has disconnected and the bounded wait expires.
    """

    eof_deadline: float | None = None
    noted_timeout = False
    connected_deadline = time.monotonic() + timeout
    while not submitted.is_set():
        if client_eof.is_set():
            if eof_deadline is None:
                eof_deadline = time.monotonic() + timeout
            remaining = eof_deadline - time.monotonic()
            if remaining <= 0:
                return False
            submitted.wait(timeout=min(remaining, 0.1))
            continue
        if not noted_timeout and time.monotonic() >= connected_deadline:
            noted_timeout = True
            _log_stderr("Form timeout elapsed; still waiting for /connect because the MCP client is connected")
        submitted.wait(timeout=0.1)
    return True


def _recover_failed_child_start(
    process: subprocess.Popen[bytes] | None,
    *,
    child_box: dict[str, Any],
    state: _DeferredState,
    submitted: threading.Event,
    reset_connect: Callable[[], None] | None,
    handle_setup: Callable[[dict[str, Any]], None],
    error: BaseException,
) -> None:
    if process is not None:
        _stop_process(process)
    child_box.pop("process", None)
    if isinstance(error, StdioProbeTimeout):
        _log_stderr("stdio child start timed out")
    else:
        _log_stderr("stdio child failed to start")
    with state.lock:
        state.mode = "setup"
        state.child_writer = None
        state.policy = None
        state.start_failed = True
        queued = list(state.queued)
        state.queued.clear()
    submitted.clear()
    if reset_connect is not None:
        reset_connect()
    for message in queued:
        handle_setup(message)


def _log_stderr(message: str) -> None:
    sys.stderr.write(scrub(message) + "\n")
    sys.stderr.flush()


def _handle_setup_message(
    message: dict[str, Any],
    *,
    writer: _FrameWriter,
    connect_url: str,
    open_browser: bool,
    reopen_connect: Callable[[], None] | None,
    saved_initialize: _DeferredState,
) -> None:
    method = message.get("method")
    msg_id = message.get("id")
    if method == "initialize" and msg_id is not None:
        params = message.get("params")
        saved_initialize.initialize_params = dict(params) if isinstance(params, dict) else {}
        requested = saved_initialize.initialize_params.get("protocolVersion")
        protocol = requested if isinstance(requested, str) and requested else _PROTOCOL_VERSION
        writer.send(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": protocol,
                    "capabilities": {"tools": {"listChanged": True}},
                    "serverInfo": {"name": "fastmcp-apikey-oauth", "version": __version__},
                },
            }
        )
        return
    if method == "notifications/initialized":
        return
    if _answer_discover(message, writer):
        return
    if method == "ping" and msg_id is not None:
        writer.send({"jsonrpc": "2.0", "id": msg_id, "result": {}})
        return
    if method == "tools/list" and msg_id is not None:
        writer.send(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "tools": [
                        {
                            "name": _SETUP_TOOL,
                            "description": _SETUP_TOOL_DESCRIPTION,
                            "inputSchema": {"type": "object", "properties": {}},
                            "annotations": {"readOnlyHint": True},
                        }
                    ]
                },
            }
        )
        return
    if method == "tools/call" and msg_id is not None:
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if name == _SETUP_TOOL:
            if open_browser:
                if reopen_connect is not None:
                    reopen_connect()
            pending = (
                "The previous MCP server start failed or timed out. API key setup is pending. "
                if saved_initialize.start_failed
                else "API key setup is pending. "
            )
            writer.send(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    f"{pending}Open this local URL to enter the key "
                                    f"and choose tool permissions: {connect_url}"
                                ),
                            }
                        ]
                    },
                }
            )
            return
        writer.send(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"API key setup is pending. Complete setup at {connect_url} before calling other tools."
                            ),
                        }
                    ],
                    "isError": True,
                },
            }
        )
        return
    if msg_id is not None:
        writer.send(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": "Method not found"},
            }
        )


def _spawn_piped_child(
    command: Sequence[str],
    secrets: Mapping[str, str],
    spawn_child: Callable[[Sequence[str], Mapping[str, str]], Any] | None = None,
) -> Any:
    if spawn_child is not None:
        return spawn_child(command, secrets)
    child_env = dict(os.environ)
    child_env.update(secrets)
    try:
        return subprocess.Popen(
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


def _initialize_child(
    writer: _FrameWriter,
    frames: queue.Queue[dict[str, Any] | None],
    saved_params: dict[str, Any] | None,
    deadline: float,
) -> list[dict[str, Any]]:
    params = (
        dict(saved_params)
        if saved_params
        else {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "fastmcp-apikey-oauth", "version": __version__},
        }
    )
    writer.send({"jsonrpc": "2.0", "id": _INTERNAL_INIT_ID, "method": "initialize", "params": params})
    held: list[dict[str, Any]] = []
    initialized = _wait_for_id_holding(frames, _INTERNAL_INIT_ID, deadline, held)
    if initialized.get("error"):
        raise StdioProbeError("The MCP server rejected initialize")
    writer.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    return held


def _wait_for_id_holding(
    frames: queue.Queue[dict[str, Any] | None],
    msg_id: Any,
    deadline: float,
    held: list[dict[str, Any]],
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
        held.append(message)
    raise StdioProbeTimeout("Timed out waiting for the MCP server")


def _forward_client_message(
    message: dict[str, Any],
    child_writer: _FrameWriter,
    client_writer: _FrameWriter,
    policy: ToolPermissionPolicy | None,
    list_ids: set[Any],
    lock: threading.Lock,
) -> None:
    method = message.get("method")
    msg_id = message.get("id")
    if _answer_discover(message, client_writer):
        return
    if method == "tools/call":
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or (policy is not None and not policy.allows(name)):
            if msg_id is not None:
                client_writer.send(_error(msg_id, _DENIED))
            return
    if method == "tools/list" and msg_id is not None:
        with lock:
            list_ids.add(_id_key(msg_id))
    try:
        child_writer.send(message)
    except (BrokenPipeError, ValueError, OSError):
        return


def _emit_child_message(
    message: dict[str, Any],
    client_writer: _FrameWriter,
    policy: ToolPermissionPolicy | None,
    list_ids: set[Any],
    lock: threading.Lock,
) -> None:
    msg_id = message.get("id")
    if msg_id is not None:
        key = _id_key(msg_id)
        with lock:
            listed = key in list_ids
            if listed:
                list_ids.discard(key)
        if listed:
            message = _filter_list_response(message, policy)
    client_writer.send(message)


def run_stdio_runtime(
    command: Sequence[str],
    *,
    secrets: Mapping[str, str] | None,
    policy: ToolPermissionPolicy | None,
    connect_url: str,
    submitted: threading.Event,
    load_credentials: Callable[[], tuple[Mapping[str, str], ToolPermissionPolicy]],
    timeout: float,
    open_browser: bool,
    probe_timeout: float = _PROBE_TIMEOUT,
    reopen_connect: Callable[[], None] | None = None,
    reset_connect: Callable[[], None] | None = None,
    enter_update_mode: Callable[[Mapping[str, str], ToolPermissionPolicy | None], None] | None = None,
    complete_update: Callable[[str | None], None] | None = None,
    restore_credentials: Callable[[Mapping[str, str], ToolPermissionPolicy | None], None] | None = None,
    setup_pending: bool = False,
    client_stdin: IO[bytes] | None = None,
    client_stdout: IO[bytes] | None = None,
    spawn_child: Callable[[Sequence[str], Mapping[str, str]], Any] | None = None,
) -> int:
    """Run setup or a live proxied child, including in-session credential updates."""

    if not command:
        raise StdioProbeError("stdio requires a command after --")
    client_in = sys.stdin.buffer if client_stdin is None else client_stdin
    client_out = sys.stdout.buffer if client_stdout is None else client_stdout
    client_writer = _FrameWriter(client_out)
    state = _RuntimeState()
    state.connect_url = connect_url
    state.open_browser = open_browser
    state.reopen_connect = reopen_connect
    if setup_pending:
        state.mode = "setup"
    else:
        state.mode = "starting"
        state.secrets = dict(secrets or {})
        state.policy = policy
        for value in state.secrets.values():
            register_secret(str(value))
    stop = threading.Event()
    child_box: dict[str, Any] = {}

    def handle_local(message: dict[str, Any]) -> None:
        with state.lock:
            mode = state.mode
        if mode == "setup":
            _handle_setup_message(
                message,
                writer=client_writer,
                connect_url=connect_url,
                open_browser=open_browser,
                reopen_connect=reopen_connect,
                saved_initialize=state,
            )
            return
        _handle_recover_message(message, writer=client_writer, state=state)

    def pump_client() -> None:
        reader = _FrameReader(client_in)
        try:
            while not stop.is_set():
                message = reader.read()
                if message is None:
                    state.client_eof.set()
                    with state.lock:
                        mode = state.mode
                        child = child_box.get("process")
                    if mode in {"proxy", "switching", "starting"} and child is not None and child.stdin is not None:
                        try:
                            child.stdin.close()
                        except Exception:
                            pass
                    return
                with state.lock:
                    mode = state.mode
                    if mode == "switching":
                        state.queued.append(message)
                        continue
                    child_writer = state.child_writer
                    current_policy = state.policy
                if mode in {"setup", "recover"}:
                    handle_local(message)
                    continue
                if _is_update_call(message, state):
                    _reply_update_tool(message, client_writer, state)
                    continue
                if mode == "starting":
                    process = child_box.get("process")
                    if process is None or process.poll() is not None:
                        handle_local(message)
                        continue
                    _handle_starting_message(message, client_writer, state)
                    continue
                if child_writer is None:
                    continue
                _track_client_request(message, state)
                _forward_client_message(
                    message,
                    child_writer,
                    client_writer,
                    current_policy,
                    state.list_ids,
                    state.lock,
                )
        except Exception:
            state.client_eof.set()

    inbound = threading.Thread(target=pump_client, name="stdio-runtime-in", daemon=True)
    outbound: threading.Thread | None = None
    try:
        if not setup_pending:
            started = _start_runtime_child(
                command,
                state.secrets,
                state=state,
                child_box=child_box,
                probe_timeout=probe_timeout,
                initialize_params=None,
                spawn_child=spawn_child,
            )
            if started is None:
                _enter_recover(state, child_box, reset_connect=None)
            else:
                process, frames, held, child_writer = started
                if process.poll() is not None:
                    _enter_recover(state, child_box, reset_connect=None)
                else:
                    outbound = _start_runtime_outbound(
                        process,
                        frames=frames,
                        held=held,
                        child_writer=child_writer,
                        state=state,
                        client_writer=client_writer,
                        stop=stop,
                        mode="starting",
                    )
                    if enter_update_mode is not None:
                        enter_update_mode(state.secrets, state.policy)
        inbound.start()

        while True:
            if setup_pending or state.mode == "setup":
                submitted_ok = _wait_for_form_submit(submitted, state.client_eof, timeout)
                if not submitted_ok:
                    stop.set()
                    raise StdioProbeError(f"Timed out after {timeout:g} seconds waiting for the API key form")
                if state.client_eof.is_set():
                    stop.set()
                    inbound.join(timeout=2)
                    return 0
                new_secrets, new_policy = load_credentials()
                for value in new_secrets.values():
                    register_secret(str(value))
                with state.lock:
                    state.mode = "switching"
                    state.policy = new_policy
                started = _start_runtime_child(
                    command,
                    new_secrets,
                    state=state,
                    child_box=child_box,
                    probe_timeout=probe_timeout,
                    initialize_params=state.initialize_params,
                    force_initialize=True,
                    spawn_child=spawn_child,
                )
                if started is None:
                    _recover_failed_setup_start(
                        child_box=child_box,
                        state=state,
                        submitted=submitted,
                        reset_connect=reset_connect,
                        handle_setup=handle_local,
                    )
                    if state.client_eof.is_set():
                        stop.set()
                        inbound.join(timeout=2)
                        return 0
                    continue
                process, frames, held, child_writer = started
                if outbound is not None:
                    outbound.join(timeout=1)
                outbound = _activate_runtime_child(
                    process,
                    frames=frames,
                    held=held,
                    child_writer=child_writer,
                    secrets=new_secrets,
                    policy=new_policy,
                    state=state,
                    client_writer=client_writer,
                    stop=stop,
                    notify=True,
                )
                if enter_update_mode is not None:
                    enter_update_mode(new_secrets, new_policy)
                setup_pending = False
                continue

            # Live session: wait for an update Save, child exit, or client EOF.
            while not submitted.is_set() and not state.client_eof.is_set() and not stop.is_set():
                current = child_box.get("process")
                if state.mode in {"proxy", "starting"} and current is not None and current.poll() is not None:
                    break
                if state.mode == "recover" and state.client_eof.is_set():
                    break
                submitted.wait(timeout=0.1)

            if state.client_eof.is_set():
                stop.set()
                current = child_box.get("process")
                returncode = 0 if current is None else current.wait()
                inbound.join(timeout=2)
                if outbound is not None:
                    outbound.join(timeout=2)
                return _exit_code(returncode)

            if submitted.is_set() and state.mode in {"proxy", "recover"}:
                previous_secrets = dict(state.secrets)
                previous_policy = state.policy
                previous_process = child_box.get("process")
                try:
                    new_secrets, new_policy = load_credentials()
                except Exception:
                    submitted.clear()
                    if complete_update is not None:
                        complete_update("The API key form closed without a key")
                    continue
                for value in new_secrets.values():
                    register_secret(str(value))
                with state.lock:
                    state.mode = "switching"
                started = _start_runtime_child(
                    command,
                    new_secrets,
                    state=state,
                    child_box=child_box,
                    probe_timeout=probe_timeout,
                    initialize_params=state.initialize_params,
                    keep_existing=True,
                    force_initialize=True,
                    spawn_child=spawn_child,
                )
                if started is None:
                    if restore_credentials is not None:
                        restore_credentials(previous_secrets, previous_policy)
                    with state.lock:
                        state.secrets = previous_secrets
                        state.policy = previous_policy
                        healthy = previous_process is not None and previous_process.poll() is None
                        state.mode = "proxy" if healthy else "recover"
                        queued = list(state.queued)
                        state.queued.clear()
                        held_writer = state.child_writer
                    submitted.clear()
                    if reset_connect is not None:
                        reset_connect()
                    if complete_update is not None:
                        complete_update(
                            "The MCP server could not be restarted with the new credentials. "
                            "The previous key was kept. Try again."
                        )
                    for message in queued:
                        if healthy and held_writer is not None:
                            if _is_update_call(message, state):
                                _reply_update_tool(message, client_writer, state)
                            else:
                                _track_client_request(message, state)
                                _forward_client_message(
                                    message,
                                    held_writer,
                                    client_writer,
                                    previous_policy,
                                    state.list_ids,
                                    state.lock,
                                )
                        else:
                            handle_local(message)
                    continue
                process, frames, held, child_writer = started
                if previous_process is not None and previous_process is not process:
                    _stop_process(previous_process)
                if outbound is not None:
                    outbound.join(timeout=1)
                outbound = _activate_runtime_child(
                    process,
                    frames=frames,
                    held=held,
                    child_writer=child_writer,
                    secrets=new_secrets,
                    policy=new_policy,
                    state=state,
                    client_writer=client_writer,
                    stop=stop,
                    notify=True,
                )
                submitted.clear()
                if enter_update_mode is not None:
                    enter_update_mode(new_secrets, new_policy)
                if complete_update is not None:
                    complete_update(None)
                continue

            current = child_box.get("process")
            if state.mode in {"proxy", "starting"} and current is not None and current.poll() is not None:
                if state.initialized and state.mode == "proxy" and not state.client_eof.is_set():
                    stop.set()
                    returncode = current.wait()
                    inbound.join(timeout=2)
                    if outbound is not None:
                        outbound.join(timeout=2)
                    return _exit_code(returncode)
                with state.lock:
                    queued = list(state.queued)
                    state.queued.clear()
                _enter_recover(state, child_box, reset_connect=None)
                if state.initialize_reply_id is not None and not state.initialize_answered:
                    handle_local(
                        {
                            "jsonrpc": "2.0",
                            "id": state.initialize_reply_id,
                            "method": "initialize",
                            "params": state.initialize_params or {},
                        }
                    )
                for message in queued:
                    handle_local(message)
                if state.initialize_answered and not state.client_eof.is_set():
                    client_writer.send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
                continue

            if state.mode == "recover":
                submitted.wait(timeout=0.1)
                continue

            stop.set()
            return 0
    finally:
        stop.set()
        leftover = child_box.get("process")
        if leftover is not None:
            _stop_process(leftover)
        inbound.join(timeout=2)
        if outbound is not None:
            outbound.join(timeout=2)


class _RuntimeState(_DeferredState):
    def __init__(self) -> None:
        super().__init__()
        self.secrets: dict[str, str] = {}
        self.call_ids: set[Any] = set()
        self.init_ids: set[Any] = set()
        self.child_tool_names: set[str] = set()
        self.update_tool_name = _UPDATE_TOOL
        self.connect_url = ""
        self.open_browser = False
        self.reopen_connect: Callable[[], None] | None = None
        self.initialized = False
        self.initialize_reply_id: Any = None
        self.initialize_answered = False


def _start_runtime_child(
    command: Sequence[str],
    secrets: Mapping[str, str],
    *,
    state: _RuntimeState,
    child_box: dict[str, Any],
    probe_timeout: float,
    initialize_params: dict[str, Any] | None,
    keep_existing: bool = False,
    force_initialize: bool = False,
    spawn_child: Callable[[Sequence[str], Mapping[str, str]], Any] | None = None,
) -> tuple[Any, queue.Queue[dict[str, Any] | None], list[dict[str, Any]], _FrameWriter] | None:
    previous = child_box.get("process") if keep_existing else None
    process: Any | None = None
    try:
        process = _spawn_piped_child(command, secrets, spawn_child=spawn_child)
        if not keep_existing:
            child_box["process"] = process
        if process.stdin is None or process.stdout is None:
            raise StdioProbeError("The MCP server could not be started or did not list tools")
        stderr_thread = threading.Thread(
            target=_drain_stderr,
            args=(process.stderr, None),
            name="stdio-runtime-stderr",
            daemon=True,
        )
        stderr_thread.start()
        frames: queue.Queue[dict[str, Any] | None] = queue.Queue()
        reader_thread = threading.Thread(
            target=_enqueue_frames,
            args=(process.stdout, frames),
            name="stdio-runtime-stdout",
            daemon=True,
        )
        reader_thread.start()
        child_writer = _FrameWriter(process.stdin)
        held: list[dict[str, Any]] = []
        if force_initialize or initialize_params is not None or state.initialize_params is not None:
            held = _initialize_child(
                child_writer,
                frames,
                initialize_params or state.initialize_params,
                time.monotonic() + max(probe_timeout, 1.0),
            )
            state.initialized = True
        child_box["process"] = process
        return process, frames, held, child_writer
    except (StdioProbeError, OSError):
        if process is not None:
            _stop_process(process)
        if not keep_existing:
            child_box.pop("process", None)
        elif previous is not None:
            child_box["process"] = previous
        _log_stderr("stdio child failed to start")
        return None


def _start_runtime_outbound(
    process: Any,
    *,
    frames: queue.Queue[dict[str, Any] | None],
    held: list[dict[str, Any]],
    child_writer: _FrameWriter,
    state: _RuntimeState,
    client_writer: _FrameWriter,
    stop: threading.Event,
    mode: str = "proxy",
) -> threading.Thread:
    def pump_child() -> None:
        try:
            for held_message in held:
                _emit_runtime_child_message(held_message, client_writer, state)
            while not stop.is_set():
                try:
                    message = frames.get(timeout=0.2)
                except queue.Empty:
                    if process.poll() is not None:
                        break
                    continue
                if message is None:
                    break
                if message.get("id") == _INTERNAL_INIT_ID:
                    continue
                _emit_runtime_child_message(message, client_writer, state)
        except Exception:
            pass

    outbound = threading.Thread(target=pump_child, name="stdio-runtime-out", daemon=True)
    outbound.start()
    with state.lock:
        state.child_writer = child_writer
        if state.mode != "setup":
            state.mode = mode
    return outbound


def _activate_runtime_child(
    process: Any,
    *,
    frames: queue.Queue[dict[str, Any] | None],
    held: list[dict[str, Any]],
    child_writer: _FrameWriter,
    secrets: Mapping[str, str],
    policy: ToolPermissionPolicy | None,
    state: _RuntimeState,
    client_writer: _FrameWriter,
    stop: threading.Event,
    notify: bool,
) -> threading.Thread:
    outbound = _start_runtime_outbound(
        process,
        frames=frames,
        held=held,
        child_writer=child_writer,
        state=state,
        client_writer=client_writer,
        stop=stop,
    )
    with state.lock:
        state.secrets = dict(secrets)
        state.policy = policy
        state.mode = "proxy"
        queued = list(state.queued)
        state.queued.clear()
        state.initialized = True
    for message in queued:
        if _is_update_call(message, state):
            _reply_update_tool(message, client_writer, state)
            continue
        _track_client_request(message, state)
        _forward_client_message(message, child_writer, client_writer, policy, state.list_ids, state.lock)
    if notify and not state.client_eof.is_set():
        client_writer.send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
    return outbound


def _enter_recover(
    state: _RuntimeState,
    child_box: dict[str, Any],
    *,
    reset_connect: Callable[[], None] | None,
) -> None:
    leftover = child_box.pop("process", None)
    if leftover is not None:
        _stop_process(leftover)
    with state.lock:
        state.mode = "recover"
        state.child_writer = None
        queued = list(state.queued)
        state.queued.clear()
    if reset_connect is not None:
        reset_connect()
    _log_stderr("stdio child failed to start; waiting for updated credentials")
    del queued


def _recover_failed_setup_start(
    *,
    child_box: dict[str, Any],
    state: _RuntimeState,
    submitted: threading.Event,
    reset_connect: Callable[[], None] | None,
    handle_setup: Callable[[dict[str, Any]], None],
) -> None:
    leftover = child_box.pop("process", None)
    if leftover is not None:
        _stop_process(leftover)
    with state.lock:
        state.mode = "setup"
        state.child_writer = None
        state.start_failed = True
        queued = list(state.queued)
        state.queued.clear()
    submitted.clear()
    if reset_connect is not None:
        reset_connect()
    for message in queued:
        handle_setup(message)


def _handle_starting_message(message: dict[str, Any], writer: _FrameWriter, state: _RuntimeState) -> None:
    method = message.get("method")
    msg_id = message.get("id")
    if _answer_discover(message, writer):
        return
    if method == "initialize" and msg_id is not None:
        params = message.get("params")
        state.initialize_params = dict(params) if isinstance(params, dict) else {}
        state.initialize_reply_id = msg_id
        with state.lock:
            child_writer = state.child_writer
        if child_writer is None:
            with state.lock:
                state.queued.append(message)
            return
        with state.lock:
            state.init_ids.add(_id_key(msg_id))
        try:
            child_writer.send(message)
        except (BrokenPipeError, ValueError, OSError):
            _handle_recover_message(message, writer=writer, state=state)
        return
    with state.lock:
        state.queued.append(message)


def _handle_recover_message(message: dict[str, Any], *, writer: _FrameWriter, state: _RuntimeState) -> None:
    method = message.get("method")
    msg_id = message.get("id")
    if method == "initialize" and msg_id is not None:
        params = message.get("params")
        state.initialize_params = dict(params) if isinstance(params, dict) else {}
        requested = state.initialize_params.get("protocolVersion")
        protocol = requested if isinstance(requested, str) and requested else _PROTOCOL_VERSION
        writer.send(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": protocol,
                    "capabilities": {"tools": {"listChanged": True}},
                    "serverInfo": {"name": "fastmcp-apikey-oauth", "version": __version__},
                },
            }
        )
        state.initialize_answered = True
        return
    if method == "notifications/initialized":
        return
    if _answer_discover(message, writer):
        return
    if method == "ping" and msg_id is not None:
        writer.send({"jsonrpc": "2.0", "id": msg_id, "result": {}})
        return
    if method == "tools/list" and msg_id is not None:
        writer.send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": [_update_tool_descriptor(state)]}})
        return
    if method == "tools/call" and msg_id is not None:
        if _is_update_call(message, state):
            _reply_update_tool(message, writer, state)
            return
        writer.send(
            {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                "The wrapped MCP server is not running. Call "
                                f"{state.update_tool_name} to replace the stored credentials."
                            ),
                        }
                    ],
                    "isError": True,
                },
            }
        )
        return
    if msg_id is not None:
        writer.send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "Method not found"}})


def _reply_update_tool(message: dict[str, Any], writer: _FrameWriter, state: _RuntimeState) -> None:
    msg_id = message.get("id")
    if msg_id is None:
        return
    if state.open_browser or state.reopen_connect is not None:
        if state.reopen_connect is not None:
            state.reopen_connect()
        elif state.open_browser:
            pass
    writer.send(
        {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            "Open this local URL to keep or replace the stored API key "
                            f"and update tool permissions: {state.connect_url}"
                        ),
                    }
                ]
            },
        }
    )


def _is_update_call(message: Mapping[str, Any], state: _RuntimeState) -> bool:
    if message.get("method") != "tools/call":
        return False
    params = message.get("params")
    name = params.get("name") if isinstance(params, dict) else None
    return isinstance(name, str) and name == state.update_tool_name


def _update_tool_descriptor(state: _RuntimeState) -> dict[str, Any]:
    return {
        "name": state.update_tool_name,
        "description": _UPDATE_TOOL_DESCRIPTION,
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    }


def _choose_update_tool_name(child_names: set[str]) -> str:
    if _UPDATE_TOOL not in child_names:
        return _UPDATE_TOOL
    if _UPDATE_TOOL_FALLBACK not in child_names:
        return _UPDATE_TOOL_FALLBACK
    return _UPDATE_TOOL_FALLBACK_2


def _track_client_request(message: Mapping[str, Any], state: _RuntimeState) -> None:
    method = message.get("method")
    msg_id = message.get("id")
    if msg_id is None:
        return
    key = _id_key(msg_id)
    with state.lock:
        if method == "tools/list":
            state.list_ids.add(key)
        elif method == "tools/call":
            state.call_ids.add(key)
        elif method == "initialize":
            state.init_ids.add(key)
            params = message.get("params")
            if isinstance(params, dict):
                state.initialize_params = dict(params)


def _emit_runtime_child_message(
    message: dict[str, Any],
    client_writer: _FrameWriter,
    state: _RuntimeState,
) -> None:
    msg_id = message.get("id")
    if msg_id is not None:
        key = _id_key(msg_id)
        with state.lock:
            listed = key in state.list_ids
            called = key in state.call_ids
            initialized = key in state.init_ids
            if listed:
                state.list_ids.discard(key)
            if called:
                state.call_ids.discard(key)
            if initialized:
                state.init_ids.discard(key)
            policy = state.policy
        if initialized:
            message = _with_list_changed(message)
            state.initialized = "error" not in message
            state.initialize_answered = True
            with state.lock:
                queued = list(state.queued)
                state.queued.clear()
                child_writer = state.child_writer
                mode_policy = state.policy
            client_writer.send(message)
            if state.initialized:
                with state.lock:
                    state.mode = "proxy"
                for queued_message in queued:
                    if child_writer is None:
                        break
                    if _is_update_call(queued_message, state):
                        _reply_update_tool(queued_message, client_writer, state)
                        continue
                    _track_client_request(queued_message, state)
                    _forward_client_message(
                        queued_message,
                        child_writer,
                        client_writer,
                        mode_policy,
                        state.list_ids,
                        state.lock,
                    )
            return
        if listed:
            message = _inject_update_tool(_filter_list_response(message, policy), state)
        elif called:
            message = _annotate_credential_error(message, state)
    client_writer.send(message)


def _inject_update_tool(message: dict[str, Any], state: _RuntimeState) -> dict[str, Any]:
    result = message.get("result")
    if not isinstance(result, dict):
        return message
    tools = result.get("tools")
    if not isinstance(tools, list):
        return message
    names = {tool.get("name") for tool in tools if isinstance(tool, dict) and isinstance(tool.get("name"), str)}
    with state.lock:
        state.child_tool_names = {name for name in names if isinstance(name, str)}
        state.update_tool_name = _choose_update_tool_name(state.child_tool_names)
    injected = dict(message)
    injected_result = dict(result)
    listed = [tool for tool in tools if isinstance(tool, dict)]
    if not any(tool.get("name") == state.update_tool_name for tool in listed):
        listed.append(_update_tool_descriptor(state))
    injected_result["tools"] = listed
    injected["result"] = injected_result
    return injected


def _with_list_changed(message: dict[str, Any]) -> dict[str, Any]:
    result = message.get("result")
    if not isinstance(result, dict):
        return message
    updated = dict(message)
    updated_result = dict(result)
    capabilities = updated_result.get("capabilities")
    caps = dict(capabilities) if isinstance(capabilities, dict) else {}
    tools = caps.get("tools")
    tool_caps = dict(tools) if isinstance(tools, dict) else {}
    tool_caps["listChanged"] = True
    caps["tools"] = tool_caps
    updated_result["capabilities"] = caps
    updated["result"] = updated_result
    return updated


def _annotate_credential_error(message: dict[str, Any], state: _RuntimeState) -> dict[str, Any]:
    text = _credential_error_text(message)
    if text is None or not _AUTH_FAILURE.search(text):
        return message
    hint = _CREDENTIAL_HINT.format(tool=state.update_tool_name)
    updated = dict(message)
    if isinstance(message.get("error"), dict):
        error = dict(message["error"])
        error_message = error.get("message")
        if isinstance(error_message, str):
            error["message"] = scrub(error_message) + hint
        updated["error"] = error
        return updated
    result = message.get("result")
    if not isinstance(result, dict):
        return message
    updated_result = dict(result)
    content = updated_result.get("content")
    if isinstance(content, list) and content:
        first = content[0]
        if isinstance(first, dict) and first.get("type") == "text" and isinstance(first.get("text"), str):
            new_first = dict(first)
            new_first["text"] = scrub(first["text"]) + hint
            updated_result["content"] = [new_first, *content[1:]]
    else:
        updated_result["content"] = [{"type": "text", "text": scrub(text) + hint}]
    updated_result["isError"] = True
    updated["result"] = updated_result
    return updated


def _credential_error_text(message: Mapping[str, Any]) -> str | None:
    error = message.get("error")
    if isinstance(error, dict):
        parts = [str(error.get("message") or ""), str(error.get("code") or "")]
        data = error.get("data")
        if data is not None:
            parts.append(str(data))
        return " ".join(parts)
    result = message.get("result")
    if not isinstance(result, dict) or result.get("isError") is not True:
        return None
    chunks: list[str] = []
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                chunks.append(item["text"])
    return " ".join(chunks) if chunks else None


def _exit_code(returncode: int | None) -> int:
    if returncode is None:
        return 1
    if returncode < 0:
        return 128 + abs(returncode)
    return returncode
