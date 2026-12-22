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
from collections.abc import Callable, Mapping, Sequence
from types import FrameType
from typing import IO, Any

from fastmcp_apikey_oauth import __version__
from fastmcp_apikey_oauth.permissions import ToolInfo, ToolPermissionPolicy, filter_listed_tools, normalize_tools
from fastmcp_apikey_oauth.redact import register_secret, scrub

_PROTOCOL_VERSION = "2025-06-18"
_PROBE_TIMEOUT = 30.0
_DENIED = "Tool is not permitted"
_SETUP_TOOL = "connect_api_key"
_INTERNAL_INIT_ID = "__fastmcp_apikey_oauth_initialize__"
_SETUP_TOOL_DESCRIPTION = (
    "API key setup is pending. Call this tool to get the local /connect URL. "
    "Opening that page lets you enter the key and choose tool permissions."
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
    child_box: dict[str, subprocess.Popen[bytes]],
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


def _spawn_piped_child(command: Sequence[str], secrets: Mapping[str, str]) -> subprocess.Popen[bytes]:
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
    policy: ToolPermissionPolicy,
    list_ids: set[Any],
    lock: threading.Lock,
) -> None:
    method = message.get("method")
    msg_id = message.get("id")
    if method == "tools/call":
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or not policy.allows(name):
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
    policy: ToolPermissionPolicy,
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
