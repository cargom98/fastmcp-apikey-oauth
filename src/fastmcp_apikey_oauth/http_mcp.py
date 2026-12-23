"""Streamable HTTP MCP client used by the local API-key proxy.

The client POSTs JSON-RPC to one remote URL and adds a configured API-key
header. It never puts that key in the URL, logs, or error text. Redirects are
not followed, so the header cannot be forwarded to another host.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import threading
import time
from collections.abc import Mapping
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from fastmcp_apikey_oauth import __version__
from fastmcp_apikey_oauth.permissions import ToolInfo, normalize_tools
from fastmcp_apikey_oauth.redact import register_secret, scrub
from fastmcp_apikey_oauth.stdio_rpc import StdioProbeError, StdioProbeTimeout
from fastmcp_apikey_oauth.urls import is_loopback_host

_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HEADER_VALUE_CONTROLS = re.compile(r"[\x00-\x1f\x7f]")
_PROTOCOL_VERSION = "2025-06-18"
_DEFAULT_TIMEOUT = 30.0
_LIVE_TIMEOUT = 300.0
_ACCEPT = "application/json, text/event-stream"


class ProxyUrlError(ValueError):
    """The remote MCP URL or header configuration is not usable."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def validate_remote_mcp_url(url: str) -> str:
    """Return ``url`` when it may be a remote Streamable HTTP MCP endpoint.

    HTTPS is required off loopback. Loopback HTTP is allowed for local testing.
    Userinfo, query strings, and fragments are refused so a key cannot ride in
    the URL.
    """

    if not isinstance(url, str) or not url.strip():
        raise ProxyUrlError("proxy requires a remote MCP URL")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ProxyUrlError("proxy URL must be an absolute http or https URL")
    if parsed.username or parsed.password:
        raise ProxyUrlError("proxy URL must not include userinfo")
    if parsed.query or parsed.fragment:
        raise ProxyUrlError("proxy URL must not include a query string or fragment")
    host = parsed.hostname
    if parsed.scheme != "https" and not is_loopback_host(host):
        raise ProxyUrlError("proxy URL must use https, or http on localhost, 127.0.0.1, or [::1]")
    return cleaned


def validate_header_name(header: str) -> str:
    """Return a canonical HTTP header name."""

    if not isinstance(header, str) or not header.strip():
        raise ProxyUrlError("--header must be a header name such as Authorization or X-API-Key")
    cleaned = header.strip()
    if not _HEADER_NAME.fullmatch(cleaned):
        raise ProxyUrlError("--header must be a header name such as Authorization or X-API-Key")
    return cleaned


def validate_header_value(value: str) -> str:
    """Return ``value`` when it is safe to send as an HTTP header value.

    CR, LF, and other control bytes are rejected so a prefix or key cannot
    split the request. The value itself is not included in the error.
    """

    if not isinstance(value, str):
        raise ProxyUrlError("header value must be a string")
    if _HEADER_VALUE_CONTROLS.search(value):
        raise ProxyUrlError("header value must not contain CR, LF, or other control bytes")
    return value


def resolve_header_prefix(header: str, prefix: str | None, *, raw_header: bool) -> str:
    """Return the prefix placed before the API key in the header value.

    ``Authorization`` defaults to ``Bearer``. Other headers default to the raw
    key. ``--raw-header`` forces the raw key. ``--header-prefix`` wins when set.
    """

    if raw_header and prefix is not None:
        raise ProxyUrlError("Pass --raw-header or --header-prefix, not both")
    if raw_header:
        return ""
    if prefix is not None:
        return validate_header_value(prefix)
    if header.lower() == "authorization":
        return "Bearer"
    return ""


def format_header_value(api_key: str, prefix: str) -> str:
    """Build the header value. The key itself is not logged."""

    register_secret(api_key)
    validate_header_value(api_key)
    validate_header_value(prefix)
    if not prefix:
        value = api_key
    elif prefix.endswith(" "):
        value = f"{prefix}{api_key}"
    else:
        value = f"{prefix} {api_key}"
    return validate_header_value(value)


def proxy_secret_name(header: str) -> str:
    """Stable secret slot name used by the connect form and runtime."""

    return validate_header_name(header)


def probe_http_tools(
    url: str,
    *,
    header: str,
    prefix: str,
    api_key: str,
    timeout: float = _DEFAULT_TIMEOUT,
) -> list[ToolInfo]:
    """Initialize the remote server, list tools, then close the session."""

    register_secret(api_key)
    client = StreamableHttpClient(
        url,
        header=header,
        header_value=format_header_value(api_key, prefix),
        timeout=timeout,
    )
    deadline = time.monotonic() + max(timeout, 1.0)
    try:
        initialized = client.request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": _PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "fastmcp-apikey-oauth", "version": __version__},
                },
            },
            deadline=deadline,
        )
        reply = _response_for_id(initialized, 1)
        if reply is None:
            raise StdioProbeError("The MCP server rejected initialize")
        if reply.get("error"):
            raise StdioProbeError("The MCP server rejected initialize")
        result = reply.get("result")
        if isinstance(result, dict):
            version = result.get("protocolVersion")
            if isinstance(version, str) and version:
                client.protocol_version = version
        client.notify({"jsonrpc": "2.0", "method": "notifications/initialized"}, deadline=deadline)
        listed = client.request(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            deadline=deadline,
        )
        listed_reply = _response_for_id(listed, 2)
        if listed_reply is None or listed_reply.get("error"):
            raise StdioProbeError("The MCP server rejected tools/list")
        payload = listed_reply.get("result")
        tools_raw: object
        if isinstance(payload, dict):
            tools_raw = payload.get("tools")
        else:
            tools_raw = None
        if not isinstance(tools_raw, list):
            raise StdioProbeError("The MCP server did not return a tool list")
        return normalize_tools(tools_raw)
    except StdioProbeTimeout:
        raise
    except StdioProbeError:
        raise
    except TimeoutError as exc:
        raise StdioProbeTimeout("Timed out waiting for the MCP server") from exc
    except Exception as exc:
        raise StdioProbeError("The MCP server could not be started or did not list tools") from exc
    finally:
        client.close()


class StreamableHttpClient:
    """Minimal Streamable HTTP MCP client for one remote URL."""

    def __init__(
        self,
        url: str,
        *,
        header: str,
        header_value: str,
        timeout: float = _LIVE_TIMEOUT,
    ) -> None:
        self.url = validate_remote_mcp_url(url)
        self.header = validate_header_name(header)
        self._header_value = validate_header_value(header_value)
        register_secret(header_value)
        self.timeout = timeout
        self.session_id: str | None = None
        self.protocol_version: str | None = None
        self._lock = threading.Lock()
        self._opener = build_opener(_NoRedirect, HTTPSHandler(context=ssl.create_default_context()))

    def request(self, message: Mapping[str, Any], *, deadline: float | None = None) -> list[dict[str, Any]]:
        """POST one JSON-RPC message and return the JSON-RPC replies."""

        timeout = self._remaining(deadline)
        status, headers, body, content_type = self._post(message, timeout=timeout)
        self._capture_session(headers)
        if status in {401, 403}:
            return [_auth_error(message.get("id"), status)]
        if status == 202 or not body:
            return []
        if status >= 400:
            raise StdioProbeError("The MCP server could not be started or did not list tools")
        return _decode_body(body, content_type)

    def notify(self, message: Mapping[str, Any], *, deadline: float | None = None) -> None:
        timeout = self._remaining(deadline)
        status, headers, _body, _content_type = self._post(message, timeout=timeout)
        self._capture_session(headers)
        if status in {401, 403}:
            raise StdioProbeError("The MCP server rejected initialize")
        if status >= 400 and status != 202:
            raise StdioProbeError("The MCP server could not be started or did not list tools")

    def open_get_stream(self) -> Any:
        """Open the optional GET SSE stream. ``None`` when the server has none."""

        request = Request(self.url, method="GET", headers=self._headers(accept="text/event-stream"))
        try:
            response = self._opener.open(request, timeout=self.timeout)
        except HTTPError as exc:
            if exc.code in {404, 405, 406}:
                return None
            if exc.code in {401, 403}:
                return None
            return None
        except (URLError, TimeoutError, OSError):
            return None
        self._capture_session(response.headers)
        return response

    def close(self) -> None:
        if not self.session_id:
            return
        request = Request(self.url, method="DELETE", headers=self._headers())
        try:
            self._opener.open(request, timeout=min(self.timeout, 5.0)).close()
        except (HTTPError, URLError, TimeoutError, OSError):
            return

    def _post(self, message: Mapping[str, Any], *, timeout: float) -> tuple[int, Any, bytes, str]:
        payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
        request = Request(self.url, data=payload, method="POST", headers=self._headers())
        try:
            with self._opener.open(request, timeout=timeout) as response:
                body = response.read()
                content_type = response.headers.get("Content-Type", "")
                return int(response.status), response.headers, body, content_type
        except HTTPError as exc:
            body = b""
            try:
                body = exc.read()
            except Exception:
                body = b""
            content_type = exc.headers.get("Content-Type", "") if exc.headers is not None else ""
            return int(exc.code), exc.headers, body, content_type
        except TimeoutError as exc:
            raise StdioProbeTimeout("Timed out waiting for the MCP server") from exc
        except URLError as exc:
            reason = exc.reason
            if isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
                raise StdioProbeTimeout("Timed out waiting for the MCP server") from exc
            raise StdioProbeError("The MCP server could not be started or did not list tools") from exc

    def _headers(self, *, accept: str = _ACCEPT) -> dict[str, str]:
        headers = {
            "Accept": accept,
            "Content-Type": "application/json",
            self.header: self._header_value,
            "User-Agent": f"fastmcp-apikey-oauth/{__version__}",
        }
        with self._lock:
            if self.session_id:
                headers["Mcp-Session-Id"] = self.session_id
            if self.protocol_version:
                headers["MCP-Protocol-Version"] = self.protocol_version
        return headers

    def _capture_session(self, headers: Any) -> None:
        if headers is None:
            return
        session = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
        if isinstance(session, str) and session:
            with self._lock:
                self.session_id = session

    def _remaining(self, deadline: float | None) -> float:
        if deadline is None:
            return max(self.timeout, 1.0)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise StdioProbeTimeout("Timed out waiting for the MCP server")
        return remaining


class HttpMcpProcess:
    """Popen-like adapter that speaks JSON-RPC on pipes and MCP on HTTP."""

    def __init__(
        self,
        url: str,
        *,
        header: str,
        prefix: str,
        api_key: str,
        timeout: float = _LIVE_TIMEOUT,
    ) -> None:
        register_secret(api_key)
        self._client = StreamableHttpClient(
            url,
            header=header,
            header_value=format_header_value(api_key, prefix),
            timeout=timeout,
        )
        stdin_r, stdin_w = os.pipe()
        stdout_r, stdout_w = os.pipe()
        stderr_r, stderr_w = os.pipe()
        self._stdin_r = stdin_r
        self._stdout_w = stdout_w
        self._stderr_w = stderr_w
        self._stdin_reader = os.fdopen(stdin_r, "rb", buffering=0)
        self.stdin = os.fdopen(stdin_w, "wb", buffering=0)
        self.stdout = os.fdopen(stdout_r, "rb", buffering=0)
        self.stderr = os.fdopen(stderr_r, "rb", buffering=0)
        self._returncode: int | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._get_thread: threading.Thread | None = None
        self._worker = threading.Thread(target=self._run, name="http-mcp-proxy", daemon=True)
        self._worker.start()

    def poll(self) -> int | None:
        return self._returncode

    def wait(self, timeout: float | None = None) -> int:
        self._worker.join(timeout=timeout)
        if self._returncode is None:
            if timeout is not None:
                raise TimeoutError("HTTP MCP proxy is still running")
            self._worker.join()
        return 0 if self._returncode is None else self._returncode

    def terminate(self) -> None:
        self._shutdown(0)

    def kill(self) -> None:
        self._shutdown(1)

    def send_signal(self, _signum: int) -> None:
        self.terminate()

    def _run(self) -> None:
        try:
            while not self._stop.is_set():
                message = _read_pipe_message(self._stdin_reader)
                if message is None:
                    break
                self._dispatch(message)
        except Exception:
            self._returncode = 1
        finally:
            self._shutdown(0 if self._returncode is None else self._returncode)

    def _dispatch(self, message: dict[str, Any]) -> None:
        method = message.get("method")
        msg_id = message.get("id")
        try:
            if msg_id is None:
                self._client.notify(message)
                if method == "notifications/initialized":
                    self._start_get_stream()
                return
            replies = self._client.request(message)
            if method == "initialize":
                for reply in replies:
                    result = reply.get("result")
                    if isinstance(result, dict):
                        version = result.get("protocolVersion")
                        if isinstance(version, str) and version:
                            self._client.protocol_version = version
            if not replies and msg_id is not None:
                self._write_stdout(_auth_error(msg_id, 502))
                return
            for reply in replies:
                self._write_stdout(reply)
        except StdioProbeTimeout:
            if msg_id is not None:
                self._write_stdout(
                    {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32001, "message": "The MCP server timed out"}}
                )
            else:
                self._write_stderr("remote MCP request timed out")
        except Exception:
            if msg_id is not None:
                self._write_stdout(
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32001, "message": "The remote MCP server request failed"},
                    }
                )
            else:
                self._write_stderr("remote MCP request failed")

    def _start_get_stream(self) -> None:
        if self._get_thread is not None:
            return

        def pump() -> None:
            response = self._client.open_get_stream()
            if response is None:
                return
            try:
                for message in _iter_sse(response):
                    if self._stop.is_set():
                        break
                    self._write_stdout(message)
            except Exception:
                return
            finally:
                try:
                    response.close()
                except Exception:
                    pass

        self._get_thread = threading.Thread(target=pump, name="http-mcp-get", daemon=True)
        self._get_thread.start()

    def _write_stdout(self, message: Mapping[str, Any]) -> None:
        payload = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
        with self._lock:
            try:
                os.write(self._stdout_w, payload)
            except OSError:
                self._stop.set()

    def _write_stderr(self, message: str) -> None:
        text = scrub(message) + "\n"
        try:
            os.write(self._stderr_w, text.encode("utf-8"))
        except OSError:
            return

    def _shutdown(self, code: int) -> None:
        if self._stop.is_set() and self._returncode is not None:
            return
        self._stop.set()
        if self._returncode is None:
            self._returncode = code
        try:
            self._client.close()
        except Exception:
            pass
        for handle in (self.stdin, self._stdin_reader, self.stdout, self.stderr):
            try:
                if handle is not None and not handle.closed:
                    handle.close()
            except Exception:
                pass
        for fd in (self._stdout_w, self._stderr_w):
            try:
                os.close(fd)
            except OSError:
                pass


def spawn_http_mcp(
    url: str,
    *,
    header: str,
    prefix: str,
    api_key: str,
    timeout: float = _LIVE_TIMEOUT,
) -> HttpMcpProcess:
    """Start the pipe adapter for one remote Streamable HTTP MCP server."""

    return HttpMcpProcess(url, header=header, prefix=prefix, api_key=api_key, timeout=timeout)


def _read_pipe_message(stream: Any) -> dict[str, Any] | None:
    while True:
        line = stream.readline()
        if not line:
            return None
        try:
            loaded = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(loaded, dict):
            return loaded


def _response_for_id(messages: list[dict[str, Any]], msg_id: int) -> dict[str, Any] | None:
    for message in messages:
        if message.get("id") == msg_id:
            return message
    return None


def _auth_error(msg_id: Any, status: int) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32001, "message": f"{status} unauthorized: authentication failed"},
    }


def _decode_body(body: bytes, content_type: str) -> list[dict[str, Any]]:
    lowered = content_type.lower()
    text = body.decode("utf-8", errors="replace")
    if "text/event-stream" in lowered:
        return list(_parse_sse_text(text))
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError as exc:
        raise StdioProbeError("The MCP server could not be started or did not list tools") from exc
    if isinstance(loaded, dict):
        return [loaded]
    if isinstance(loaded, list):
        return [item for item in loaded if isinstance(item, dict)]
    raise StdioProbeError("The MCP server could not be started or did not list tools")


def _parse_sse_text(text: str) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for raw in text.splitlines():
        if raw.startswith("data:"):
            data_lines.append(raw[5:].lstrip())
            continue
        if raw == "":
            parsed = _sse_data(data_lines)
            if parsed is not None:
                messages.append(parsed)
            data_lines = []
    parsed = _sse_data(data_lines)
    if parsed is not None:
        messages.append(parsed)
    return messages


def _iter_sse(response: Any) -> Any:
    data_lines: list[str] = []
    while True:
        line = response.readline()
        if not line:
            parsed = _sse_data(data_lines)
            if parsed is not None:
                yield parsed
            return
        text = line.decode("utf-8", errors="replace").rstrip("\r\n")
        if text.startswith("data:"):
            data_lines.append(text[5:].lstrip())
            continue
        if text == "":
            parsed = _sse_data(data_lines)
            if parsed is not None:
                yield parsed
            data_lines = []


def _sse_data(lines: list[str]) -> dict[str, Any] | None:
    if not lines:
        return None
    try:
        loaded = json.loads("\n".join(lines))
    except json.JSONDecodeError:
        return None
    return loaded if isinstance(loaded, dict) else None
