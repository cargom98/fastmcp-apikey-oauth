"""Tiny Streamable HTTP MCP server for proxy tests.

It never prints the API key. A ``tools/call`` result reports only the length of
the configured header value so tests can prove the key was forwarded.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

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
]


class FakeHttpMcp:
    """Loopback Streamable HTTP MCP server with one required API-key header."""

    def __init__(
        self,
        *,
        api_key: str,
        header: str = "Authorization",
        prefix: str = "Bearer",
        sse: bool = False,
        require_key: bool = True,
    ) -> None:
        self.api_key = api_key
        self.header = header
        self.prefix = prefix
        self.sse = sse
        self.require_key = require_key
        self.seen_headers: list[str] = []
        self._session = "session-test"
        handler = self._handler()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._thread = threading.Thread(target=self._server.serve_forever, name="fake-mcp-http", daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{int(port)}/mcp"

    def start(self) -> FakeHttpMcp:
        self._thread.start()
        return self

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def expected_header_value(self) -> str:
        if not self.prefix:
            return self.api_key
        if self.prefix.endswith(" "):
            return f"{self.prefix}{self.api_key}"
        return f"{self.prefix} {self.api_key}"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                self._send(405, b"", "text/plain")

            def do_DELETE(self) -> None:
                self._send(200, b"", "text/plain")

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length)
                presented = self.headers.get(owner.header, "")
                owner.seen_headers.append(presented)
                if owner.require_key and presented != owner.expected_header_value():
                    self._send(401, b'{"error":"unauthorized"}', "application/json")
                    return
                try:
                    message = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    self._send(400, b'{"error":"bad json"}', "application/json")
                    return
                if not isinstance(message, dict):
                    self._send(400, b'{"error":"bad json"}', "application/json")
                    return
                reply = owner._reply(message)
                if reply is None:
                    self._send(202, b"", "text/plain")
                    return
                payload = json.dumps(reply).encode("utf-8")
                if owner.sse:
                    body = b"event: message\ndata: " + payload + b"\n\n"
                    self._send(200, body, "text/event-stream", session=True)
                    return
                self._send(200, payload, "application/json", session=True)

            def _send(self, status: int, body: bytes, content_type: str, *, session: bool = False) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                if session:
                    self.send_header("Mcp-Session-Id", owner._session)
                self.end_headers()
                if body:
                    self.wfile.write(body)

        return Handler

    def _reply(self, message: dict[str, Any]) -> dict[str, Any] | None:
        method = message.get("method")
        msg_id = message.get("id")
        if method == "notifications/initialized" or msg_id is None:
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake-http", "version": "0"},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            params = message.get("params")
            name = params.get("name") if isinstance(params, dict) else ""
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": f"called:{name}:key={len(self.api_key)}",
                        }
                    ]
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}


def origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"
