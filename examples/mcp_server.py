"""Minimal official SDK server (``MCPServer`` on 2.x, ``FastMCP`` on 1.x).

    python examples/mcp_server.py

Pass only ``auth_server_provider``. ``mcp`` 2.3.0 and 1.30 raise if
``token_verifier`` is passed as well. ``finalize_app`` keeps the issuer string
exact, including on ``mcp`` 1.x where ``AuthSettings`` adds a trailing slash.

The Fernet wrapping key is loaded from the OS keyring, or created there on
first run. Pass ``fernet_keys`` when this process cannot use a keyring.
"""

from __future__ import annotations

from typing import Any

import uvicorn

from fastmcp_apikey_oauth import get_api_key
from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider, finalize_app, mount_key_form

BASE_URL = "http://127.0.0.1:8000"


def validate_key(api_key: str) -> None:
    """Reject an empty key. Do not log ``api_key``."""

    if not api_key.strip():
        raise ValueError("empty key")


def build_server() -> tuple[Any, ApiKeyOAuthProvider]:
    provider = ApiKeyOAuthProvider(
        base_url=BASE_URL,
        validate_key=validate_key,
    )
    try:
        from mcp.server import MCPServer
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as MCPServer

    mcp = MCPServer(
        "catalog",
        auth_server_provider=provider,
        auth=provider.auth_settings(),
    )
    mount_key_form(mcp, provider)

    @mcp.tool()
    async def whoami() -> str:
        """Report that an API key is present without returning the key."""

        key = get_api_key()
        return f"signed-in:{len(key)}"

    return mcp, provider


def main() -> None:
    mcp, provider = build_server()
    app = finalize_app(mcp.streamable_http_app(), provider)
    uvicorn.run(app, host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
