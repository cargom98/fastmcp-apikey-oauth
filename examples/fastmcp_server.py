"""Minimal FastMCP server. The client config holds the URL and no API key.

python examples/fastmcp_server.py

The Fernet wrapping key is loaded from the OS keyring, or created there on
first run. Pass ``fernet_keys`` when this process cannot use a keyring.
"""

from __future__ import annotations

from fastmcp import FastMCP

from fastmcp_apikey_oauth import get_api_key
from fastmcp_apikey_oauth.fastmcp import ApiKeyOAuthProvider

BASE_URL = "http://127.0.0.1:8000"


def validate_key(api_key: str) -> None:
    """Reject an empty key. Do not log ``api_key``."""

    if not api_key.strip():
        raise ValueError("empty key")


def build_server() -> FastMCP:
    provider = ApiKeyOAuthProvider(
        base_url=BASE_URL,
        validate_key=validate_key,
    )
    mcp = FastMCP(name="catalog", auth=provider)

    @mcp.tool
    async def whoami() -> str:
        """Report that an API key is present without returning the key."""

        key = get_api_key()
        return f"signed-in:{len(key)}"

    return mcp


def main() -> None:
    build_server().run(transport="http", host="127.0.0.1", port=8000, show_banner=False)


if __name__ == "__main__":
    main()
