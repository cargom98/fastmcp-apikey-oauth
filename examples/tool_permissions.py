"""FastMCP server that asks for per-tool Read and Write permission during /connect.

    python examples/tool_permissions.py

Step 1 checks the API key. Step 2 lists tools. Read tools start enabled and
Write tools start disabled. Save stores that choice in the OAuth token.
``tools/list`` hides disabled tools. ``tools/call`` rejects them.

After sign-in, ask the client to call ``update_api_key_and_permissions``.
It returns a one-time ``/manage`` URL. The user can keep or replace the API
key and edit the saved checkboxes. Save updates the current token in place.
That tool stays callable even when other tools are turned off. Pass
``register_manage_tool=False`` to ``attach_tool_permissions`` to skip it.

The Fernet wrapping key is loaded from the OS keyring, or created there on
first run. Pass ``fernet_keys`` when this process cannot use a keyring.
"""

from __future__ import annotations

from fastmcp import FastMCP

from fastmcp_apikey_oauth import current_tool_permissions, get_api_key
from fastmcp_apikey_oauth.fastmcp import ApiKeyOAuthProvider, attach_tool_permissions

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
    async def search(query: str) -> str:
        """Look up records with the upstream API key."""

        key = get_api_key()
        policy = current_tool_permissions()
        allowed = policy is not None and policy.allows("search")
        return f"search:{query}:signed-in:{len(key)}:allowed:{allowed}"

    @mcp.tool
    async def create_record(name: str) -> str:
        """Create a record. Classified as Write, so it starts disabled."""

        get_api_key()
        return f"created:{name}"

    attach_tool_permissions(mcp, provider)
    return mcp


def main() -> None:
    build_server().run(transport="http", host="127.0.0.1", port=8000, show_banner=False)


if __name__ == "__main__":
    main()
