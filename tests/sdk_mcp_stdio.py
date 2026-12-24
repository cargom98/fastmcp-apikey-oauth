"""Official SDK stdio server for discover compatibility tests.

Uses ``MCPServer`` on ``mcp`` 2.x and ``FastMCP`` on ``mcp`` 1.x. The process
never prints credentials.
"""

from __future__ import annotations

from typing import Any

try:
    from mcp.server import MCPServer as Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as Server

mcp: Any = Server("sdk-child")


@mcp.tool()
def ping_tool() -> str:
    """Return a fixed pong so the wrapper can list one tool."""

    return "pong"


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
