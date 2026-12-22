# Examples

Both servers listen on `http://127.0.0.1:8000/mcp`. The HTTP files in `clients/` are URL-only. They do not contain an API key. [`clients/stdio-npx-mcp.json`](clients/stdio-npx-mcp.json) wraps an `npx` stdio server with `fastmcp-apikey-oauth stdio`. [`clients/proxy-http-mcp.json`](clients/proxy-http-mcp.json) launches the local proxy for a remote HTTP MCP server. Those files also contain no API key.

On first start, each HTTP example loads a Fernet wrapping key from the OS keyring, or creates one there. Tokens survive a server restart because that key stays in the keyring. The wrapping key is not an API key and does not belong in `mcp.json`.

Tool permissions (two-step `/connect`, then Read/Write enforcement). The server also exposes `update_api_key_and_permissions`, which returns a one-time `/manage` URL so a signed-in user can change the key or the saved checkboxes without reconnecting:

```bash
pip install -e '.[fastmcp]'
python examples/tool_permissions.py
```

Standalone FastMCP 4.x:

```bash
pip install -e '.[fastmcp]'
python examples/fastmcp_server.py
```

Official `mcp` SDK. On 2.x this uses `MCPServer`. On 1.x it uses `FastMCP` from `mcp.server.fastmcp`.

```bash
pip install -e '.[mcp]'
python examples/mcp_server.py
```

If the OS keyring is unavailable, pass `fernet_keys` explicitly. Anyone who has the wrapping key can unwrap tokens until they expire. Revocation of a single token lasts until this process restarts.

Remote or headless hosts should pass `fernet_keys` from the environment or from KMS rather than relying on a local keyring.
