# Examples

Both servers listen on `http://127.0.0.1:8000/mcp`. The HTTP files in `clients/` are URL-only. They do not contain an API key. [`clients/stdio-npx-mcp.json`](clients/stdio-npx-mcp.json) wraps an `npx` stdio server with `fastmcp-apikey-oauth stdio`. That file also contains no API key.

Generate a wrapping key and export it before starting a server:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
export FERNET_KEY='the-printed-value'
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

`FERNET_KEY` is the Option B wrapping key. Anyone who has it can unwrap tokens until they expire. It does not belong in `mcp.json`. Revocation of a single token lasts until this process restarts.
