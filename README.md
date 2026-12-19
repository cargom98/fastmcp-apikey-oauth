# fastmcp-apikey-oauth

Drop-in Python library that turns any HTTP [FastMCP](https://gofastmcp.com/docs/servers/auth/authentication) or official Python MCP server into an OAuth 2.1 authorization server whose browser sign-in collects an **API key**. The IDE or agent stores the OAuth access token (and, when issued, the refresh token). `mcp.json` holds the server URL.

`0.1.0` is available on PyPI. The snippets below are the public API in [`docs/spec/01-api-design.md`](docs/spec/01-api-design.md). Versions this spec is written against: MCP authorization [2026-07-28](https://github.com/modelcontextprotocol/modelcontextprotocol/tree/main/docs/specification/2026-07-28/basic/authorization), PyPI `mcp` 2.3.0, PyPI `fastmcp` 4.2.10.

```bash
pip install "fastmcp-apikey-oauth[fastmcp]"   # or "fastmcp-apikey-oauth[mcp]" for the official SDK
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
export FERNET_KEY='the-printed-value'
```

`FERNET_KEY` wraps tokens. It is not an API key and it does not go in `mcp.json`. Omitting both `fernet_keys` and `token_store` is refused: there is no plaintext key store.

## Zero API keys in `mcp.json`

Local MCP configs are copied into git, dotfiles, and screenshots. Putting an upstream API key in `mcp.json`, `headers`, or `env` makes that file a credential.

A standards-compliant MCP client already knows how to sign in to an HTTP MCP server:

1. Call the server with no token. Receive `401` and `WWW-Authenticate` pointing at protected-resource metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)).
2. Discover the authorization server ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)).
3. Register, or present a client id, then open the browser with PKCE `S256` and the `resource` indicator ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)).
4. Store the tokens the authorization server returns. Send `Authorization: Bearer` on later MCP requests. Tokens stay out of the query string.

This library is that authorization server, embedded in the same process as your tools. The page at `/connect` asks for the upstream API key. The client never sees the key. It sees an OAuth token. Tool code calls `get_api_key()` and uses the key only on the upstream request.

```mermaid
sequenceDiagram
    participant Client as MCP client
    participant Browser
    participant Server as This MCP server
    participant API as Upstream API

    Client->>Server: MCP request, no token
    Server-->>Client: 401 WWW-Authenticate resource_metadata
    Client->>Server: GET protected resource metadata
    Server-->>Client: authorization_servers, resource
    Client->>Server: GET authorization server metadata
    Server-->>Client: issuer, endpoints, S256, registration
    Client->>Browser: Open /authorize with code_challenge and resource
    Browser->>Server: GET /connect
    Server-->>Browser: API key form, CSRF token, redirect host
    Browser->>Server: POST /connect (key in the body)
    Server->>API: validate_key
    Server-->>Browser: 302 redirect_uri?code&state&iss
    Browser->>Client: Loopback or registered HTTPS callback
    Client->>Server: POST /token with code_verifier and resource
    Server-->>Client: access token, refresh token
    Client->>Server: MCP request, Authorization Bearer
    Server->>API: Upstream call with the API key
```

The bearer token and the API key are different credentials. The server must not forward the MCP access token upstream. See [Security model](docs/spec/03-security-model.md).

## A library, not a proxy in front of someone else's MCP server

[MCP-Key2OAuth](https://github.com/t0saki/MCP-Key2OAuth) is a Cloudflare Worker in front of an MCP server that already expects a bearer key. This project is the opposite shape: you own the Python tools, and the upstream is an API-key HTTP API. The OAuth facade, the token store, and `get_api_key()` run in-process, on the auth hooks FastMCP and the official SDK already expose. There is no second hop and no separate service to deploy for a localhost server.

Use a standalone proxy when the MCP server is not yours. Use this library when you are writing the server.

## Usage

`validate_key` runs once, when the browser form is submitted. Raise to reject the key. Do not log the key.

### Standalone FastMCP 4.x

FastMCP attaches a full authorization server by subclassing `OAuthProvider` and passing `base_url` ([auth overview](https://gofastmcp.com/docs/servers/auth/authentication)). The adapter is that subclass.

```python
import os

from fastmcp import FastMCP
from fastmcp_apikey_oauth import get_api_key
from fastmcp_apikey_oauth.fastmcp import ApiKeyOAuthProvider

async def validate_key(api_key: str) -> None:
    # One cheap upstream call. Raise ValueError to reject.
    ...

mcp = FastMCP(
    name="catalog",
    auth=ApiKeyOAuthProvider(
        base_url="http://127.0.0.1:8000",
        validate_key=validate_key,
        fernet_keys=[os.environ["FERNET_KEY"]],
    ),
)

@mcp.tool
async def search(query: str) -> str:
    api_key = get_api_key()
    ...
```

### Official `mcp` SDK 2.x (`MCPServer`)

`mcp` 2.3.0 renamed `FastMCP` to `MCPServer` ([migration guide](https://py.sdk.modelcontextprotocol.io/migration/)). Current resource-server guidance prefers an external authorization server ([authorization](https://py.sdk.modelcontextprotocol.io/run/authorization/)). The embedded `auth_server_provider=` argument is the hook this library uses, together with `auth=`. `mcp` 2.3.0 and 1.30 reject passing `token_verifier=` in the same constructor. The SDK calls `load_access_token` for bearer checks, which is what sets `get_api_key()`. Unauthenticated routes such as the key form go through `@mcp.custom_route`.

`finalize_app` rewrites discovery so the issuer string matches `base_url` exactly. `mcp` 1.x `AuthSettings` would otherwise add a trailing slash. It also drops `offline_access` from advertised scopes after Dynamic Client Registration has been allowed to accept that scope.

```python
import os

import uvicorn
from mcp.server import MCPServer

from fastmcp_apikey_oauth import get_api_key
from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider, finalize_app, mount_key_form

async def validate_key(api_key: str) -> None:
    ...

provider = ApiKeyOAuthProvider(
    base_url="http://127.0.0.1:8000",
    validate_key=validate_key,
    fernet_keys=[os.environ["FERNET_KEY"]],
)

mcp = MCPServer(
    "catalog",
    auth_server_provider=provider,
    auth=provider.auth_settings(),
)
mount_key_form(mcp, provider)

@mcp.tool()
async def search(query: str) -> str:
    api_key = get_api_key()
    ...

app = finalize_app(mcp.streamable_http_app(), provider)
uvicorn.run(app, host="127.0.0.1", port=8000)
```

`AuthSettings` preserves a path-less URL with no added trailing slash (`url_preserve_empty_path` in `mcp` 2.3.0 `settings.py`). Pass the same issuer string everywhere. A one-character mismatch aborts discovery in clients that compare issuers exactly.

### Official `mcp` SDK 1.x (`FastMCP`)

The 1.x class is `FastMCP`, imported from `mcp.server.fastmcp`. Construct it with `auth_server_provider` and `auth` only — 1.30 raises if `token_verifier` is passed as well — then call `mount_key_form` and `finalize_app` the same way. `streamable_http_app()` on 1.x takes no keyword arguments; stateless mode is a setting on the server.

Run the server over Streamable HTTP. MCP authorization applies to HTTP transports. A stdio server cannot use that OAuth flow. Wrap it with the [`stdio` launcher](#stdio-launcher) instead. See [Architecture](docs/architecture.md).

## stdio launcher

HTTP servers use in-process MCP OAuth 2.1. stdio servers cannot: there is no `Authorization` header on a pipe, and MCP OAuth does not apply to stdio. `fastmcp-apikey-oauth stdio` is a local wrapper for that case. On the first run it opens an ephemeral `http://127.0.0.1:<port>/connect` page, stores the key in the OS keychain, and starts the real command with the key only in the child environment. Later runs reuse the keychain entry. `mcp.json` still holds no API key.

```bash
fastmcp-apikey-oauth stdio --env-var FIRECRAWL_API_KEY -- npx -y firecrawl-mcp
```

Wrapper logs and the form URL go to stderr. stdout stays reserved for MCP JSON-RPC. The key is never printed and never passed as a CLI argument.

`npx` stdio server:

```json
{
  "mcpServers": {
    "firecrawl": {
      "command": "uvx",
      "args": [
        "fastmcp-apikey-oauth",
        "stdio",
        "--env-var",
        "FIRECRAWL_API_KEY",
        "--",
        "npx",
        "-y",
        "firecrawl-mcp"
      ]
    }
  }
}
```

`uvx` stdio server:

```json
{
  "mcpServers": {
    "example": {
      "command": "uvx",
      "args": [
        "fastmcp-apikey-oauth",
        "stdio",
        "--env-var",
        "EXAMPLE_API_KEY",
        "--",
        "uvx",
        "example-mcp-server"
      ]
    }
  }
}
```

The same launcher works with `python -m` or any other stdio command after `--`. Pass `--reset` to replace a stored key, `--service NAME` to pin the keychain slug, and `--no-browser` when the URL on stderr should be opened by hand. `fastmcp-apikey-oauth key status` and `key delete` inspect or remove a stored key without printing it. A ready-made `npx` config is in [`examples/clients/stdio-npx-mcp.json`](examples/clients/stdio-npx-mcp.json).

## Client quickstart

Any MCP client that implements authorization for remote HTTP servers needs the server URL. It discovers protected-resource metadata, the authorization server, and Dynamic Client Registration from the server. No API key goes in the config. Per-client files, redirect URIs, and unverified cells are in [Client compatibility](docs/client-compatibility.md).

Shared shape for clients that use `mcpServers` and a `url` field:

```json
{
  "mcpServers": {
    "catalog": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

| Client | Where the URL goes | OAuth block when the server offers DCR |
| --- | --- | --- |
| Kiro IDE and CLI | `url` in workspace `.kiro/settings/mcp.json` or `~/.kiro/settings/mcp.json` | Omit `oauth`. Kiro opens the browser. |
| Cursor | `url` in `.cursor/mcp.json` or `~/.cursor/mcp.json` | Omit `auth`. Cursor registers a public client. |
| VS Code / Copilot (native harness) | `type: "http"` and `url` in `~/.copilot/mcp-config.json` or workspace `.mcp.json` | Omit `oauthClientId`. |
| Claude Code | `type: "http"` and `url` in `.mcp.json` or via `claude mcp add --transport http` | Omit `oauth`. Then `/mcp` or `claude mcp login`. |
| Windsurf Cascade | `serverUrl` or `url` in the Cascade `mcp_config.json` | Omit credential `headers`. Refresh the MCP panel and finish the browser sign-in. |
| Claude Desktop managed servers | Server URL on the Connectors entry, or the entry's `url` | `"oauth": true` (auto-register). Personal Desktop file layout is unverified. |
| Other OAuth 2.1 MCP clients | The HTTP MCP endpoint | No static client id when DCR is enabled. |

`http://127.0.0.1:8000/mcp` is a localhost URL. Clients that only allow HTTPS off loopback will accept it. A server on another host must use HTTPS. Cursor's web and cloud-agent callback is `https://www.cursor.com/agents/mcp/oauth/callback`, so those surfaces need a server they can reach, not only `127.0.0.1`.

## Security posture

- PKCE `S256`, exact `redirect_uri` match, and `iss` on the authorization response.
- The API key is submitted in a POST body on the server's own page, with a CSRF token. It is never logged, never put in a query string, and never placed in token `claims`.
- The consent page shows the redirect host and warns when that host is loopback. Dynamic registration can otherwise be aimed at another local port.
- HTTPS is required for every non-loopback deployment.
- Two storage modes: opaque tokens with an encrypted server-side store (hosted), or a stateless Fernet token that wraps the key (single-user localhost). Whoever holds the Fernet key can unwrap every token.
- This removes the key from MCP config and from git. It does not give you a scoped upstream grant. If the upstream API already has OAuth, use that.

Details: [Threat model](docs/spec/03-security-model.md), [Token storage](docs/spec/02-token-storage.md).

## Docs

| Doc | What it decides |
| --- | --- |
| [Architecture](docs/architecture.md) | Protocol flow, HTTP-only, browser form vs elicitation |
| [API design](docs/spec/01-api-design.md) | Package layout, `ApiKeyOAuthProvider`, adapters, `get_api_key()` |
| [Token storage](docs/spec/02-token-storage.md) | Opaque store vs Fernet/JWE, rotation, revocation |
| [Security model](docs/spec/03-security-model.md) | Threats and requirements |
| [Client compatibility](docs/client-compatibility.md) | Kiro in depth, plus Cursor, VS Code, Claude Code, Claude Desktop, Windsurf |
| [Roadmap](docs/roadmap.md) | What lands in which implementation phase |

## License

MIT. Copyright 2026 Carlos Gomez. See [LICENSE](LICENSE).
