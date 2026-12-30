# fastmcp-apikey-oauth

<p align="center">
  <img src="docs/logo.svg" width="72" height="72" alt="fastmcp-apikey-oauth logo">
</p>

Keep upstream API keys out of `mcp.json`. This package covers three MCP shapes: HTTP servers you write in Python, any stdio server you launch from a client config, and a remote HTTP MCP server that accepts only a static API-key header.

The visual docs page is [`docs/index.html`](docs/index.html). It is self-contained and also opens from a local `file://` URL. Package: [PyPI](https://pypi.org/project/fastmcp-apikey-oauth/). Source: [GitHub](https://github.com/cargom98/fastmcp-apikey-oauth).

Read the architecture walkthrough in [Keep API Keys Out of mcp.json With an OAuth Facade](https://www.gomezmera.io/blog/keep-api-keys-out-of-mcp-json-with-an-oauth-facade/) on gomezmera.io.

## Three ways to use `fastmcp-apikey-oauth`

| | 1. In-process Python library | 2. Universal `stdio` CLI wrapper | 3. Remote HTTP `proxy` |
| --- | --- | --- | --- |
| Use when | You are writing an HTTP MCP server in Python (`FastMCP` 4.x or official `mcp` SDK 2.x / 1.x) | The MCP server is already a stdio process: `npx`, `uvx`, `python -m`, Go, Rust, Docker, or any other command | The MCP server is a remote Streamable HTTP endpoint that accepts only a static API-key header |
| What the client stores | OAuth 2.1 access token (and refresh token when issued) | Nothing from this package. The wrapper reads the OS keyring and injects the key into the child environment | Nothing from this package. The proxy reads the OS keyring and adds the key as the configured request header |
| What `mcp.json` holds | `"url"` only | `uvx fastmcp-apikey-oauth stdio ...` and the wrapped command. No API key | `uvx fastmcp-apikey-oauth proxy URL --header NAME`. No API key |
| Browser step | MCP OAuth 2.1 authorization-code + PKCE. `/connect` collects the API key | First run (or `--reset`) opens an ephemeral `http://127.0.0.1:<port>/connect?txn=...` page. Later runs skip the browser | Same loopback `/connect?txn=...` page, deferred `initialize`, and in-client update tool as `stdio` |
| Where the API key lives | Server token layer: Option B Fernet wrapping, or Option A encrypted store | OS keyring, encrypted by the operating system | OS keyring, encrypted by the operating system |
| Protocol | MCP authorization 2026-07-28 on Streamable HTTP | Not MCP OAuth. stdio has no `Authorization` header | Not MCP OAuth. The local process is a stdio-to-HTTP proxy that adds the stored header |

## Install and update

`0.15.0` is the version in this tree. Live installs resolve the latest published release. Package page: [PyPI](https://pypi.org/project/fastmcp-apikey-oauth/).

### stdio wrapper and HTTP proxy: no separate install

stdio and proxy users do not need a separate install. `uvx fastmcp-apikey-oauth stdio ...` and `uvx fastmcp-apikey-oauth proxy ...` download the package into an isolated environment and run it. Kiro, Cursor, and similar clients launch those commands from `mcp.json`.

```bash
uvx fastmcp-apikey-oauth stdio --env-var FIRECRAWL_API_KEY -- npx -y firecrawl-mcp
uvx fastmcp-apikey-oauth proxy https://mcp.example.com/mcp --header Authorization
```

`uvx` caches the resolved version. An unpinned `fastmcp-apikey-oauth` can keep using an older cached release after a new one is published. To run the latest release, or to pin one:

```bash
uvx fastmcp-apikey-oauth@latest stdio --env-var FIRECRAWL_API_KEY -- npx -y firecrawl-mcp
uvx fastmcp-apikey-oauth@0.15.0 stdio --env-var FIRECRAWL_API_KEY -- npx -y firecrawl-mcp
uvx fastmcp-apikey-oauth@latest proxy https://mcp.example.com/mcp --header Authorization
uvx fastmcp-apikey-oauth@0.15.0 proxy https://mcp.example.com/mcp --header Authorization
```

If a cached copy is stale, clear it and run again:

```bash
uv cache clean fastmcp-apikey-oauth
```

### Global CLI

Install the `fastmcp-apikey-oauth` command on `PATH`, then upgrade it when a new release is published. `uv tool list` shows the installed tools and versions.

```bash
uv tool install fastmcp-apikey-oauth
uv tool upgrade fastmcp-apikey-oauth
uv tool list
```

### HTTP library in a project

Add the library to the Python project that hosts the HTTP MCP server. Use the extra that matches the SDK.

```bash
uv add "fastmcp-apikey-oauth>=0.15.0"
pip install "fastmcp-apikey-oauth[fastmcp]"
pip install "fastmcp-apikey-oauth[mcp]"
```

Upgrade that project dependency with:

```bash
uv add --upgrade fastmcp-apikey-oauth
pip install --upgrade "fastmcp-apikey-oauth[fastmcp]"
pip install --upgrade "fastmcp-apikey-oauth[mcp]"
```

### Check the installed version

```bash
uvx fastmcp-apikey-oauth@latest --version
fastmcp-apikey-oauth --version
```

Updating the package does not delete keys stored in the OS keychain. After changing the version in `mcp.json`, restart the MCP server in the client so the next launch uses the new package.

## 1. In-process Python library (HTTP MCP servers)

For MCP servers you build in Python. The library embeds an MCP OAuth 2.1 three-legged facade. The IDE or agent stores the OAuth tokens. `mcp.json` holds only `"url"`.

The snippets below are the public API in [`docs/spec/01-api-design.md`](docs/spec/01-api-design.md). Versions this spec is written against: MCP authorization [2026-07-28](https://github.com/modelcontextprotocol/modelcontextprotocol/tree/main/docs/specification/2026-07-28/basic/authorization), PyPI `mcp` 2.3.0, PyPI `fastmcp` 4.2.10.

```bash
pip install "fastmcp-apikey-oauth[fastmcp]"   # or "fastmcp-apikey-oauth[mcp]" for the official SDK
```

On localhost, omit `fernet_keys`. The provider loads a Fernet wrapping key from the OS keyring, or creates one there on first run, so tokens survive a restart. The wrapping key is not an API key and it does not go in `mcp.json`. Pass `fernet_keys` when the process cannot use a keyring, when you rotate keys, or when a remote host should keep the wrapping key in the environment or in KMS. An empty `fernet_keys=[]` is refused. There is no plaintext key store, and a missing keyring fails closed.

### Zero API keys in `mcp.json`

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

### Token storage

| Mode | How it works | Revocation |
| --- | --- | --- |
| Option B | Stateless Fernet token wraps the API key. The client stores that token. The server holds the wrapping key. | Downstream per-key revocation: rotate or retire the wrapping key that sealed those tokens. |
| Option A | Opaque tokens. The API key stays in an encrypted server-side store. Pass `token_store=SqliteTokenStore(...)` to keep grants, refresh tokens, revocations, and registered clients across a restart. `MemoryStore` is the in-process Option A store. | Per-session revocation: delete the grant, or call `/revoke`. |

Option B is for a single-user localhost process. Option A is the hosted configuration. Details: [Token storage](docs/spec/02-token-storage.md).

### The in-process library, and the local proxy for someone else's HTTP server

[MCP-Key2OAuth](https://github.com/t0saki/MCP-Key2OAuth) is a Cloudflare Worker in front of an MCP server that already expects a bearer key. The in-process library is a different shape: you own the Python tools, and the upstream is an API-key HTTP API. The OAuth facade, the token store, and `get_api_key()` run in-process, on the auth hooks FastMCP and the official SDK already expose. There is no second hop and no separate service to deploy for a localhost server.

Use this library when you are writing the HTTP server. Use the `stdio` wrapper when the MCP server is a local command. Use the [`proxy` launcher](#3-remote-http-proxy) when the MCP server is a remote Streamable HTTP URL that accepts only a static API-key header.

### Usage

`validate_key` runs once, when the browser form is submitted. Raise to reject the key. Do not log the key.

#### Standalone FastMCP 4.x

FastMCP attaches a full authorization server by subclassing `OAuthProvider` and passing `base_url` ([auth overview](https://gofastmcp.com/docs/servers/auth/authentication)). The adapter is that subclass.

```python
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
    ),
)

@mcp.tool
async def search(query: str) -> str:
    api_key = get_api_key()
    ...
```

### Tool permissions

Pass a tool source, or call `attach_tool_permissions(mcp, provider)` after the server exists, and `/connect` becomes two steps. Step 1 still accepts the API key in the POST body and runs `validate_key`. The key stays in the pending server-side transaction. Step 2 lists the server's tools, grouped into Read and Write. Read tools start checked. Write tools start unchecked. Save stores that choice in the access token and the refresh token.

```python
from fastmcp_apikey_oauth.fastmcp import ApiKeyOAuthProvider, attach_tool_permissions

provider = ApiKeyOAuthProvider(base_url="http://127.0.0.1:8000", validate_key=validate_key)
mcp = FastMCP(name="catalog", auth=provider)

@mcp.tool
async def search(query: str) -> str:
    """Look up records."""
    ...

@mcp.tool
async def create_record(name: str) -> str:
    """Create a record."""
    ...

attach_tool_permissions(mcp, provider)
```

The official SDK uses the same helper from `fastmcp_apikey_oauth.mcp`. Without a tool source, `/connect` stays the original one-step form.

`/connect` and `/manage` are self-contained dark pages: inline logo, system fonts, and a show/hide control on every secret field. With JavaScript, Step 1 tests the key and opens the tool picker without a reload. A standard HTML POST still works when the client does not ask for JSON.

`attach_tool_permissions` also registers `update_api_key_and_permissions`. The user can ask the MCP client to call it. The tool returns a one-time `/manage?txn=...` URL bound to the current access token. The URL does not contain the API key or the bearer token. The page lets the user keep the current key or enter a new one (`validate_key` runs before a new key is stored), then shows the saved Read/Write choices already checked. A tool that was not in that saved list starts enabled when it is Read and disabled when it is Write. Save updates the active grant in place, including its refresh token, so the connected client picks up the new key and the new permissions without signing in again. The link expires after 10 minutes, works once, and uses the same CSRF cookie as `/connect`. The built-in tool stays callable even when the saved policy would hide it. Pass `register_manage_tool=False` to skip it, or call `add_manage_auth_tool(mcp, provider)` later. `create_manage_url()` on the provider and `create_current_manage_url()` build the same link.

Classification uses MCP `annotations` first (`readOnlyHint: true` is Read; `readOnlyHint: false` or `destructiveHint: true` is Write). Otherwise the tool name is matched against read verbs such as `get`, `list`, `search`, and `lookup`. Any other name is Write. A tool added after Save is denied until the user updates permissions or connects again. `tools/list` omits denied tools. `tools/call` for a denied tool returns an error and does not run the tool. `current_tool_permissions()` reads the policy for the current request. A token issued by the one-step form has no policy, so every tool stays available. An Option B update applies for the life of this process, because the original key is sealed inside the token the client already holds. Option A writes the new ciphertext into the token store.

#### Official `mcp` SDK 2.x (`MCPServer`)

`mcp` 2.3.0 renamed `FastMCP` to `MCPServer` ([migration guide](https://py.sdk.modelcontextprotocol.io/migration/)). Current resource-server guidance prefers an external authorization server ([authorization](https://py.sdk.modelcontextprotocol.io/run/authorization/)). The embedded `auth_server_provider=` argument is the hook this library uses, together with `auth=`. `mcp` 2.3.0 and 1.30 reject passing `token_verifier=` in the same constructor. The SDK calls `load_access_token` for bearer checks, which is what sets `get_api_key()`. Unauthenticated routes such as the key form go through `@mcp.custom_route`.

`finalize_app` rewrites discovery so the issuer string matches `base_url` exactly. `mcp` 1.x `AuthSettings` would otherwise add a trailing slash. It also drops `offline_access` from advertised scopes after Dynamic Client Registration has been allowed to accept that scope.

```python
import uvicorn
from mcp.server import MCPServer

from fastmcp_apikey_oauth import get_api_key
from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider, finalize_app, mount_key_form

async def validate_key(api_key: str) -> None:
    ...

provider = ApiKeyOAuthProvider(
    base_url="http://127.0.0.1:8000",
    validate_key=validate_key,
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

A hosted server uses Option A, a redirect allow-list, and a wrapping key loaded from the environment or from KMS. The wrapping key is not written to disk. `SqliteTokenStore` keeps only Fernet ciphertext.

```python
import os

from fastmcp_apikey_oauth import SqliteTokenStore

fernet_key = os.environ["FERNET_KEY"]

provider = ApiKeyOAuthProvider(
    base_url="https://mcp.example.com",
    validate_key=validate_key,
    token_store=SqliteTokenStore("/var/lib/catalog/tokens.sqlite", fernet_keys=[fernet_key]),
    fernet_keys=[fernet_key],
    allowed_redirects=["www.cursor.com", "https://vscode.dev/redirect"],
)
```

A non-loopback `base_url` requires `allowed_redirects`. Loopback means `localhost`, `127.0.0.1`, or `::1`. Names such as `app.localhost` are not loopback. Loopback redirects stay allowed, so desktop clients that register `http://127.0.0.1` or `http://localhost` keep working. Pass `allow_open_registration=True` only when that hosted server must keep the previous open HTTPS registration rule.

Option B (`token_store` omitted) is localhost-only. On a public host the access token is the Fernet-wrapped API key, so a leaked client token file is enough to recover the upstream key until expiry or wrapping-key rotation.

`fernet_keys` is ordered like `MultiFernet`: the first key encrypts, every key decrypts. The OS keyring default is scoped by `base_url` (or by optional `keyring_id`) under username `fernet:{base_url}`, separate from stdio entries named `{service}:{env_var}`.

#### Official `mcp` SDK 1.x (`FastMCP`)

The 1.x class is `FastMCP`, imported from `mcp.server.fastmcp`. Construct it with `auth_server_provider` and `auth` only — 1.30 raises if `token_verifier` is passed as well — then call `mount_key_form` and `finalize_app` the same way. `streamable_http_app()` on 1.x takes no keyword arguments; stateless mode is a setting on the server.

Run the server over Streamable HTTP. MCP authorization applies to HTTP transports. A stdio server cannot use that OAuth flow. Wrap it with the [`stdio` launcher](#2-universal-stdio-cli-wrapper) instead. See [Architecture](docs/architecture.md).

## 2. Universal `stdio` CLI wrapper

Wraps any stdio MCP server directly inside `mcp.json` via `uvx fastmcp-apikey-oauth stdio ...` with zero API keys in `mcp.json`. Works for `npx`, `uvx`, `python -m`, Go, Rust, Docker, and any other stdio command.

On the first run, or with `--reset`, the wrapper opens an ephemeral `http://127.0.0.1:<port>/connect?txn=...` page and still answers the MCP client's `initialize` handshake immediately. The `txn` value is a launcher capability, not an API key. A request to `/connect` without that capability cannot read the form or obtain the CSRF cookie, and a request whose `Host` is not `127.0.0.1:<port>` or `localhost:<port>` is rejected. Until the form is saved, `tools/list` exposes a single setup tool, `connect_api_key`. Calling it returns the local `/connect?txn=...` URL (and reopens the browser unless `--no-browser` is set). The page is self-contained: dark theme, inline logo, and a show/hide control on each secret field. Step 1 submits the API key. With JavaScript that submit stays on the same page while the wrapper starts the child once, sends MCP `initialize` and `tools/list`, and shuts that probe down. `--probe-timeout` (default 30 seconds) is how long that probe may take, which matters for a cold `npx` or `uvx` start. A failed probe shows the error without clearing the typed values. Step 2 lists the discovered tools as Read and Write. Read starts checked and Write starts unchecked. **Back to API keys** returns to Step 1 without a reload. Save stores the key and the permission policy in the OS keychain. A client that does not request JSON still gets the HTML form. The key is not placed in a hidden field, a cookie, the URL, or a JSON response. The wrapper then starts the real child, proxies JSON-RPC, and sends `notifications/tools/list_changed` so the client refreshes the tool list without a manual reconnect. While the MCP client stays connected, `/connect` remains available after `--timeout`, and a late Save still starts the child. If the client exits before Save, `/connect` stays up until submit or `--timeout` from disconnect, and the next launch reuses the stored key. If the child times out or fails to start after Save, the wrapper stops that process, stays in setup mode, and a later Save tries again. Later runs reuse both keychain entries and skip the browser.

After credentials are stored, `tools/list` also includes `update_api_key_and_permissions`. Ask the assistant to update credentials, or call that tool. It returns the same local `/connect?txn=...` URL and opens the page unless `--no-browser` is set. **Keep stored API key** starts checked, stored secrets are not shown, and each `--env-var` can be kept or replaced on its own. Step 2 starts from the saved Read/Write choices. Save probes the new values, writes them to the OS keychain, restarts the wrapped child, and sends `notifications/tools/list_changed`. The client does not need to reconnect. If the probe or restart fails, the previous key and policy stay in place and the page shows a short error. The update tool stays listed even when the saved policy hides other tools. During first-time setup only `connect_api_key` is listed. If a child tool already uses the name `update_api_key_and_permissions`, the wrapper lists `fastmcp_update_api_key_and_permissions` and leaves the child tool callable.

A stored key is not deleted when it later fails or expires. If the wrapped server cannot start with the stored credentials, the wrapper stays up while the client is connected and keeps the update tool available. If a tool call fails with a clear authentication error such as `401`, `unauthorized`, `invalid token`, `expired token`, or `authentication failed`, the client still sees that error plus a short instruction to call `update_api_key_and_permissions`. Ordinary tool errors are unchanged.

While the wrapped server is running, the wrapper proxies JSON-RPC on stdio. `tools/list` from the child is filtered to the saved tools, then the update tool is appended. `tools/call` for anything else is rejected on stdout and is not forwarded. Wrapper logs stay on stderr. A key stored before tool permissions existed still allows every child tool until `--reset`, and the update tool is listed as well.

```bash
uvx fastmcp-apikey-oauth stdio --env-var FIRECRAWL_API_KEY -- npx -y firecrawl-mcp
```

Wrapper logs and the form URL go to stderr. stdout stays reserved for MCP JSON-RPC. The key is never printed and never passed as a CLI argument.

```mermaid
sequenceDiagram
    participant IDE as IDE mcp.json
    participant Wrapper as fastmcp-apikey-oauth stdio
    participant Browser
    participant Keyring as OS keyring
    participant Child as npx / uvx child

    IDE->>Wrapper: spawn stdio command, no API key
    Wrapper->>Keyring: lookup service:env-var
    alt key missing or --reset
        Wrapper->>Wrapper: bind 127.0.0.1:0
        Wrapper->>Browser: open /connect
        IDE->>Wrapper: initialize
        Wrapper-->>IDE: initialize result, setup tool connect_api_key
        Browser->>Wrapper: POST /connect (CSRF + key)
        Wrapper->>Keyring: store encrypted key
        Wrapper->>Wrapper: shut down HTTP port
        Wrapper->>Child: spawn with env var set
        Wrapper->>Child: replay initialize
        Wrapper-->>IDE: notifications/tools/list_changed
        IDE->>Wrapper: tools/list and tools/call
        Wrapper->>Child: permitted JSON-RPC
    else keys already stored
        Wrapper->>Child: spawn with env var set
        IDE->>Child: MCP JSON-RPC on stdin/stdout
    end
```

### OS keyring storage

Keys are stored under service `fastmcp-apikey-oauth` and username `{service}:{env_var}`. The operating system encrypts the secret. If no keyring backend is available, the launcher prints an error to stderr and exits. It does not fall back to a plaintext file.

| OS | Store | How to inspect |
| --- | --- | --- |
| macOS | login Keychain | Keychain Access |
| Windows | Windows Credential Manager | Generic Credentials |
| Linux | Secret Service | GNOME Keyring or KWallet. Fails closed if unavailable |

### Key management

```bash
fastmcp-apikey-oauth key status --env-var FIRECRAWL_API_KEY --service firecrawl
fastmcp-apikey-oauth key delete --env-var FIRECRAWL_API_KEY --service firecrawl
fastmcp-apikey-oauth key update --env-var FIRECRAWL_API_KEY --service firecrawl -- npx -y firecrawl-mcp
fastmcp-apikey-oauth key update --permissions-only --env-var FIRECRAWL_API_KEY --service firecrawl -- npx -y firecrawl-mcp
fastmcp-apikey-oauth stdio --env-var FIRECRAWL_API_KEY --reset -- npx -y firecrawl-mcp
```

`key status` and `key delete` never print the key value. Repeat `--env-var` on either command. `key status` prints how many tools are allowed and their names. `key delete` removes that policy along with each named key. These commands, plus `key update` and `stdio --reset`, are the admin path. The normal end-user path after setup is `update_api_key_and_permissions` inside the MCP client. `key update` opens the same loopback `/connect?txn=...` page, then exits. It does not leave the wrapped command running. Leave a key blank, or keep "Keep stored API key" checked, to reuse the stored key. Enter a new key to replace it. Step 2 opens with the saved checkboxes already checked. A newly discovered Read tool starts checked and a newly discovered Write tool starts unchecked. `--permissions-only` skips the key form, loads the stored keys, and opens on Step 2. It exits with an error if a key is missing, and a failed probe leaves the stored key in place. `--reset` still asks for a key and, when a policy is already stored, pre-checks that policy on Step 2. `--service NAME` pins the keyring slug. `--timeout` bounds how long `/connect` stays open after the MCP client disconnects; while the client is connected the form stays available past that limit. `--probe-timeout` is how long the wrapped command may take to answer `initialize` and `tools/list`. `--no-browser` prints the form URL on stderr for you to open by hand. `fastmcp-apikey-oauth --version` prints the package version. Repeat `--env-var` when the child process needs more than one secret. The permission policy is stored in the keychain under `{service}:__tool_permissions__`.

### Suggest changes for an existing `mcp.json`

`fastmcp-apikey-oauth suggest` reads a client config and prints the edits that take plaintext API keys out of `env` and `headers`. It does not modify the file.

```bash
fastmcp-apikey-oauth suggest path/to/mcp.json
fastmcp-apikey-oauth suggest path/to/mcp.json --json
fastmcp-apikey-oauth suggest path/to/mcp.json --check
```

The command accepts top-level `mcpServers` (Cursor, Kiro, Claude Code, Windsurf, native Copilot) and `servers` (VS Code / Copilot `.mcp.json`). HTTP entries may use `url` or `serverUrl`.

- Stdio servers with secret-like `env` names (`API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`, and similar) are rewritten to `uvx fastmcp-apikey-oauth stdio --env-var VAR --service SERVER -- <original command>`. Non-secret env vars stay. `${env:...}`, `$VAR`, and empty values are ignored.
- A server that already launches `fastmcp-apikey-oauth stdio` is reported as already clean when no leftover secret env vars remain.
- HTTP servers with credential headers (`Authorization`, `X-API-Key`, `*-Token`, `*-Key`) are rewritten to `uvx fastmcp-apikey-oauth proxy URL --header NAME --service SERVER`. `Authorization: Bearer ...` keeps the default Bearer prefix. A raw `Authorization` value adds `--raw-header`. If you own the Python HTTP server, you can use `ApiKeyOAuthProvider` instead and keep only the URL.
- `--json` prints the suggested config. `--check` exits 1 when plaintext secrets are found.
- Secret values are never printed. Diffs redact them as `<redacted>`.

### `mcp.json` examples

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

The same launcher works with `python -m` or any other stdio command after `--`. A ready-made `npx` config is in [`examples/clients/stdio-npx-mcp.json`](examples/clients/stdio-npx-mcp.json). Those examples leave the package unpinned. Prefer `fastmcp-apikey-oauth@latest`, or pin a version such as `fastmcp-apikey-oauth@0.15.0`, so a later release is not stuck behind the `uvx` cache. See [Install and update](#install-and-update).

## 3. Remote HTTP `proxy`

Use this when the MCP client would otherwise put a static API key in `headers` for a remote Streamable HTTP server. The client launches a local stdio process. That process collects the key once, stores it in the OS keyring, and adds it on every request to the remote URL.

```bash
uvx fastmcp-apikey-oauth proxy https://mcp.example.com/mcp --header Authorization
uvx fastmcp-apikey-oauth proxy https://mcp.example.com/mcp --header X-API-Key
```

`--header` defaults to `Authorization`, and the value is sent as `Bearer <key>`. Any other header sends the raw key. Pass `--raw-header` to send `Authorization` without the `Bearer` prefix, or `--header-prefix Token` for a different prefix. `--service NAME` pins the keyring slug. The default slug comes from the remote host and path.

HTTPS is required unless the host is `localhost`, `127.0.0.1`, or `[::1]`. Loopback HTTP is allowed for local testing. The URL must not include userinfo, a query string, or a fragment, so the key cannot ride in the URL. Redirects are not followed.

The end-user flow matches `stdio`:

- First run, or `--reset`, opens the ephemeral loopback `/connect?txn=...` page and still answers MCP `initialize` immediately.
- Until Save, `tools/list` exposes `connect_api_key`. Save stores the key and the Read/Write policy in the OS keychain, opens the remote session, and sends `notifications/tools/list_changed`.
- After setup, `update_api_key_and_permissions` reopens `/connect?txn=...` so the user can keep or replace the stored key and change permissions without reconnecting.
- `tools/list` is filtered to the saved tools. Denied `tools/call` requests are rejected locally.
- stdout stays JSON-RPC. Logs and the form URL go to stderr. The key is never printed and never passed as a CLI argument.

```mermaid
sequenceDiagram
    participant IDE as IDE mcp.json
    participant Proxy as fastmcp-apikey-oauth proxy
    participant Browser
    participant Keyring as OS keyring
    participant Remote as Remote Streamable HTTP MCP

    IDE->>Proxy: spawn stdio command, no API key
    Proxy->>Keyring: lookup service:header:name
    alt key missing or --reset
        Proxy->>Browser: open /connect
        IDE->>Proxy: initialize
        Proxy-->>IDE: initialize result, setup tool connect_api_key
        Browser->>Proxy: POST /connect (CSRF + key)
        Proxy->>Keyring: store encrypted key
        Proxy->>Remote: initialize with API-key header
        Proxy-->>IDE: notifications/tools/list_changed
        IDE->>Proxy: tools/list and tools/call
        Proxy->>Remote: permitted JSON-RPC plus API-key header
    else key already stored
        Proxy->>Remote: Streamable HTTP with API-key header
        IDE->>Proxy: MCP JSON-RPC on stdin/stdout
    end
```

Proxy keys use username `{service}:header:{header}` under service `fastmcp-apikey-oauth`. That prefix keeps them apart from stdio entries named `{service}:{env_var}`.

```bash
fastmcp-apikey-oauth key status --header Authorization --service catalog
fastmcp-apikey-oauth key delete --header Authorization --service catalog
fastmcp-apikey-oauth key update --proxy https://mcp.example.com/mcp --header Authorization --service catalog
fastmcp-apikey-oauth proxy https://mcp.example.com/mcp --header Authorization --reset
```

`key status` and `key delete` never print the key value.

```json
{
  "mcpServers": {
    "catalog": {
      "command": "uvx",
      "args": [
        "fastmcp-apikey-oauth",
        "proxy",
        "https://mcp.example.com/mcp",
        "--header",
        "Authorization",
        "--service",
        "catalog"
      ]
    }
  }
}
```

A ready-made config is in [`examples/clients/proxy-http-mcp.json`](examples/clients/proxy-http-mcp.json). That example leaves the package unpinned. Prefer `fastmcp-apikey-oauth@latest`, or pin a version such as `fastmcp-apikey-oauth@0.15.0`, so a later release is not stuck behind the `uvx` cache. See [Install and update](#install-and-update).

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

- PKCE `S256` verified in the token core, exact `redirect_uri` match at authorization and at code exchange, and `iss` on the authorization response.
- The API key is submitted in a POST body on the server's own page, with a CSRF token. It is never logged, never put in a query string, and never placed in token `claims`.
- The consent page shows the redirect host, warns when that host is loopback (`localhost`, `127.0.0.1`, or `::1`), and warns that the authorization code will be sent to a non-loopback host, including `*.localhost`. Dynamic registration can otherwise be aimed at another local port or at an attacker's HTTPS callback.
- A non-loopback `base_url` requires `allowed_redirects`, unless the operator sets `allow_open_registration=True`. Loopback issuers keep the local default: loopback `http` or any `https` redirect may register. Loopback redirects stay allowed when the list is set. `*.localhost` is not loopback for the issuer check, the allow-list, or the consent warning.
- HTTPS is required for every non-loopback deployment.
- Two storage modes: opaque tokens with an encrypted server-side store (Option A, per-session revocation), or a stateless Fernet token that wraps the key (Option B). Whoever holds the Fernet wrapping key can unwrap every token it sealed. Option B is localhost-only. Local HTTP servers keep that wrapping key in the OS keyring by default. Hosted servers use Option A and pass `fernet_keys` from the environment or from KMS.
- The default token store is in-memory. Hosted servers pass `SqliteTokenStore(path, fernet_keys=...)`. Rows are Fernet ciphertext, the wrapping key is not stored beside the database, the directory is mode `0700`, and the file is mode `0600`. Capability transaction ids are stored as SHA-256 hashes.
- `/register` is capped and unused clients expire. Rate limits key on the connecting IP. Set `trusted_proxies` only to the reverse proxies in front of the server; forwarded headers from anyone else are ignored. Defaults: 256 stored clients, unused registrations expire after 30 days, 30 `/register` requests and 60 `/authorize` requests per IP per 10 minutes, and no trusted proxies.
- `/connect` and `/manage` keep a tight Content-Security-Policy, including a script nonce. The pages load no external fonts, scripts, or images. Secret fields are never prefilled.
- The `stdio` launcher stores the key in the OS keyring and injects it only into the child environment. The `proxy` launcher stores the key in the OS keyring and sends it only as the configured header to the remote MCP URL. Wrapper and proxy output stay on stderr. HTTP wrapping keys use a separate `fernet:` keyring username, and proxy keys use `header:`, so they do not collide with stdio API-key entries.
- Non-loopback proxy URLs must use HTTPS. Loopback HTTP is allowed for local testing.
- If the OS keyring is unavailable, HTTP servers fail closed unless `fernet_keys` is passed. The wrapping key is never written to a plaintext file and is never logged.
- This removes the key from MCP config and from git. It does not give you a scoped upstream grant. If the upstream API already has OAuth, use that.

Details: [Threat model](docs/spec/03-security-model.md), [Token storage](docs/spec/02-token-storage.md).

## Docs

| Doc | What it decides |
| --- | --- |
| [HTML docs](docs/index.html) | Visual overview of both modes, diagrams, install and update, CLI, and storage |
| [Architecture](docs/architecture.md) | Protocol flow, HTTP vs stdio wrapper, browser form vs elicitation |
| [API design](docs/spec/01-api-design.md) | Package layout, `ApiKeyOAuthProvider`, adapters, `get_api_key()` |
| [Token storage](docs/spec/02-token-storage.md) | Opaque store vs Fernet/JWE, rotation, revocation |
| [Security model](docs/spec/03-security-model.md) | Threats and requirements |
| [Client compatibility](docs/client-compatibility.md) | Kiro in depth, plus Cursor, VS Code, Claude Code, Claude Desktop, Windsurf |
| [Roadmap](docs/roadmap.md) | What lands in which implementation phase |

## License

MIT. Copyright 2026 Carlos Gomez. See [LICENSE](LICENSE).
