# Changelog

All notable changes to `fastmcp-apikey-oauth` are listed here. The package version in `pyproject.toml` matches `fastmcp_apikey_oauth.__version__`.

## v0.5.0 — 2026-12-21

Sign-in can now test the API key, show every MCP tool as Read or Write, and save that choice before the key is stored.

### Two-step `/connect`

1. **Step 1.** The user submits the API key. The server tests it. On stdio, that test starts the wrapped command and asks it for `initialize` and `tools/list`. On HTTP, `validate_key` runs, then the configured server lists its tools.
2. **Step 2.** The page groups those tools into **Read** and **Write**, with the name and a short description. Read tools start checked. Write tools start unchecked. The user can change a whole category or one tool, then click **Save**.

The category checkboxes are a convenience. The form still saves correctly with JavaScript disabled, because each tool has its own checkbox.

If the key is rejected, or the stdio server fails to start, crashes, times out, or returns an error, the page shows a short message and the user can try again. The message does not include the API key.

### Read and Write classification

Each tool is Read or Write:

- `readOnlyHint: true` is Read.
- `readOnlyHint: false` or `destructiveHint: true` is Write.
- When those hints are missing, names that start with a read verb (`get`, `list`, `read`, `search`, `find`, `fetch`, `query`, `describe`, `show`, `check`, `status`, `count`, `inspect`, `lookup`, `view`, `verify`, `resolve`) are Read.
- Every other name is Write.

A tool that appears after Save is denied until the user connects again.

### HTTP `ApiKeyOAuthProvider`

Call `attach_tool_permissions(server, provider)` after the FastMCP or official `mcp` server exists. You can also pass `list_tools`, `mcp`, or `server` when constructing the provider.

Save writes the chosen tools into the authorization code, the access token, and the refresh token. Refresh rotation keeps the same policy. `current_tool_permissions()` returns it for the current request, next to `current_api_key()`.

`tools/list` omits tools the user left unchecked. `tools/call` for one of those tools returns an error and does not run the tool. This applies to FastMCP 4.x and to the official `mcp` SDK 2.x and 1.x.

### stdio proxy and keychain

After Save, the API key and the permission policy are stored in the OS keychain. Nothing secret is written to a file.

While the wrapped server runs, the wrapper proxies JSON-RPC on stdio:

- `tools/list` answers include only the tools the user allowed.
- `tools/call` for any other tool is rejected immediately and is not sent to the child.
- Wrapper logs stay on stderr. stdout stays JSON-RPC.
- SIGINT and SIGTERM are forwarded, and the child exit code is preserved.
- Repeat `--env-var` when the child needs more than one secret.

`key status` reports whether a policy is stored. `key delete` removes the policy with the key. `--reset` asks for the key and the tool list again.

### Security

- The API key is posted in the body on Step 1. Step 2 does not put it in the page, a cookie, or the URL. It stays in the pending server-side transaction, bound to the CSRF token, until Save or expiry.
- `/connect` keeps `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and a tight `Content-Security-Policy`. Page text is escaped. The optional category script is limited to a nonce.
- Probe and proxy errors are redacted. The key is not written to token `claims`.
- Denied and unknown tools fail closed.

### Backwards compatibility

- An HTTP provider with no tool source still uses the original one-step `/connect` form. Tokens from that form have no policy, so every tool stays available.
- A stdio key saved before a policy existed still launches the child directly, with no filter, until `--reset`.

## v0.4.0 — 2026-12-21

`fastmcp-apikey-oauth suggest` reads an `mcp.json` and prints the edits that take plaintext API keys out of `env` and `headers`. It does not modify the file, and it does not print secret values.

- Stdio servers with secret-like environment names are rewritten to `uvx fastmcp-apikey-oauth stdio --env-var ...`.
- HTTP servers with credential headers are rewritten to the URL only.
- `--json` prints the suggested config. `--check` exits 1 when plaintext secrets are found.
- `stdio` accepts repeated `--env-var` so one child can receive more than one secret.

## v0.3.0 — 2026-12-21

Local HTTP servers no longer need an explicit Fernet key in the environment.

- Omit `fernet_keys` and the provider loads a wrapping key from the OS keyring, or creates one there on first run. The entry is scoped by `base_url`, or by `keyring_id` when set.
- Pass `fernet_keys` for remote hosts, KMS, or key rotation.
- An empty `fernet_keys` list is refused. A missing keyring fails closed. The wrapping key is not written to a plaintext file.

## v0.2.0 — 2026-12-19

The package covers two shapes.

- **HTTP.** In-process OAuth 2.1 for FastMCP 4.x and the official `mcp` SDK. `/connect` collects the upstream API key. The client stores an OAuth token.
- **stdio.** `fastmcp-apikey-oauth stdio` prompts once on an ephemeral loopback `/connect` page, stores the key in the OS keychain, and injects it only into the child environment. Later runs skip the browser. Wrapper output stays on stderr.

`docs/index.html` is a self-contained visual page for both modes. `0.2.0` is the first version prepared for PyPI.
