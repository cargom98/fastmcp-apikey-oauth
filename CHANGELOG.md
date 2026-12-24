# Changelog

All notable changes to `fastmcp-apikey-oauth` are listed here. The package version in `pyproject.toml` matches `fastmcp_apikey_oauth.__version__`.

## v0.15.0 — 2026-12-24

The stdio launcher, the remote proxy, and the `mcp` 1.x HTTP adapter answer `server/discover` with JSON-RPC Method not found instead of forwarding that probe to a child on MCP SDK 1.x. A `mode='auto'` client such as one using MCP Python SDK 2.4.1 falls back to `initialize`.

### Stdio `server/discover`

- MCP Python SDK 2.4.1 probes `server/discover` before `initialize`. With a stored API key, the stdio launcher used to queue that probe until the handshake, then forward it to the child. A child on MCP SDK 1.27.0 does not know the method, prints one validation error per known request type, and the client waits out the probe timeout first.
- The launcher now answers `server/discover` with JSON-RPC Method not found and does not send it to the child. A `mode='auto'` client falls back to `initialize`. Older clients that start with `initialize` are unchanged. The same reply is used by `proxy`, including while `/connect` is pending.
- On `mcp` 1.x, the HTTP adapter returns that same Method not found for an authenticated `server/discover` so the SDK does not log the union validation errors. `mcp` 2.x still answers `server/discover` itself. Unauthenticated probes still get `401`.

## v0.14.0 — 2026-12-23

**Breaking change:** loopback is only `localhost`, `127.0.0.1`, and `::1`. A `base_url` of `https://app.localhost` is a non-loopback issuer and requires `allowed_redirects` unless `allow_open_registration=True`. Token exchange now requires the token request `redirect_uri` to match the authorization code.

Loopback redirects, hosted-issuer detection, and proxy HTTP URLs no longer treat `*.localhost` as loopback. Authorization-code exchange binds `redirect_uri` and recovers the PKCE verifier only from the token handler. Dynamic Client Registration is capped, `/register` and `/authorize` are rate-limited, and SQLite capability ids are stored as hashes. GitHub Actions are pinned, launcher logs omit query strings, and proxy headers reject control bytes.

### Redirect allow-list and consent warning

- Loopback, for the redirect allow-list bypass and the `/connect` warning, is only `localhost`, `127.0.0.1`, and `::1`. Names such as `anything.localhost` are non-loopback: an unlisted `https://anything.localhost/...` redirect is rejected when `allowed_redirects` is set, and the consent page shows the remote-host warning.
- The same exact host set is used for hosted-issuer detection and for proxy HTTP URLs. A `base_url` of `https://app.localhost` is a non-loopback issuer and requires `allowed_redirects` unless `allow_open_registration=True`. HTTP proxy URLs on `*.localhost` are refused. The stdio and proxy `/connect` Host check is unchanged: it still accepts only `127.0.0.1:<port>` or `localhost:<port>`.

### Token exchange

- SDK adapters recover the PKCE `code_verifier` only from the token handler frame, matching that handler's module and function. Unrelated frames, including another Starlette request on the stack, are ignored. A miss still fails closed with `invalid_grant` and does not consume the code.
- `OAuthCore.exchange_code` requires the token request `redirect_uri` and rejects a missing or mismatched value with `invalid_grant` before the code is consumed. When the token request includes `resource`, that value must match the audience stored on the code. A mismatch is `invalid_grant`, which `mcp` 1.x can return from the token endpoint.

Dynamic Client Registration is capped and expired, rate limits can follow a trusted proxy and are shared through SQLite, and capability transaction ids are stored as hashes.

### Registration, rate limits, and SQLite hygiene

- `/register` is rate-limited per client IP. Stored clients are capped (`registration_limit.max_clients`, default 256) and unused registrations expire (`registration_limit.unused_ttl`, default 30 days).
- `trusted_proxies` defaults to empty, so `X-Forwarded-For` is ignored. When the immediate peer is a configured proxy, the limiter keys on the forwarded client address. `/register` and `/authorize` are rate-limited as well (`rate_limit.register_max` default 30, `rate_limit.authorize_max` default 60, same 10 minute window).
- With `SqliteTokenStore`, those counters live in the database so workers on one host share them. `MemoryStore` keeps the previous in-process counters.
- SQLite primary keys for `/connect` and `/manage` transactions are SHA-256 hashes of the capability ids, matching authorization codes. The raw capability is not the row id.
- The database directory is created mode `0700`. The database is opened under a restrictive umask, WAL and SHM files are chmod `0600` on every write, and expired rows are deleted on a timer without waiting for a read.

GitHub Actions are pinned to commit SHAs, the stdio launcher no longer writes query strings to stderr, proxy header values reject control bytes, and the security and release docs match the published `0.13.0` package.

### Workflows

- CI and publish actions are pinned to the commit SHA of the previously referenced version tag. Each pin keeps a comment with that version.
- A manual `workflow_dispatch` run no longer publishes to PyPI. The `pypi` environment currently has no required reviewers, so an unapproved dispatch must not upload. PyPI publishes run only from a published GitHub Release, through the `pypi` environment. Manual runs can still publish to TestPyPI.

### Launcher logs

- The stdio and proxy `/connect` handler logs the request method and path only. A query-string `api_key` is not written to stderr. The log line is passed through `scrub()`.

### Proxy headers

- Header prefixes and values that contain CR, LF, or other control bytes are rejected before the proxy sends the request.

### Docs

- `SECURITY.md`, `docs/releasing.md`, and `docs/architecture.md` describe the published package and the enabled `/revoke` endpoint.

## v0.13.0 — 2026-12-23

**Breaking change:** a non-loopback `base_url` now fails construction unless `allowed_redirects` is set or `allow_open_registration=True` is passed. The stdio and proxy `/connect` page now requires the capability URL.

Hosted authorization servers now require a redirect allow-list, and the documented public configuration uses Option A with an external wrapping key. The stdio and proxy loopback `/connect` page now requires the launcher capability URL, and it rejects a non-loopback `Host`. Both adapters enable the OAuth `/revoke` endpoint.

### Hosted redirect allow-list

- A non-loopback `base_url` fails construction unless `allowed_redirects` is set, or the operator passes `allow_open_registration=True`.
- Loopback issuers keep the previous rule: omitting `allowed_redirects` still allows loopback `http` or any `https` redirect. Loopback redirects stay allowed when the list is set.
- The README and docs show the hosted configuration as Option A (`SqliteTokenStore`), `allowed_redirects`, and a wrapping key from the environment or KMS. Option B is documented as localhost-only.

### Stdio and proxy `/connect`

- The launcher opens `http://127.0.0.1:<port>/connect?txn=...`. `connect_api_key` and `update_api_key_and_permissions` return that same URL. The capability is not an API key.
- `GET /connect` without that capability does not render the form and does not set the CSRF cookie. `POST /connect` also requires the capability.
- Requests whose `Host` is not `127.0.0.1:<port>` or `localhost:<port>` are rejected. The proxy reuses this loopback form.

### Token revocation

- Both adapters enable the OAuth `/revoke` endpoint with `RevocationOptions(enabled=True)`. Authorization-server metadata advertises `revocation_endpoint`. Public clients may omit `client_secret`, including on `mcp` 1.x.
- Revoking an Option A token deletes the grant. Revoking an Option B token records the `jti` until the token expires. A SQLite store keeps either revocation after the process reopens the database.

## v0.12.0 — 2026-12-22

Authorization-code exchange now requires PKCE, Dynamic Client Registration can restrict redirect URIs, and Option A grants can persist in an encrypted SQLite store across restarts. The README and HTML docs also cover install and update.

### PKCE on code exchange

- `OAuthCore.exchange_code` requires the PKCE `code_verifier` and rejects a missing, empty, or mismatched verifier with `invalid_grant`. S256 remains the only accepted method.
- The SDK adapters pass that verifier into the core. `mcp` 2.x, `mcp` 1.x, and FastMCP 4.x verify PKCE in the token handler and do not pass the verifier to `exchange_authorization_code`, so the adapter reads it from the token request. Clients that complete PKCE correctly keep working.

### Redirect allow-list

- `ApiKeyOAuthProvider` accepts optional `allowed_redirects`, a list of hostnames or exact redirect URIs. Registration and authorization reject a non-loopback redirect outside that list.
- Omitting `allowed_redirects` keeps the previous rule: loopback `http` or any `https` redirect may register. Loopback redirects stay allowed when the list is set.
- `/connect` warns when the redirect host is not loopback and says the authorization code will be sent there.

### Persistent token store

- `SqliteTokenStore` persists Option A grants, refresh tokens, the `jti` denylist, manage transactions, and dynamically registered clients. `MemoryStore` remains the default, so a local process still drops that state on restart unless a store is configured.
- Every SQLite row payload is Fernet ciphertext under the provider's `fernet_keys`. The wrapping key is not written next to the database. The database file is mode `0600`.
- `take_*` stays compare-and-delete. A revoked Option A grant stays revoked after the process reopens the same database.

### Install and update docs

- `README.md` and `docs/index.html` describe install and update for the stdio wrapper, HTTP proxy, global CLI, and project library. That includes `uvx` cache pinning with `@latest` or `@0.12.0`, `uv cache clean`, `uv tool` install and upgrade, `uv add` / pip, and `--version`. Updating the package does not delete OS keychain entries.

## v0.11.0 — 2026-12-22

A local stdio proxy can sit in front of a remote Streamable HTTP MCP server that accepts only a static API-key header. The key stays in the OS keyring and never goes in `mcp.json`.

### Remote HTTP `proxy`

- `fastmcp-apikey-oauth proxy URL [--header NAME] [--header-prefix PREFIX] [--raw-header] [--service NAME] [--reset] [--timeout SECONDS] [--probe-timeout SECONDS] [--no-browser]` launches over stdio. The client config holds that command and no API key.
- Default header is `Authorization`, sent as `Bearer <key>`. Other headers such as `X-API-Key` send the raw key. `--raw-header` sends `Authorization` without a `Bearer` prefix. `--header-prefix` sets a different prefix.
- First run, or `--reset`, reuses the stdio loopback `/connect` page, deferred `initialize`, `connect_api_key`, tool permissions, and `update_api_key_and_permissions`. Later runs skip the browser.
- The proxy POSTs MCP JSON-RPC to the remote Streamable HTTP URL and adds the configured header. JSON and SSE responses are both accepted. Redirects are not followed.
- HTTPS is required off loopback. HTTP is allowed on `localhost`, `127.0.0.1`, and `[::1]`. Userinfo, query strings, and fragments are refused.
- The key is stored under service `fastmcp-apikey-oauth` and username `{service}:header:{header}`. `key status --header NAME --service NAME` and `key delete --header NAME --service NAME` never print the key. `key update --proxy URL` reopens `/connect` and exits.
- `suggest` rewrites an HTTP `mcp.json` entry that still has a static credential header to the `proxy` command and drops the header value.
- stdout stays JSON-RPC. The key is not written to disk, logs, stdout, URLs, or `mcp.json`.

## v0.10.0 — 2026-12-22

After stdio setup, the MCP client can replace a stored API key or tool permissions without a terminal. A stored key is kept when it later fails or expires, and the user can replace it from the same session.

### In-client stdio updates

- After credentials are stored and the wrapped child is running, `tools/list` includes `update_api_key_and_permissions` in addition to the child's permitted tools. That includes the fast path when keys are already in the keychain, and the session after first-time Save. The tool stays callable even when the saved policy would hide other tools.
- Calling it returns the local `/connect` URL and, unless `--no-browser` is set, opens that page. The URL never contains a secret. The page checks **Keep stored API key** by default, never prefills a stored secret, and lets each `--env-var` be kept or replaced independently. Step 2 starts from the saved permission policy.
- Save probes the child, writes the new keys and policy to the OS keychain, restarts the wrapped child with the new environment, and sends `notifications/tools/list_changed`. The MCP client does not need to reconnect.
- If the probe or child restart fails, the previous keys and policy stay in the keychain, a still-healthy previous child keeps running, and the page shows a short error without secrets.
- During first-time setup, only `connect_api_key` is listed. After credentials are stored, only `update_api_key_and_permissions` is added. If a child tool already uses that name, the wrapper lists `fastmcp_update_api_key_and_permissions` instead and leaves the child tool in place.
- `key update`, `key delete`, and `stdio --reset` remain admin commands.

### Expired or rejected stored credentials

- A stored key is not deleted automatically when it fails or expires. It stays until the user saves a replacement.
- If the wrapped server fails to start or initialize with the stored credentials, the wrapper stays up while the MCP client is connected and keeps `update_api_key_and_permissions` available. A later Save starts the server again.
- If `tools/call` fails with a clear authentication error from the child, the original error is returned with a short instruction to call `update_api_key_and_permissions`. Ordinary tool errors are left unchanged. The secret is not included.

## v0.9.0 — 2026-12-22

stdio setup stays available after `--timeout` while the MCP client is still connected, a failed child start after Save returns to `/connect`, and the CLI prints its version.

### stdio timeout recovery

- While the MCP client stdin pipe is open, `fastmcp-apikey-oauth stdio` keeps `/connect` up after `--timeout`. Calling `connect_api_key` still returns the local URL and reopens the browser unless `--no-browser` is set. Saving keys and permissions after that timeout stores them in the OS keychain, starts the wrapped server, and sends `notifications/tools/list_changed`.
- If the client closes stdin before Save, `/connect` stays up for `--timeout` seconds from disconnect so the user can still store the key for the next launch. The wrapper then exits when the form is saved or that wait expires.
- If the wrapped server times out or fails to start after Save, the wrapper stops that child, logs a redacted error on stderr, and returns to setup mode. `connect_api_key` then reports that the previous start failed or timed out and includes the `/connect` URL. A later Save starts the child again and hot-swaps on success.

### `--version`

`fastmcp-apikey-oauth --version` and `-V` print `fastmcp-apikey-oauth` and the package version, then exit 0. `stdio` stdout stays reserved for JSON-RPC frames.

## v0.8.0 — 2026-12-21

The `/connect` and `/manage` pages use a self-contained dark theme, an inline SVG logo, secret-field visibility toggles, and an in-place Step 1 probe.

### Connect and manage pages

- Dark palette, system UI fonts, and monospace for environment variable names, tool names, and service slugs. No external font or CDN requests.
- Inline SVG logo on `/connect`, `/manage`, and completion pages. The same mark is saved as `docs/logo.svg`.
- Each API-key field has an accessible show/hide button. Values stay `autocomplete="off"` and are never prefilled.
- With JavaScript, Step 1 posts with `Accept: application/json`, shows a loading state, and opens the Read/Write picker on the same page. A failed probe leaves the typed values in place. **Back to API keys** returns to Step 1 without a reload. Save still submits the form.
- Clients that do not send `Accept: application/json` still get the HTML form flow. CSRF checks, CSP nonces, and secret redaction are unchanged. JSON bodies never include an API key.

## v0.7.0 — 2026-12-21

stdio startup no longer waits on the browser form before answering the MCP client.

### Non-blocking `stdio` connect

When one or more `--env-var` secrets are missing, or `--reset` is set, `fastmcp-apikey-oauth stdio` opens the loopback `/connect` page and immediately handles MCP JSON-RPC on stdin/stdout.

- `initialize` is answered at once. The reply uses the client's `protocolVersion` when it is a string, otherwise `2025-06-18`. Capabilities include `tools.listChanged`.
- `notifications/initialized` is accepted. `ping` returns an empty result.
- Until Save, `tools/list` returns one setup tool, `connect_api_key` (`readOnlyHint: true`). Calling it returns the local `/connect` URL and, unless `--no-browser` is set, opens that page. Any other `tools/call` returns a tool error that points at the same URL. The URL never contains a secret.
- After Save, the wrapper starts the real child with the stored keys, replays the client's `initialize` params, proxies JSON-RPC, and enforces the saved tool policy. It then sends `notifications/tools/list_changed` so the client can refresh the tool list without reconnecting.
- If the MCP client closes stdin before Save, `/connect` stays up until the user submits (keys and permissions are stored for the next launch) or `--timeout` expires. The wrapper then exits without leaving the child running.
- When every required key is already in the OS keychain and `--reset` is off, the previous fast path is unchanged.

### `--probe-timeout`

`stdio` and `key update` accept `--probe-timeout SECONDS` (default `30`, must be greater than 0). The value is passed to the child `initialize` + `tools/list` probe so a slow `npx` or `uvx` start is not cut off at 20 seconds. A probe timeout shows a form error that tells the user to raise `--probe-timeout`. Other probe failures keep the previous message. Neither message includes the API key.

## v0.6.0 — 2026-12-21

Stored API keys and Read/Write tool permissions can be changed after the first sign-in.

### stdio `key update`

`fastmcp-apikey-oauth key update --env-var VAR [--env-var ...] [--service NAME] [--permissions-only] [--timeout SECONDS] [--no-browser] -- <command>` opens the loopback `/connect` page and exits when the user saves. It does not leave the wrapped command running as the MCP server.

- A stored key can be kept by leaving the field blank or checking **Keep stored API key**. A typed key replaces it.
- `--permissions-only` skips the key form, loads the stored keys, probes the child with `initialize` and `tools/list`, and opens on the permission checkboxes. A missing key is an error.
- Step 2 starts from the saved policy. A tool that was not in that policy starts enabled when it is Read and disabled when it is Write.
- `stdio --reset` still asks for the key, and pre-checks the saved policy when one exists.
- A failed probe does not change the stored key.
- `key status` and `key delete` accept repeated `--env-var`. `key status` prints the number and names of allowed tools and never prints a key.

### HTTP `/manage`

`attach_tool_permissions(server, provider)` registers `update_api_key_and_permissions`. Calling it returns a one-time `/manage?txn=...` URL for the current access token. The URL does not contain the API key or the bearer token. `create_manage_url()` and `create_current_manage_url()` build the same link. Pass `register_manage_tool=False` to skip the tool, or call `add_manage_auth_tool(server, provider)` yourself.

The page can keep the current key or accept a new one. `validate_key` runs before a new key replaces the stored one. A rejected key leaves the grant unchanged. Step 2 lists discovered tools with the saved choices already checked. Save updates the active access token and its refresh token in place, so the connected client uses the new key and the new permissions without signing in again. The link expires after 10 minutes, works once, and is CSRF-protected. The built-in tool stays callable even when the saved policy would hide it.

Option A writes the new Fernet ciphertext into the token store. Option B keeps an in-process overlay for tokens that already seal the previous key, so the update lasts for the life of the process.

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
