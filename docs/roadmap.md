# Roadmap

Status: initial specification (2026-12-18). No runtime is in the tree yet. Phases are dependency order, not a calendar.

Each phase ends with the server speaking MCP authorization 2026-07-28 to a real client, over Streamable HTTP, with the API key absent from that client's config file.

## Phase 1 — Core, stateless Fernet, both adapters, multi-client E2E

Ship a package that a localhost server can import.

- Shared core from [API design](spec/01-api-design.md): transactions, CSRF form, `validate_key`, single-use codes, PKCE `S256` persisted on the code, exact redirect check, `iss`, `resource` bound into the token.
- Option B token wrapping with Fernet / `MultiFernet` from [Token storage](spec/02-token-storage.md). `MemoryStore` for codes, transactions, and the in-process `jti` denylist. No plaintext API-key store.
- Refresh tokens issued. Rotation on by default, with a 30 second grace window so Claude Desktop's documented retry succeeds. `refresh_token_rotation="reuse"` present and off by default, for Kiro #11850.
- Official `mcp` adapter: `OAuthAuthorizationServerProvider`, `TokenVerifier`, `mount_key_form` via `@mcp.custom_route`, DCR enabled, `validate_token_resource=True`. Tests on `mcp` 2.3.0 (`MCPServer`) and on the 1.x `FastMCP` import (`mcp.server.fastmcp`).
- Standalone `fastmcp` 4.2.10 adapter: subclass `OAuthProvider`, `FastMCP(..., auth=...)`.
- `get_api_key()` context variable. Tests assert the key is absent from `AccessToken.claims` and from log records.
- Security tests from [Security model](spec/03-security-model.md): query-string key rejected, CSRF failure does not call `validate_key`, non-loopback `http` `base_url` refused, redirect host rendered, loopback warning rendered, rate limit returns 429.
- Kiro-focused unit fixtures: accepted scopes `openid email profile offline_access`, issuer string not rewritten, `offline_access` absent from protected-resource metadata.

End-to-end tests, each against a URL-only config, each recorded with the client version:

| Client | Phase 1 bar |
| --- | --- |
| Kiro IDE or CLI | Checklist in [Client compatibility](client-compatibility.md). Includes a restart (issue #11850) and a cancelled sign-in (issue #9150). |
| Cursor desktop | URL-only `.cursor/mcp.json`, browser sign-in, one tool call, refresh behavior noted. Localhost is in scope. Cloud agents are Phase 3 unless an HTTPS test host already exists. |
| VS Code Copilot harness | URL-only `mcp-config.json` or workspace `.mcp.json`, sign-in, one tool call. Record whether registration was DCR and which redirect URI was registered. |
| Claude Code | URL-only `.mcp.json`, `/mcp` or `claude mcp login`, one tool call, one refresh. One run with `MCP_SDK_GENERATION=v2` to confirm `iss`. |
| Claude Desktop | Managed auto-register entry if a Desktop build is available. If the authorization endpoint rejects loopback HTTP, record that and run the same case against HTTPS. Personal config path stays TBD until observed. |
| Windsurf Cascade | `serverUrl` only, refresh the panel, browser sign-in, one tool call. Record redirect URI and registration method. Do not guess token storage. |
| A second generic client | Any other OAuth MCP client available in CI or on the test machine (for example the official Python SDK's simple-auth client pointed at this server). Protocol assertions (PKCE, `resource`, `iss`, no token in the query string) run here even when a GUI client is missing. |

A client that cannot be installed in the test environment stays on the checklist as skipped with the reason. It is not marked passing. Filling a **TBD** cell in the matrix requires the test log or a vendor doc quote in the same change.

Phase 1 does not publish to PyPI. It does not add SQLite, Redis, `/revoke`, or CIMD.

## Phase 2 — Encrypted persistent stores, revocation, key rotation

For a server that restarts, runs more than one process, or must revoke a single user.

- `SqliteTokenStore` implements the full `TokenStore` contract. Ciphertext only. Atomic `take_*`. `RedisTokenStore` is still later work.
- Option A becomes the documented hosted default. Option B remains for single-process localhost.
- SDK `/revoke` enabled (`RevocationOptions`). Revocation tests for both storage options, including Option B's `jti` denylist surviving a process restart when the store is SQLite or Redis.
- `MultiFernet` rotation procedure: install the new key at the front, keep the old key until access and refresh TTLs have elapsed, then remove it. Option A re-encrypt path for the data key, with a test that a database file does not contain the plaintext API key before or after rotation.
- Grace-window test fixed at 30 seconds, plus a test that a third token is not minted when the same consumed refresh token is presented twice inside the window.
- Startup warning when `refresh_token_rotation="reuse"`.

E2E in this phase repeats the Phase 1 client list against Option A, and adds:

- Revoke from the server, then confirm the client (Kiro `/mcp logout`, Claude Code `claude mcp logout`, and the equivalent action where the other clients document one) cannot call tools with the old token.
- Restart the server process and confirm the client refreshes without a new API-key submission, except where a known client bug (Kiro #11850) says otherwise. Record the client version next to the result.

## Phase 3 — CIMD, multi-key profiles, release

- Advertise `client_id_metadata_document_supported` and accept CIMD clients. Keep DCR for the compatibility window the spec requires (at least 12 months from 2026-07-28).
- Allow the redirect URIs published in client metadata documents that this project has verified: Kiro's hosted document when Kiro uses CIMD, VS Code's `https://vscode.dev/oauth/client-metadata.json` redirects (`http://127.0.0.1:33418/` and `https://vscode.dev/redirect`). Other clients' CIMD URLs are added only after their docs or an E2E capture show them.
- When CIMD is advertised and a registration endpoint is still present, Kiro keeps using DCR. Add a configuration flag that disables `/register` for deployments that want Kiro, Cursor, Claude Code, and VS Code on the CIMD path. The E2E matrix is re-run in both modes.
- Multi-key / header profiles: one sign-in collects more than one upstream secret (for example an API key plus a tenant id), selected by a named profile on the provider. Each secret follows the same encryption rules. `get_api_key()` grows a profile argument. No secret is added to `claims`.
- Cursor web and cloud-agent callback (`https://www.cursor.com/agents/mcp/oauth/callback`) tested against a reachable HTTPS deployment, as a separate sign-in from the desktop app.
- PyPI release of `fastmcp-apikey-oauth`, changelog, and CI: lint, unit tests, and the protocol-level generic client on every push. GUI E2E stays a scheduled or manually triggered job so CI does not depend on a desktop session.
- Security policy and issue templates updated to match the shipped package.

## Shipped after the original phases

- Universal `stdio` wrapper with OS keyring storage, deferred `/connect`, tool permissions, and in-client `update_api_key_and_permissions`.
- Local `proxy` for a remote Streamable HTTP MCP server that accepts only a static API-key header. The client launches the proxy over stdio. The key stays in the OS keyring and is added only as the configured request header. This is not MCP OAuth.

## Out of scope until a later spec says otherwise

- stdio OAuth. MCP authorization still does not apply to stdio. The `stdio` launcher is a local keychain wrapper, not an authorization server on a pipe. The `proxy` launcher is the same kind of local keychain helper for a remote HTTP server that does not offer MCP OAuth.
- Form-mode elicitation for the API key.
- Upstream OAuth proxying (use FastMCP `OAuthProxy`).
- Claiming that a client encrypts tokens when its docs do not say so.
