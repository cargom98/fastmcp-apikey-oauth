# Client compatibility

Status: initial specification (2026-12-18).

This server speaks MCP authorization (spec 2026-07-28) over Streamable HTTP. A client that implements that flow needs the server URL. It does not need the upstream API key in its config. Dynamic Client Registration is on in Phase 1, because the official Python SDK 2.3.0 does not advertise `client_id_metadata_document_supported`. Clients that prefer CIMD only when no registration endpoint exists will use DCR against this server.

Cells marked **TBD / needs E2E verification** are not in the vendor page cited for that client. Do not fill them from memory or from a third-party blog. The roadmap's end-to-end tests are how those cells get filled.

Kiro is specified in full below because its behavior was checked against current Kiro docs and against filed issues. The other clients are specified only to the level of the official page fetched on 2026-12-18.

## Matrix

| | Kiro IDE / CLI | Cursor | VS Code / Copilot | Claude Code | Claude Desktop (managed MCP) | Windsurf Cascade | Generic OAuth 2.1 MCP client |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Official page | [Configuration](https://kiro.dev/docs/cli/mcp/configuration/) (updated 2026-12-17), [overview](https://kiro.dev/docs/mcp/) (updated 2026-11-27) | [cursor.com/docs/mcp](https://cursor.com/docs/mcp) (page fetched 2026-12-18) | [MCP configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [extension API](https://code.visualstudio.com/api/extension-guides/ai/mcp) | [Claude Code MCP](https://code.claude.com/docs/en/mcp) | [Managed MCP sign-in](https://claude.com/docs/third-party/claude-desktop/mcp-sign-in) | [Cascade MCP](https://docs.windsurf.com/plugins/cascade/mcp) | MCP authorization spec 2026-07-28 |
| HTTP OAuth | IDE and CLI, for servers you configure. Kiro Web and Mobile do not use `oauth` settings. | SSE and Streamable HTTP. stdio auth is manual. | Copilot harness: authorization handled by the connected client. Editor-managed HTTP entries open a browser when `oauth` is set or when the server requires it. | HTTP servers. A `401` or `403` flags `/mcp` so the user can sign in. WebSocket auth is header-only. | Managed remote servers. User clicks Connect. PKCE `S256` and `state`. | Streamable HTTP and SSE. OAuth is not available for stdio. | Required for this project. stdio is out of scope. |
| URL-only config | `"url": "http://127.0.0.1:8000/mcp"` | `"url"` only. Cursor runs authorization code + PKCE, reads RFC 9728 metadata, and registers a public client when DCR is available. | Portable entry: `"type": "http", "url": "..."`. Omit `oauthClientId`. | `"type": "http", "url": "..."` or `claude mcp add --transport http <name> <url>`. | Entry URL, OAuth set to auto-register (`"oauth": true`). An `http`/`sse` entry with no `oauth`, no `headersHelper`, and no `Authorization` header is treated as `"oauth": true` when the server asks for authentication. | `"serverUrl"` or `"url"`, no credential headers. Refresh the MCP panel. | Client-specific. The protocol input is the MCP endpoint URL. |
| Config file | Workspace `.kiro/settings/mcp.json`, user `~/.kiro/settings/mcp.json` | Project `.cursor/mcp.json`, global `~/.cursor/mcp.json`. Hosted Cloud Agents do not read the global file. | Native: `$COPILOT_HOME/mcp-config.json`, or `~/.copilot/mcp-config.json`, and workspace `.mcp.json`. Editor-managed `.vscode/mcp.json` is the deprecated Local harness (removal called for February 2027). | Project `.mcp.json`. Local and user scope: `~/.claude.json`. | Enterprise Admin Console, or `managedMcpServers` in MDM / bootstrap. A personal Desktop config path was not on the page reviewed. **TBD / needs E2E verification.** | Cascade opens `~/.config/devin/mcp_config.json` (or `$XDG_CONFIG_HOME/devin/mcp_config.json`; Windows `%AppData%/devin/mcp_config.json`). Editor discovery uses a different file: `~/.codeium/windsurf/mcp_config.json` (Next: `~/.codeium/windsurf-next/mcp_config.json`). | **TBD / needs E2E verification** per client. |
| Redirect | Loopback only. Host `127.0.0.1` or `localhost`, scheme `http`. Default path `/oauth/callback`. With no `redirectUri`, the OS picks a port. | Fixed URLs: `https://www.cursor.com/agents/mcp/oauth/callback` (web and agents) and `http://localhost:8787/callback` (desktop). With DCR the desktop app registers both and can send the web callback. A static `CLIENT_ID` limits the desktop app to the localhost URL. | CIMD document (only if the AS advertises CIMD): `http://127.0.0.1:33418/` and `https://vscode.dev/redirect`, client id `https://vscode.dev/oauth/client-metadata.json`. The redirect VS Code registers over DCR is **TBD / needs E2E verification.** | Default: random port, `http://localhost:PORT/callback`. `--callback-port` pins it. v2.1.229 sent `127.0.0.1`; v2.1.231 restored `localhost`. | `http://127.0.0.1:53280/callback`. `oauth.callbackHost` / `oauth.callbackPort` if the registered URI differs. | **TBD / needs E2E verification.** | Whatever the client registers. This server exact-matches it and allows only loopback HTTP or HTTPS. |
| Registration | DCR when the server offers it. CIMD (`https://kiro.dev/oauth/client-metadata.json`) on CLI 3.2.0+ and IDE 1.4.178+ only when the AS supports CIMD and has no registration endpoint. | DCR as a public client with no secret. Static `auth.CLIENT_ID` when the provider has no DCR or requires an allowlisted redirect. | Order when the editor handles OAuth: configured client id, then a saved registration, then CIMD if metadata advertises `client_id_metadata_document_supported`. Otherwise DCR or a pre-registered client id. | DCR by default. CIMD if the server uses it and discovery succeeds. Error text when DCR is missing: "Incompatible auth server: does not support dynamic client registration". | Auto-register, or bring-your-own public client. | **TBD / needs E2E verification.** | Spec order: pre-registered, then CIMD if advertised, then DCR. |
| Scopes | Unset `oauthScopes`: client requests `openid email profile offline_access`. If the AS rejects unknown scopes, set `"oauthScopes": []`. | If `auth.scopes` is omitted, Cursor discovers `scopes_supported` from `/.well-known/oauth-authorization-server`. Refresh-only scopes such as `offline_access` must be listed when the provider requires them. | **TBD / needs E2E verification** for the default requested set. | `oauth.scopes` is one space-separated string. Unset: Claude Code does not request the full discovered `scopes_supported` list. If metadata advertises `offline_access`, Claude Code appends it to pinned scopes. | Empty scope field: request what the server advertises. If the request already has a scope and metadata lists `offline_access`, Desktop adds `offline_access`. | **TBD / needs E2E verification.** | Client-defined. This server accepts the four Kiro default scopes and rejects anything else. |
| Issuer check | `authorization_servers[0]` must equal AS `issuer`, character for character. A trailing slash aborts discovery. | Reads RFC 9728 and RFC 8707. Exact `iss` handling is **TBD / needs E2E verification.** | **TBD / needs E2E verification.** | v2 runtime fails sign-in when the authorization response names an unexpected issuer. | Sign-in stops when AS `issuer` does not match its metadata URL. `oauth.authorizationServer` is matched exactly, and the docs' example calls out "no trailing slash". | **TBD / needs E2E verification.** | Spec: `issuer` in the metadata document must match the URL it was fetched from. Clients must check `iss` (RFC 9207). |
| Refresh | New browser flow when the access token expires and there is no refresh token. IDE Re-authenticate button. CLI: `/mcp auth`, `/mcp cancel-auth`, `/mcp logout`. | Renews with the refresh token. If the server sends `expires_in` and no refresh token, the user signs in again at expiry. | **TBD / needs E2E verification.** | Stored login with a refresh token: refresh, reconnect, retry once. No refresh token: one connection without the token; the rejected token is deleted if that succeeds. | Background refresh. Rotating ASes should accept the previous refresh token for at least 30 seconds. Reconnect on `invalid_grant` / `invalid_client`, or when an access token expires with no refresh token. | **TBD / needs E2E verification.** | Optional in the spec. This server issues a refresh token and rotates it. |
| Where tokens are stored | Not documented for access/refresh tokens. See the Kiro section. Do not claim OS keychain encryption. | Not stated on the MCP doc page. **TBD / needs E2E verification.** | The editor "stores the resulting credentials" (extension API). The file and whether access tokens are encrypted are **TBD / needs E2E verification.** The OAuth client secret is separate: OS-backed secret storage (VS Code 1.123). | "Authentication tokens are stored securely and refreshed automatically." The page does not name the file. **TBD / needs E2E verification** for the access-token path. The client secret is documented separately (macOS keychain or a credentials file). | "Stored on the device, encrypted with the operating system's secure storage", refreshed in the background. The docs point at a Credentials section for the mechanism. | Not stated. **TBD / needs E2E verification.** | Spec: clients must implement secure token storage. The mechanism is the client's. |

## Kiro

Sources, all official unless marked as an issue:

- Configuration (IDE and CLI), updated 2026-12-17: <https://kiro.dev/docs/cli/mcp/configuration/>
- MCP overview, updated 2026-11-27: <https://kiro.dev/docs/mcp/>
- Security best practices: <https://kiro.dev/docs/mcp/security/>
- CLI 2.12 changelog (2026-07-09), expanded MCP OAuth: <https://kiro.dev/changelog/cli/2-12/>
- CLI 2.11 changelog (2026-07-02), `/mcp` auth commands: <https://kiro.dev/changelog/cli/2-11/>
- Earlier advice to keep secrets in the environment: <https://kiro.dev/blog/introducing-remote-mcp/>

Remote server fields include `url`, `headers`, `oauth`, `oauthScopes`, `disabled`, `autoApprove`, `disabledTools`, and `requestTimeout`. `url` is an HTTPS endpoint, or HTTP for localhost.

Minimal config. This is the one to commit:

```json
{
  "mcpServers": {
    "catalog": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Documented shape when the client is pre-registered instead of using DCR:

```json
{
  "mcpServers": {
    "catalog": {
      "url": "https://api.example.com/mcp",
      "oauth": {
        "clientId": "your-client-id",
        "redirectUri": "http://127.0.0.1:8080/oauth/callback",
        "oauthScopes": ["read", "write"]
      }
    }
  }
}
```

Phase 1 does not need the `oauth` object. Kiro's own line: most servers use DCR and need no extra configuration.

OAuth properties that matter here:

| Property | Behavior |
| --- | --- |
| `oauth.clientId` | Skips DCR. |
| `oauth.clientSecret` | Read only by Kiro CLI V2. The IDE and CLI V3 prompt. |
| `oauth.issuer` | CLI 3.9.0 or later. HTTPS, or HTTP on loopback. |
| `oauth.redirectUri` | Loopback only. Host `127.0.0.1` or `localhost`, scheme `http`. Default path `/oauth/callback`. Omitted value: the OS picks a port. `localhost` and `127.0.0.1` are not interchangeable to most authorization servers. |
| `oauth.clientMetadataUrl` | A hosted CIMD. Pair it with a pinned `redirectUri`. |
| `oauth.mode` | `browser`, `enterprise`, `auto`, or `client-credentials` (CLI V3). |
| Scopes | Unset: Kiro requests `openid email profile offline_access`. An authorization server that rejects unknown scopes needs `"oauthScopes": []`. |
| Issuer | Kiro compares `authorization_servers[0]` from protected-resource metadata with the `issuer` in authorization-server metadata, character by character. A trailing-slash mismatch aborts discovery. |
| Refresh | If the access token expires during a session and there is no refresh token, Kiro starts a new browser flow. The IDE shows Re-authenticate. CLI: `/mcp auth`, `/mcp cancel-auth`, `/mcp logout` (removes stored credentials). |
| Per-declaration sign-in | Since IDE 1.7.2 and CLI V3 3.10.0, each server declaration has its own sign-in. Renaming the server entry signs the user in again. |
| Availability | Self-configured OAuth works in the IDE and the CLI. Kiro Web and Mobile do not use `oauth` settings. |
| `private_key_jwt` | Not supported. |
| Transport | The overview table lists remote HTTP/SSE for IDE and CLI. Issue #8955 logs show `transport type: StreamableHTTP`. That issue is a user report, not a docs statement. |

This server's defaults accept Kiro's four scopes, omit `offline_access` from protected-resource metadata, and still issue a refresh token. The issuer string is not rewritten. See [API design](spec/01-api-design.md).

### Where Kiro stores tokens

Documented, and only for the OAuth **client secret**: Kiro CLI keeps it in `secrets.json` under the Kiro home (`~/.kiro/secrets.json` by default). The file is readable only by the user and **is not encrypted**.

Not documented: the configuration page does not say where MCP OAuth access tokens or refresh tokens are stored. It does not mention the OS keychain or VS Code SecretStorage. The security page tells users to store credentials with system keychains. That is advice to users, not a description of Kiro's MCP token file.

Issue reports (not official docs):

| Issue | What it shows |
| --- | --- |
| #11557 (CLI 2.23.1, open) | "`~/.kiro/secrets.json` never gets a tokens entry" described as a regression. |
| #11394 | A maintainer note on 2026-12-17 said non-interactive runs reuse stored refresh tokens from CLI 2.34.0 on. The report describes an access token and a refresh token present in `~/.kiro/secrets.json`. |
| #11850 (CLI 2.28.0, Linux) | Writes under `~/.aws/sso/cache/<key>.token.json` and `<key>.registration.json`. Also the refresh-rotation bug below. |
| #12778 (CLI 3.10.0) | Secret keys served through ACP `_kiro/secret/*` storage with an owner prefix `kiro.mcp.owner.<sha256>.` |
| #9265 (IDE, 2026-06, closed) | Tokens were not persisted, which caused an auth loop. |

Treat Kiro's MCP tokens as secrets protected by file permissions. Do not write that Kiro encrypts them or puts them in the OS keychain. Confirm the path on the machine you test before documenting a specific file as current behavior.

### Issue #11850 — rotated refresh tokens not saved

Open. CLI 2.28.0 on Linux. Rotated refresh tokens were updated in memory and not written back, so a restart required a new sign-in. A maintainer called this a spec-compliance gap. The same report references #11922: a fixed `oauth.redirectUri` on CLI v3 hits `EADDRINUSE` and the remote MCP connection fails immediately after a successful sign-in. #11922 was not reviewed in full.

Workarounds:

- Stay on rotation (the library default) and sign in again after a restart: IDE Re-authenticate, or `/mcp auth`. This is the spec-compliant client behavior once Kiro persists the new refresh token.
- For a Kiro build that still drops rotated tokens, set `refresh_token_rotation="reuse"` on `ApiKeyOAuthProvider`. That keeps the same refresh token and violates the public-client rotation rule. It is a local compatibility switch, not the default.
- Do not pin `oauth.redirectUri` on CLI v3 until #11922 is confirmed fixed. Let Kiro pick the loopback port.

### Issue #9150 — PKCE verifier lost

Open. Symptom: "Code verifier not found". The verifier lives in the client. This server cannot reconstruct it and must not skip `S256` to let the token request succeed.

Workaround: cancel and start sign-in again (`/mcp cancel-auth`, then `/mcp auth`, or the IDE Re-authenticate button). A clean retry is part of the test checklist.

### Other Kiro issues that affect testing

| Issue | State | Effect |
| --- | --- | --- |
| #9970 | Closed | The CLI copied the auth URL to the clipboard and did not show it (Linux). If the browser does not open, check the clipboard before declaring the server broken. |
| #8955 | Issue report | Logs identified the transport as StreamableHTTP. |

### Kiro test checklist

Run against the Kiro version actually installed. Record the version in the test log.

1. URL-only `mcp.json` as in the snippet above. No `headers`, no `env`, no API key in the file.
2. First connection opens a browser on `/connect`. The page shows a loopback warning and the redirect host.
3. Submitting a valid key completes without `invalid_scope` even though Kiro requested `openid email profile offline_access`.
4. A tool call reaches the upstream API. The tool result does not contain the key. Server logs do not contain the key.
5. Discovery still works if `base_url` has no trailing slash, and fails in the way Kiro documents if metadata adds one. Both strings in a captured PRM document and AS metadata document match character for character.
6. Restart Kiro after the access token is still valid. Record whether the session survives.
7. Expire or revoke the access token with a refresh token outstanding. Record whether Kiro refreshes or re-prompts. If it re-prompts only after restart, that matches #11850. Decide explicitly whether this deployment sets `refresh_token_rotation="reuse"`.
8. Force a failed callback once and retry. #9150 ("Code verifier not found") must be cleared by a new sign-in, not by disabling PKCE.
9. `/mcp logout` requires a new browser sign-in. The API key is not left in `mcp.json`.

## Cursor

Source: <https://cursor.com/docs/mcp>, fetched 2026-12-18. The page describes project `.cursor/mcp.json` and global `~/.cursor/mcp.json`, Streamable HTTP and SSE with OAuth, and stdio with manual auth.

URL-only entry:

```json
{
  "mcpServers": {
    "catalog": {
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Documented behavior used by this design:

- Sign-in is the authorization-code flow with PKCE. Cursor reads protected-resource metadata (RFC 9728) for the authorization server and the resource indicator (RFC 8707).
- With DCR, Cursor registers as a public client and does not use a client secret.
- Static credentials, only when DCR is unavailable or the provider allowlists redirects, use `auth.CLIENT_ID` (required), `auth.CLIENT_SECRET` (optional), and `auth.scopes` (optional). Omitted scopes are discovered from `scopes_supported` on `/.well-known/oauth-authorization-server`. This library leaves `offline_access` out of that list on purpose. Cursor's docs say to add `offline_access` to `auth.scopes` when the provider issues refresh tokens only for that scope. This server issues a refresh token without requiring that scope. Confirm in the E2E test that Cursor still stores the refresh token.
- Redirects to register if you pre-register a client: `https://www.cursor.com/agents/mcp/oauth/callback` and `http://localhost:8787/callback`. With DCR, the desktop app registers both. The consent page must show whichever host the current transaction uses. `www.cursor.com` is not loopback; the loopback warning stays off, and the hostname is still shown.
- If the token response has `expires_in` and no refresh token, Cursor signs in again when the access token expires.
- Hosted Cloud Agents do not read `~/.cursor/mcp.json`. A localhost URL is reachable from the desktop app and is not reachable from a cloud agent. Cloud agents need an HTTPS server they can route to, and they keep a separate sign-in.

Not stated on that page: the path or encryption of stored access and refresh tokens; the default scope list when `auth` is omitted beyond discovery of `scopes_supported`; exact comparison of `iss`. Those are **TBD / needs E2E verification**.

Cursor test checklist:

1. Desktop: URL-only config, browser sign-in, tool call, no API key in `mcp.json`.
2. Record the registered `redirect_uri` (expect one of the two documented URLs when DCR registers both).
3. Confirm a refresh token is issued and that Cursor does not immediately re-prompt. If it drops the refresh token because `offline_access` was not in `scopes_supported`, file that result and only then consider advertising the scope. Advertising it conflicts with the MCP guidance quoted in [Architecture](architecture.md). Prefer the client `auth.scopes` field over changing server metadata, and only if the E2E test shows Cursor needs it.
4. Cloud agent: skip localhost. Repeat against an HTTPS deployment. Expect a separate sign-in.

## VS Code and GitHub Copilot

Sources, fetched 2026-12-18:

- <https://code.visualstudio.com/docs/agents/reference/mcp-configuration> (configuration reference dated 2026-12-15 in the search index)
- <https://code.visualstudio.com/api/extension-guides/ai/mcp>
- <https://code.visualstudio.com/updates/v1_123> (release 2026-06-03)

Two config generations are both still documented.

Native Copilot harness (use this for new setup). Top-level `mcpServers`. User file: `$COPILOT_HOME/mcp-config.json` or `~/.copilot/mcp-config.json`. Workspace file: `.mcp.json` at the workspace root (the experimental setting `chat.mcp.workspaceRootConfig.enabled` gates the guided setup; existing files still load when the setting is off). The pre-registered client field is the flat `oauthClientId`, not a nested `oauth` object.

```json
{
  "mcpServers": {
    "catalog": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Editor-managed Local harness (deprecated, removal called for February 2027). `.vscode/mcp.json` or a profile `mcp.json`, top-level `servers`, nested `oauth.clientId` when the client is pre-registered. A client secret is not part of `mcp.json`. The Set Client Secret CodeLens stores it in VS Code secret storage. The 1.123 notes say that store is OS-backed and that the secret stays encrypted rather than sitting in plaintext config. That sentence is about the **client secret**, not about MCP access tokens.

When the editor handles OAuth for a Copilot session, the order for other providers is: explicit client id, then a saved registration, then CIMD if the authorization server advertises `client_id_metadata_document_supported: true`. The CIMD client id is `https://vscode.dev/oauth/client-metadata.json`. That document lists redirect URIs `http://127.0.0.1:33418/` and `https://vscode.dev/redirect`. Phase 1 does not advertise CIMD, so this path should fall through to DCR. The redirect URI DCR actually registers is **TBD / needs E2E verification**. Phase 3, which adds CIMD, must allow both redirect URIs from that document.

The extension API says the editor stores the resulting credentials. It does not name the file or say that access tokens are encrypted. **TBD / needs E2E verification.**

The configuration reference also says OAuth does not substitute a prompted API key, and that a personal configuration file is not a secret store. That matches this project: the API key is not an `${input:...}` value and is not an HTTP header.

VS Code test checklist:

1. Native `mcp-config.json` URL-only entry. Sign in from the editor. Tool call succeeds.
2. Capture whether registration was DCR. Capture the redirect URI.
3. Confirm `.vscode/mcp.json` behavior only if you still support the Local harness. Do not document it as the primary path.
4. Do not assert SecretStorage encryption for the access token until a test shows the storage API VS Code used.

## Claude Code

Source: <https://code.claude.com/docs/en/mcp>, fetched 2026-12-18.

Project config (safe to commit when it holds only the URL):

```json
{
  "mcpServers": {
    "catalog": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

Equivalent CLI: `claude mcp add --transport http catalog http://127.0.0.1:8000/mcp`.

Then `/mcp` inside a session, or `claude mcp login catalog`. If no local browser is available, Claude Code prints the authorization URL and accepts the callback URL pasted back.

Documented behavior used here:

- OAuth applies to HTTP servers. `401` or `403` on a server the user has not signed in to flags it in `/mcp`. A server whose `Authorization` header was configured by the user is not flagged that way; the credential to fix is the header. This project's config has no such header.
- DCR is the automatic path. CIMD is discovered when the server uses it. Phase 1 offers DCR, so CIMD is not required.
- Default callback is a random port and `http://localhost:PORT/callback`. `--callback-port` / `oauth.callbackPort` pins it. Exact redirect matching must accept the `localhost` form. On v2.1.229 only, the client sent `127.0.0.1`; v2.1.231 restored `localhost`.
- `oauth.scopes` is a single space-separated string and wins over discovered scopes. Leave it unset for this server. If `scopes_supported` included `offline_access`, Claude Code would append it to pinned scopes. This server does not advertise it, and still returns a refresh token.
- A stored login with a refresh token is refreshed, then the request is retried once. With no refresh token, Claude Code connects once without the token and deletes the rejected token if that connection succeeds.
- v2 MCP runtime (MCP TypeScript SDK 2.0, protocol 2026-07-28; default depends on version and feature flags, overridable with `MCP_SDK_GENERATION`) fails sign-in when `iss` is unexpected, and refuses to send credentials to a token endpoint that is not HTTPS or loopback (`localhost`, `*.localhost`, `127.0.0.1`, `::1`).
- `claude mcp logout <name>` is what asks the authorization server to revoke. `claude mcp remove` deletes the local tokens and the client registration and does not revoke them at the server. Call logout first once Phase 2 exposes `/revoke`.
- Client secret for a pre-registered confidential client: "stored securely in your system keychain (macOS) or a credentials file, not in your config." Phase 1 public DCR clients have no client secret. Do not describe access tokens as living in that keychain. The access-token sentence on the same page is only "stored securely and refreshed automatically." The file is **TBD / needs E2E verification.**

Scopes of config: local and user entries live in `~/.claude.json`. Project entries live in `.mcp.json`. OAuth sign-ins are stored per endpoint. Two URL spellings match when they differ only by scheme/host case, a default port, or a trailing slash. A different path does not match. Keep the configured URL equal to `resource_url`.

Claude Code test checklist:

1. URL-only `.mcp.json`, `/mcp` sign-in, tool call.
2. Record redirect URI and whether it used `localhost` or `127.0.0.1`.
3. Repeat a tool call after the access token expires and confirm one refresh, not a second browser prompt.
4. `claude mcp logout` then a tool call requires sign-in again.
5. Run once with `MCP_SDK_GENERATION=v2` and confirm `iss` matches. A trailing slash on `base_url` that is not also in metadata should fail sign-in.

## Claude Desktop

Source: <https://claude.com/docs/third-party/claude-desktop/mcp-sign-in>, fetched 2026-12-18. The page is for **managed** MCP servers (Enterprise Admin Console, in-app configuration, MDM / bootstrap `managedMcpServers`). It does not document a personal `mcp.json` path for arbitrary servers. That path is **TBD / needs E2E verification.** Do not invent `~/Library/Application Support/Claude/...`.

For a managed entry pointed at this server:

- OAuth setting: Auto-register (dynamic client registration), or `"oauth": true` in MDM.
- Redirect the authorization server must accept at registration: `http://127.0.0.1:53280/callback`.
- Unauthenticated MCP requests must be HTTP 401. A redirect to an HTML login page does not start sign-in.
- Protected-resource `resource` must be the server URL or a parent path on the same origin. Claude Desktop sends it as the OAuth `resource` parameter. If the field is only an origin, Desktop adds a trailing slash. Set `resource_url` to the full endpoint (`.../mcp`), not the bare origin, so the audience check matches what Desktop sends.
- `authorization_servers` lists this server first. `issuer` matches the metadata URL.
- The authorization endpoint must use `https`. Loopback HTTP for the MCP server itself is a deployment constraint to verify: Desktop's page says the authorization endpoint must use `https`. A pure `http://127.0.0.1` authorization endpoint may be rejected. **Treat localhost HTTP against Claude Desktop as TBD / needs E2E verification**, and prefer an HTTPS deployment for Desktop tests.
- Tokens: "stored on the device, encrypted with the operating system's secure storage", refreshed in the background. This is the one client in this matrix whose docs say access tokens are encrypted, and it says that for managed MCP.
- Rotation: accept the previous refresh token for at least 30 seconds. The library default `refresh_reuse_grace` is 30 seconds for this reason.
- User has 120 seconds to finish Connect. A busy callback port (default 53280) fails sign-in until the port is free.

Claude Desktop test checklist (managed entry, or a personal path once one is verified):

1. Auto-register, Connect, tool call.
2. Confirm the registered redirect is `http://127.0.0.1:53280/callback`.
3. Confirm `resource` on the token equals the configured server URL, including whether a trailing slash was added.
4. Refresh twice inside 30 seconds with the same old refresh token. The second call must succeed via the grace pair, not mint a third token. After 30 seconds the old token fails.

## Windsurf Cascade

Source: <https://docs.windsurf.com/plugins/cascade/mcp>, fetched 2026-12-18.

Cascade supports stdio, Streamable HTTP, and SSE. OAuth is supported for Streamable HTTP and SSE. It is not available for stdio; stdio credentials go through `env` or `args`, which is the pattern this project avoids.

Remote entry:

```json
{
  "mcpServers": {
    "catalog": {
      "serverUrl": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

`url` is also accepted. Do not put the API key in `headers`. Interpolation (`${env:NAME}`) exists for `serverUrl`, `url`, and `headers`; using it for an API key puts the secret back in the environment, which is the status quo this library replaces.

Config file locations from that page:

- The file Cascade's Open MCP config file action edits: `~/.config/devin/mcp_config.json`, or `$XDG_CONFIG_HOME/devin/mcp_config.json`, and `%AppData%/devin/mcp_config.json` on Windows.
- A different file used by editor MCP discovery: `~/.codeium/windsurf/mcp_config.json`, or `~/.codeium/windsurf-next/mcp_config.json` for the Next build.

After adding a server, press refresh in the MCP panel.

Not stated on that page: redirect URI, DCR versus CIMD, default scopes, issuer comparison, refresh behavior, and where OAuth tokens are stored. All of those are **TBD / needs E2E verification.**

Windsurf test checklist:

1. `serverUrl` only, refresh, complete the browser flow Cascade starts, tool call.
2. Record the redirect URI and the registration method.
3. Record where the resulting token was stored only if the test observes it. Until then leave the matrix cell as TBD.
4. Confirm a stdio entry is not how this server is launched.

## Generic OAuth 2.1 MCP clients

Any other agent or IDE that implements the 2026-07-28 authorization flow for HTTP MCP should work with the URL of the MCP endpoint and no static client credentials, provided it can:

1. Follow `401` + `WWW-Authenticate` to protected-resource metadata.
2. Fetch authorization-server metadata and require `S256` in `code_challenge_methods_supported`.
3. Dynamically register a public client whose redirect URI is loopback HTTP or HTTPS.
4. Send `resource` on the authorization request and the token request.
5. Validate `iss`.
6. Store the bearer token itself and send it on later MCP requests.

Remote agents that cannot open a browser on the user's machine, or that cannot reach a localhost server, need a reachable HTTPS deployment and a way to complete the redirect. That deployment should use Option A storage.

Client-specific file paths, secret stores, and bug numbers for clients not covered above are **TBD / needs E2E verification** until an official page or a test log supports them.

## Phase 1 automated coverage

The pytest suite in this repository is the generic OAuth 2.1 client from the matrix. It checks `401` plus `WWW-Authenticate`, RFC 9728 and RFC 8414 discovery, Dynamic Client Registration, PKCE `S256` success and failure, CSRF, `redirect_uri` mismatch, `validate_key`, token exchange, refresh rotation with the grace window, `get_api_key()` inside a tool call, Kiro's four default scopes, and an issuer string with no added trailing slash. It runs against `mcp` 2.3 `MCPServer`, `mcp` 1.x `FastMCP`, and standalone FastMCP 4.2.

Kiro, Cursor, VS Code, Claude Code, Claude Desktop, and Windsurf were not installed in that run. Their checklist rows stay **TBD / needs E2E verification**. A skipped GUI client is not a pass.

## Maintaining this document

When a vendor page and this matrix disagree, the vendor page wins. Update the matrix in the same change as any code that depends on the new behavior. Leave a cell as TBD rather than guessing. Kiro issue numbers in this document are the ones identified while reviewing Kiro; they are not a general bug tracker for other IDEs.
