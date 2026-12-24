# Architecture

Status: implemented library. The latest published release is `0.13.0`. Both adapters enable the OAuth `/revoke` endpoint.

`fastmcp-apikey-oauth` embeds an OAuth 2.1 authorization server inside an HTTP Python MCP server. The browser step collects an upstream API key. The MCP client stores an OAuth token. Tool handlers resolve that token back to the key and call the upstream API with the key.

The protocol facts in this document come from the MCP authorization specification **2026-07-28** (latest dated release in the spec repo; also 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25, and draft). Canonical page: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>. The text was taken from the spec repo because modelcontextprotocol.io returned a 403 during verification:

- <https://github.com/modelcontextprotocol/modelcontextprotocol/tree/main/docs/specification/2026-07-28/basic/authorization>
- Discovery, client registration, and security considerations live under that tree.

## Roles

The MCP server is the OAuth 2.1 resource server. The IDE or agent is the OAuth client. The authorization server may be hosted with the resource server or separately. This library hosts it with the resource server (an embedded AS). The spec allows that.

Two processes exist only as objects:

| Piece | Runs as | Responsibility |
| --- | --- | --- |
| Resource server | The MCP HTTP app | `401` plus protected-resource metadata. Accept `Authorization: Bearer` on `/mcp`. Refuse tokens whose audience is not this resource. |
| Authorization server | Same app | Metadata, client registration, `/authorize`, `/token`, the API-key form, refresh, and optional revocation. |
| Shared core | Library code both adapters call | Pending transactions, authorization codes, token records, key validation, CSRF, form HTML. |
| Token store | In-process Fernet (Phase 1) or a shared encrypted store (Phase 2) | Where the API key lives after sign-in. Local HTTP servers keep the Fernet wrapping key in the OS keyring unless `fernet_keys` is passed. See [Token storage](spec/02-token-storage.md). |

The official `mcp` SDK 2.3.0 already serves the resource-server metadata and, when `auth_server_provider` is set, the authorization-server routes. Standalone FastMCP 4.2.10 does the same through `OAuthProvider`. The adapters are thin. They do not reimplement discovery.

## Why HTTP, and not stdio

MCP authorization is optional. HTTP transports **should** follow it. stdio transports **should not**. A stdio server receives credentials from the environment of the process that launched it. There is no `Authorization` header on a pipe, and there is no browser redirect.

The official Python SDK documents the same boundary: `token_verifier` is consulted on Streamable HTTP and is never consulted for stdio or for the in-memory test client. FastMCP documents the same boundary: authentication applies to the `http` and `sse` transports, and stdio inherits the security of the local process.

Consequence for operators:

- Kiro, Cursor, VS Code, Claude Code, Claude Desktop, and Windsurf can use this server only on the HTTP (or legacy SSE) entry, with a `url` / `serverUrl`.
- A `command` + `env` stdio entry that embeds the API key is the configuration shape this project exists to retire. Do not point a stdio server at `ApiKeyOAuthProvider`.
- A stdio server that must stay on stdio can be launched with `fastmcp-apikey-oauth stdio`. That command is not MCP OAuth. When a key is missing, it opens an ephemeral loopback `/connect?txn=...` page and still answers the MCP `initialize` handshake immediately, exposing a temporary `connect_api_key` setup tool until Save. A client that first sends `server/discover` gets Method not found, then falls back to that handshake. The probe is not forwarded to a child on MCP SDK 1.x. The `txn` value is a launcher capability. `/connect` without it does not render the form or set the CSRF cookie, and the handler rejects a `Host` other than `127.0.0.1:<port>` or `localhost:<port>`. After Save it stores the key in the OS keychain, injects the key into the child environment, and sends `notifications/tools/list_changed`. After that, `tools/list` also includes `update_api_key_and_permissions`, which reopens `/connect` so the user can keep or replace each stored secret and change permissions without reconnecting. A stored key is kept if it later fails or expires. A clear authentication error on `tools/call` tells the client to call that update tool. If the child fails to start after Save, the wrapper stays recoverable so the user can save again. Wrapper output stays on stderr so stdout remains JSON-RPC. `--probe-timeout` bounds how long the child probe may take.
- A remote Streamable HTTP MCP server that accepts only a static API-key header can be launched with `fastmcp-apikey-oauth proxy URL --header NAME`. That command is also not MCP OAuth. The MCP client talks stdio to the local proxy. The proxy reuses the stdio `/connect?txn=...` page, keyring, deferred setup, tool permissions, and update tool. After Save it POSTs JSON-RPC to the remote URL and adds the stored key as the configured header. `Authorization` defaults to `Bearer <key>`. Other headers send the raw key. HTTPS is required off loopback.
- Localhost is a valid HTTP deployment: `http://127.0.0.1:<port>/mcp` or `http://localhost:<port>/mcp`. Those two hostnames are not interchangeable to authorization servers that compare redirect URIs exactly. The client registers one of them; the server accepts that exact string.
- A non-loopback deployment uses HTTPS. Authorization-server endpoints must be served over HTTPS. Redirect URIs must be loopback or HTTPS. A non-loopback `base_url` requires `allowed_redirects`, unless the operator sets `allow_open_registration=True`. Loopback for that check is `localhost`, `127.0.0.1`, or `::1`. Hosted servers use Option A (`SqliteTokenStore`) and load the wrapping key from the environment or from KMS. Option B is localhost-only.

## End-to-end flow

The steps below are the 2026-07-28 flow, with the API-key form in the step the spec leaves to the authorization server (the user authorizes).

1. The client calls MCP with no access token.
2. The server responds `401 Unauthorized` with `WWW-Authenticate`. The header may carry `resource_metadata="..."` and `scope="..."`.
3. The client fetches Protected Resource Metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)). The server must publish it. The document must include `authorization_servers` with at least one entry. Clients look first at the `resource_metadata` URL from the header, otherwise at the path-inserted well-known URI `/.well-known/oauth-protected-resource/<path>`, then at the root `/.well-known/oauth-protected-resource`.
4. The client fetches authorization-server metadata ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)). For an issuer with no path, it tries `/.well-known/oauth-authorization-server`, then `/.well-known/openid-configuration`. For an issuer with a path, it tries path insertion, then OIDC path insertion, then OIDC path appending. The `issuer` value in the document must equal the issuer string used to build the URL, character for character.
5. The client registers, in this priority order: pre-registered credentials, then a Client ID Metadata Document (CIMD) if the authorization server advertises `client_id_metadata_document_supported`, then Dynamic Client Registration ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)), then asking the user. **DCR is deprecated as of 2026-07-28** (spec PR #2858) and remains for at least 12 months. New authorization servers should prefer CIMD. Phase 1 of this library still enables DCR, because `mcp` 2.3.0 metadata does not advertise `client_id_metadata_document_supported`. Clients that follow the priority list, including Kiro, stay on DCR while a registration endpoint exists. CIMD is Phase 3.
6. The client generates PKCE and opens the browser at the authorization endpoint with `code_challenge` and `resource`. Clients must use PKCE and must use `S256` when they technically can. If metadata omits `code_challenge_methods_supported`, clients must refuse to continue. This server advertises `S256` only.
7. The user submits the API key on this server's page (next section). The server redirects to the client's `redirect_uri` with `code`, `state` when the client sent one, and `iss`. The client validates `iss` ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)).
8. The client posts to the token endpoint with `code_verifier` and `resource`, and receives an access token and, in this design, a refresh token.
9. The client calls MCP with `Authorization: Bearer <token>` on every request.

`resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)) is required from the client on both the authorization request and the token request. The server must reject tokens that were not issued for it as the audience. Set `AuthSettings.validate_token_resource=True` on the official SDK so the resource check is not left at the 2.x default (unset warns and behaves as false; 3.0 is documented to default it to true when `resource_server_url` is set).

## What the embedded SDK already serves

From `mcp` 2.3.0 `src/mcp/server/auth/routes.py`, as reviewed for this spec:

| Route | When |
| --- | --- |
| `/.well-known/oauth-authorization-server` | Always, with the embedded AS |
| `/.well-known/oauth-protected-resource/...` | From `AuthSettings` |
| `/authorize` | GET and POST |
| `/token` | Always |
| `/register` | When `ClientRegistrationOptions(enabled=True)` |
| `/revoke` | Enabled. Both adapters pass `RevocationOptions(enabled=True)` and advertise `revocation_endpoint`. |

Metadata from that SDK advertises `code_challenge_methods_supported: ["S256"]` and `grant_types_supported: ["authorization_code", "refresh_token"]`. `mcp` 2.3.0's builder lists `client_secret_post` and `client_secret_basic` and omits `none`, even though public clients with `token_endpoint_auth_method=none` authenticate. This library's discovery rewrite adds `none`. It does not advertise CIMD.

The SDK enforces `code_challenge_method` of `S256` and compares `base64url(sha256(code_verifier))` with the stored challenge. The library also requires that verifier in `exchange_code` and rejects a missing or mismatched value with `invalid_grant`. `exchange_code` also requires the token request `redirect_uri` to match the code. `validate_redirect_uri` requires the redirect URI to be one of the client's registered `redirect_uris`. The issuer URL must be HTTPS, except for `localhost`, `127.0.0.1`, or `[::1]`.

`@mcp.custom_route` adds Starlette routes that **do not require authorization**. The key form is mounted there. The reference layout is `examples/servers/simple-auth/` in the python-sdk repo: `authorize()` stores the pending request and returns a URL on the same server, and a `custom_route` renders the login page. That example stores tokens in an in-memory dict, issues no refresh token, and has no CSRF token on the form. This library does not copy those three choices.

Standalone FastMCP's `OAuthProvider` is the matching hook: subclass it, pass the public `base_url`, and implement client registration, authorization-code, and token storage. `FastMCP(..., auth=provider)` is the documented attachment point.

## The browser form, not form-mode elicitation

The MCP elicitation spec (2026-07-28, `client/elicitation.mdx` in the spec repo) says servers **must not** use form-mode elicitation to ask for API keys or tokens. Sensitive input must use URL-mode elicitation.

The OAuth browser page is the right collection point for a second reason: every client in [Client compatibility](client-compatibility.md) already opens a browser for MCP OAuth, and the key must not pass through the chat transcript. URL-mode elicitation would open a URL too, but it would not issue the access token the client stores and refreshes. The form is step 7 of the authorization-code flow, not a tool-time prompt.

Form requirements (normative for the library):

- `GET /connect?txn=...` renders a password input, a hidden transaction id, and a CSRF token bound to the browser (cookie plus hidden field).
- `POST /connect` accepts the key only in the form body. Reject a key that arrives in the query string.
- Bind the pending authorization (client id, redirect URI, `state`, PKCE challenge, `resource`, scopes) to `txn`, with a short TTL.
- Show the client name and the redirect host. Warn when the redirect host is loopback (`localhost`, `127.0.0.1`, or `::1`). A `*.localhost` host gets the remote-host warning. Escape every client-supplied string.
- `Cache-Control: no-store`. `Content-Security-Policy` includes `frame-ancestors 'none'` (and `X-Frame-Options: DENY`). The permissions page may include one nonce-scoped script for category checkboxes. The form still submits without that script.
- `Referrer-Policy: no-referrer`.

When a tool source is configured, the first successful POST does not issue the code. It holds the validated key in the pending transaction and renders Read and Write checkboxes. Read starts checked. Write starts unchecked. Save is the POST that creates the code. The key is not copied into that page. A server with no tool source still issues the code on the first POST.

A later change uses `GET /manage?txn=...` and `POST /manage`. The transaction is single-use, expires after 10 minutes, and is bound to the active access token. The URL does not carry the API key or the bearer token. Save replaces the grant's encrypted key and saved tool policy in place. After stdio setup, `update_api_key_and_permissions` reopens the loopback `/connect?txn=...` page in the running session, restarts the child on Save, and does not require a reconnect. The stdio `key update` command uses that same page, then exits.

After a successful Save, or after the one-step POST, the server creates a single-use authorization code (at least 160 bits of entropy; this library uses 256) bound to the PKCE challenge, client, redirect URI, and `resource`. TTL is 60 seconds by default, and must not exceed 300 seconds. The redirect includes `iss` set to the exact issuer string. The official simple-auth example's redirect, as described in review, carries `code` and `state` and does not document `iss`. This library adds `iss` because clients must validate it. Phase 1 tests confirm each target client accepts the parameter. Do not append `iss` twice if the host SDK already appends it.

## Scopes, refresh, and clients that send their own defaults

The MCP spec says servers should not put `offline_access` in protected-resource metadata scopes, and that clients must not assume a refresh token will be issued.

Several real clients request scopes the resource server did not advertise, or they re-prompt when no refresh token exists:

- Kiro, with no `oauthScopes` configured, requests `openid email profile offline_access`.
- Claude Code appends `offline_access` to pinned scopes when authorization-server metadata lists it in `scopes_supported`.
- Claude Desktop adds `offline_access` when the authorization request already carries a scope and metadata lists `offline_access`.
- Cursor's docs say that if the server returns `expires_in` and no refresh token, the user signs in again when the access token expires, and that a provider which issues refresh tokens only for a scope such as `offline_access` needs that scope added.

This server therefore:

- Accepts `openid`, `email`, `profile`, and `offline_access` so those clients do not fail with `invalid_scope`.
- Does not list `offline_access` in protected-resource `scopes_supported` or in `required_scopes`.
- Does not list `offline_access` in authorization-server `scopes_supported` either, so clients that mirror that list are not pushed into requesting it. Kiro requests it from its own default anyway.
- Issues a refresh token. Public clients (`token_endpoint_auth_method=none`, which is what DCR clients in these IDEs are) get rotation, with a grace window of at least 30 seconds on the previous refresh token. Claude Desktop's managed-MCP docs require that grace period. See [Token storage](spec/02-token-storage.md) and the Kiro rotation bug in [Client compatibility](client-compatibility.md).

## Issuer string

Pick one issuer string and use it in all of these places:

- `ApiKeyOAuthProvider(base_url=...)`
- `AuthSettings.issuer_url`
- `authorization_servers[0]` in protected-resource metadata
- `issuer` in authorization-server metadata
- the `iss` query parameter on the redirect

Do not add or remove a trailing slash. Kiro compares `authorization_servers[0]` with `issuer` character by character. Claude Code's v2 MCP runtime fails sign-in when the authorization response names an unexpected issuer. Claude Desktop stops sign-in when `issuer` does not match the metadata URL. `mcp` 2.3.0 `AuthSettings` sets `url_preserve_empty_path=True` specifically so a path-less URL keeps its canonical form with no spurious slash (comment in `settings.py` references metadata PR #2925).

Default issuer for a local server: `http://127.0.0.1:8000` with no path and no trailing slash. Default resource: `http://127.0.0.1:8000/mcp`, equal to the URL the client configures.

## Component diagram

```mermaid
flowchart LR
    subgraph clients [MCP clients]
        Kiro
        Cursor
        VSCode[VS Code / Copilot]
        Claude[Claude Code / Desktop]
        Windsurf
        Other[Other OAuth MCP clients]
    end

    subgraph process [Python process]
        Tools[Tools call get_api_key]
        RS[Resource server /mcp]
        AS[Embedded authorization server]
        Form[/connect form]
        Core[Shared core]
        Store[Token store]
    end

    API[Upstream API-key API]

    clients -->|Bearer MCP token| RS
    clients -->|Browser OAuth| AS
    AS --> Form
    Form --> Core
    RS --> Core
    Core --> Store
    Tools --> Core
    Tools -->|API key| API
```

## Related documents

- [API design](spec/01-api-design.md)
- [Token storage](spec/02-token-storage.md)
- [Security model](spec/03-security-model.md)
- [Client compatibility](client-compatibility.md)
