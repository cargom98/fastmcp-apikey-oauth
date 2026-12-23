# Security model

Status: initial specification (2026-12-18). Requirements use **must** for the library and quote the MCP authorization spec (2026-07-28) where the requirement comes from the protocol.

## What this deployment protects

The asset is the upstream API key, plus the OAuth tokens that can be turned back into it.

The goal of the project is narrow: the key does not appear in MCP client configuration, and therefore does not get committed with `mcp.json`. The browser sign-in puts an OAuth token in the client's own credential store. That is a real improvement over `"headers": {"Authorization": "Bearer <api key>"}` and over `"env": {"API_KEY": "..."}`.

It is not a scoped OAuth grant to the upstream API. A typical API key can do everything the key's owner can do. Option B also means anyone who holds the server's wrapping key can recover every key inside every unexpired token. If the upstream service offers OAuth with its own scopes, use that, and use FastMCP's `OAuthProxy` or a normal resource-server verifier. This library is for upstreams that only offer an API key.

## Assets and actors

| Asset | Where it sits after sign-in |
| --- | --- |
| Upstream API key | Option A: encrypted server store. Option B: inside the token the client stores, plus the wrapping key on the server. |
| MCP access / refresh token | The client. See [Client compatibility](../client-compatibility.md) for what each vendor actually documents about that store. |
| Authorization code, `/connect` transaction | Server memory or store, short TTL, single use. |
| Fernet / KMS key | OS keyring on a local HTTP server, or the server environment / KMS when `fernet_keys` is passed. Not in the repo. Not in a plaintext file. |

| Actor | Capability assumed |
| --- | --- |
| The developer running the IDE | Completes the browser form. Can read their own config files. |
| Another local process or user | Can open loopback ports, can try to register an OAuth client, might read world-readable files. |
| A malicious MCP client using DCR | Can register a redirect URI the server accepts. Loopback issuers accept loopback HTTP or any HTTPS URL. A non-loopback issuer accepts loopback HTTP or an HTTPS URL on `allowed_redirects`, unless open registration was opted in. |
| A network attacker | Can see a non-TLS deployment. Cannot see a loopback connection from outside the machine. |
| The server operator | Holds the wrapping key and, on Option A, the store. Can recover API keys. Say so in the deployment docs. MCP-Key2OAuth documents the same property for its worker operator. |
| Log and APM pipelines | Receive whatever the process logs. |

## Requirements

### PKCE `S256`

Clients must use PKCE and must use `S256` when they can. If metadata lacks `code_challenge_methods_supported`, clients must stop. This server advertises only `S256` and rejects every other method. The official SDK compares `base64url(sha256(code_verifier))` to the stored challenge. The library persists the challenge on the code and `exchange_code` verifies the verifier itself. A missing, empty, or mismatched verifier is `invalid_grant`. The SDK adapters recover the verifier from the token handler frame, matching that handler's module and function, because `mcp` 2.x, `mcp` 1.x, and FastMCP 4.x do not pass it into `exchange_authorization_code`. Unrelated frames are ignored.

### Exact `redirect_uri` matching

The authorization server must validate redirect URIs exactly, against the set registered for that client. The SDK's `validate_redirect_uri` does this. `exchange_code` also requires the token request `redirect_uri` to match the value stored on the code, and rejects a missing or mismatched value with `invalid_grant`. The library additionally rejects registration of a redirect that is not loopback (`localhost`, `127.0.0.1`, `[::1]`) with scheme `http`, or an `https` URL. An `allowed_redirects` list of hostnames or exact URIs is enforced at registration and at authorization. A non-loopback issuer must set that list, unless the operator passes `allow_open_registration=True`. Loopback issuers keep the open HTTPS rule when the list is omitted, so local setups do not change. Loopback redirects remain allowed when the list is set. Loopback, for the issuer check, the allow-list bypass, and the consent warning, is exactly `localhost`, `127.0.0.1`, or `[::1]`. A name such as `anything.localhost` is not loopback.

`localhost` and `127.0.0.1` are different strings. Both are legal. A client that registers one and later sends the other fails the match. Kiro documents that they are not interchangeable. Claude Code v2.1.229 sent `http://127.0.0.1:PORT/callback` and v2.1.231 restored `http://localhost:PORT/callback`; servers that exact-match must accept the form the client actually registers.

### Loopback warning on the consent page

DCR lets any client that can reach `/register` attach a loopback redirect. Cloudflare's workers-oauth-provider consent guidance says the page must show the redirect hostname and should warn on localhost. This library does both, on every `/connect` render, including HTTPS redirects such as Cursor's documented web callback `https://www.cursor.com/agents/mcp/oauth/callback`. A non-loopback host, including `*.localhost`, is shown in a warning that says the authorization code will be sent there. The user sees the host before they type the key. Client-supplied names are escaped.

### CSRF on the API-key form

The official simple-auth example has no CSRF token on its login form. This library requires one: a cookie scoped to the server origin, `SameSite=Lax`, `HttpOnly`, `Secure` when the scheme is `https`, and a matching hidden field. `POST /connect` without a match returns 400 and does not call `validate_key`.

The stdio and proxy launcher binds `127.0.0.1` and opens `/connect?txn=...`. That `txn` is a session capability, not an API key. `GET /connect` without it does not render the form and does not set the CSRF cookie. The handler accepts only `Host: 127.0.0.1:<port>` or `Host: localhost:<port>`.

`/manage` uses the same cookie and the same response headers. Its transaction id is single-use, expires after 10 minutes, and is bound to an active access token. The URL does not contain the API key or the bearer token. A rejected `validate_key` leaves the stored grant unchanged. Step 2 HTML does not include the key.

Clients should send and check OAuth `state`. The library stores `state` with the transaction and returns it unchanged on the redirect. It does not invent `state` when the client omitted it.

### HTTPS off localhost

All authorization-server endpoints must be served over HTTPS. All redirect URIs must be loopback or HTTPS. The provider refuses to start when `base_url` breaks that rule. Claude Code's v2 MCP runtime refuses to send OAuth credentials to a token endpoint that is not HTTPS or loopback (`localhost`, `*.localhost`, `127.0.0.1`, `::1`). A LAN IP with `http` will fail those clients even if an operator bypassed the startup check.

### The API key stays out of logs, URLs, and claims

- The form field is `type=password` and is submitted as a POST body.
- A query-string `api_key` is rejected.
- MCP access tokens must not be placed in the query string. The library does not add them there. `txn` in `/connect?txn=` identifies the pending authorization, not the key.
- The key is not written to `AccessToken.claims`, not returned by `get_api_key()`'s errors, and not included in upstream error text rendered back into the form.
- Log formatters redact form bodies and `Authorization`.

### Key validation and rate limiting

`validate_key` runs before a code is issued, so a typo does not become a stored credential. Failures are generic. The default limiter is 5 failed validations per client IP per 10 minutes. Without it, the form is an oracle for guessed keys. `/register` and `/authorize` are rate-limited per IP as well. The limiter keys on `request.client.host` and ignores `X-Forwarded-For` unless `trusted_proxies` names the immediate peer. A SQLite store shares those counters across workers. Dynamic Client Registration is capped and unused clients expire, so `/register` cannot grow the store without bound.

`/connect?txn=` and `/manage?txn=` ids are capability URLs. SQLite stores SHA-256 of those ids as the row key, the same way authorization codes are stored. A database file, backup, or WAL snapshot therefore does not contain the live capability as a primary key.

### No upstream token passthrough

An MCP server must not forward the token it received from the MCP client to an upstream API. That token is the MCP access token. The upstream call uses the API key from `get_api_key()`. The two values stay in separate variables. A review of a tool that sets `Authorization: Bearer <get_access_token()>` against the upstream API should fail.

Sending the API key upstream is the point of the tool. It is not token passthrough.

### Refresh, reuse, and revocation

Public clients get rotated refresh tokens, with a 30 second grace period on the previous token so a lost response can be retried. Details and the Kiro `"reuse"` escape hatch are in [Token storage](02-token-storage.md).

Authorization codes are single-use. A replay returns `invalid_grant`.

### Frame and cache headers

`/connect` responses set `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: frame-ancestors 'none'`.

## Threats

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| API key committed in `mcp.json` | Clients configure only a URL. The key is collected in the browser. | A tool that returns the key, or a log line that prints it, puts it back in a transcript. |
| Malicious DCR client on loopback | Exact redirect match, redirect host shown, loopback warning, user must submit the key. | A user who ignores the warning and submits the key authorizes that redirect. |
| CSRF that submits a key into the attacker's pending transaction | CSRF cookie and form token. `txn` alone is not sufficient. | A bug that skips the check. Tests cover a cross-origin POST. |
| Stolen client token file | Option A: revoke the grant. Option B: the file is enough to use the key until expiry, because the server decrypts it. | Client storage is often undocumented. Kiro's only encryption statement covers the OAuth client secret and says that file is not encrypted. Treat every client token file as a secret protected by filesystem permissions unless that client's docs say more. |
| Stolen wrapping key | Option B reveals every wrapped key. Option A reveals the store only if the data key is the same key and the store is not envelope-encrypted under KMS. | Operator compromise is out of scope for the protocol. Hosted servers use Option A and keep the wrapping key in the environment or in KMS. Option B is localhost-only. |
| Server logs and crash dumps | Redaction requirements above. | A dependency that logs request bodies can bypass the app logger. Phase 1 tests grep the library's own log records. |
| Open redirect | Redirect target comes from the registered URI, not from a free query parameter on `/connect`. | A registration bug that stores an unvalidated URI. |
| Phishing page that imitates `/connect` | The form is on the server's origin. Document the URL the user should see. | Users can still be sent to a different host. The IDE should open the authorization URL itself. |
| Another local process opens the stdio or proxy `/connect` page | The launcher URL carries an unguessable `txn`. The form and CSRF cookie are withheld until that capability is presented. | A process that can read the launcher URL or the browser can still open the page. |
| DNS rebinding against the loopback launcher | `Host` must be `127.0.0.1:<port>` or `localhost:<port>`. | Browser DNS-rebinding defenses still vary. |
| Replay of an authorization code | Single-use take. | Clocks skewed past the TTL. TTL is 60 seconds. |
| Kiro (or another client) losing PKCE `code_verifier` | Server still requires `S256`. It does not fall back to plain PKCE. | The user signs in again. See issue #9150. |
| Refresh rotation not persisted by the client | Default stays spec-compliant (rotate). `"reuse"` is opt-in. | Opt-in reuse means a stolen refresh token works until the refresh TTL. |

## Explicit non-goals

- Replacing upstream OAuth. A scoped token from the upstream authorization server is a smaller blast radius than an API key wrapped for MCP.
- Encrypting the client's token database. That is the client's job. This spec does not claim any IDE encrypts MCP access tokens unless that IDE's own docs say so. As of 2026-12-18, Claude Desktop's managed-MCP page says tokens are stored encrypted with OS secure storage. VS Code's 1.123 notes say the OAuth **client secret** is stored in OS-backed secret storage. Kiro's docs say the OAuth **client secret** in `~/.kiro/secrets.json` is not encrypted, and they do not document access-token storage. Cursor, Claude Code (for access tokens), and Windsurf do not document the access-token file in the pages reviewed. See [Client compatibility](../client-compatibility.md).
- Speaking MCP OAuth on a stdio pipe. HTTP servers use the in-process authorization server. A stdio server can be wrapped with `fastmcp-apikey-oauth stdio`, which stores the key in the OS keychain and passes it only in the child environment. A remote HTTP server that accepts only a static API-key header can be reached through `fastmcp-apikey-oauth proxy`, which stores the key in the OS keychain and sends it only as the configured request header. Neither launcher is an OAuth authorization server.
- Putting a proxy API key in the remote URL, in `mcp.json`, or in logs. Non-loopback proxy URLs must use HTTPS. Redirects are not followed, so the header is not forwarded to another host.
- Storing the HTTP Fernet wrapping key in a plaintext file when the OS keyring is unavailable. Construction fails closed unless the operator passes `fernet_keys`. Remote hosts should pass `fernet_keys` from the environment or from KMS.
- Hiding the key from the server operator. The server has to possess the key to call the upstream API.
