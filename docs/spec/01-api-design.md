# API design

Status: initial specification (2026-12-18). Normative for the first implementation. Names here are the public API. They are not imported from a published package yet.

Pinned hosts:

| Host | Version this spec targets | Auth hook |
| --- | --- | --- |
| Official `mcp` | 2.3.0 (`MCPServer`) and 1.x (`FastMCP`) | `OAuthAuthorizationServerProvider` plus `@mcp.custom_route` |
| Standalone `fastmcp` | 4.2.10 | Subclass of `fastmcp.server.auth.OAuthProvider` |

## Package layout

Distribution name: `fastmcp-apikey-oauth`. Import package: `fastmcp_apikey_oauth`.

```text
fastmcp_apikey_oauth/
  __init__.py          # get_api_key, ApiKeyOAuthError, config types
  config.py            # ApiKeyOAuthConfig, FormOptions
  core.py              # transactions, codes, issue, resolve, CSRF
  form.py              # HTML for GET/POST /connect
  store.py             # TokenStore protocol and Phase 1 stores
  mcp.py               # official SDK adapter
  fastmcp.py           # standalone FastMCP adapter
```

The core does not import FastMCP or `mcp`. Each adapter is an optional extra so a server can depend on one host SDK.

```text
[project.optional-dependencies]
mcp = ["mcp>=2.3,<3"]
fastmcp = ["fastmcp>=4.2,<5"]
```

A 1.x `mcp` extra (`mcp>=1.27,<2`) is allowed for the `FastMCP` adapter. The same adapter module serves both, because the constructor keywords `auth`, `token_verifier`, and `auth_server_provider` carry from 1.x to 2.x ([migration guide](https://py.sdk.modelcontextprotocol.io/migration/)).

## Shared core

`core.py` owns every security-sensitive transition. Adapters translate host SDK calls into these operations and do not duplicate them.

| Operation | Does |
| --- | --- |
| `begin_authorization` | Persist the pending request under a random `txn` (256 bits). Return the `/connect?txn=` URL. TTL default 10 minutes. |
| `render_connect` | Load `txn`, issue a CSRF token, return HTML. |
| `submit_key` | Check CSRF and `txn`. Call `validate_key`. On success, create a single-use code. Return the redirect URL including `code`, `state` if present, and `iss`. |
| `exchange_code` | Require the PKCE `code_verifier` and the token request `redirect_uri`. Reject a missing, empty, or mismatched verifier or redirect URI with `invalid_grant`, then take the code once. When the token request includes `resource`, reject a mismatch with `invalid_grant`. Issue access and refresh tokens. S256 remains the only accepted method. |
| `exchange_refresh` | Rotate, honoring the grace window in [Token storage](02-token-storage.md). |
| `resolve_bearer` | Map a bearer token to an in-memory `ResolvedCredential` (API key, client id, resource, expiry, scopes). Return none if invalid. |
| `revoke` | Option A deletes the record. Option B records a `jti` denylist entry until `exp`, once a denylist exists (Phase 2). |

Authorization codes use `secrets.token_urlsafe(32)` (256 bits). The MCP SDK requires at least 160 bits and at least 128. Codes expire in 60 seconds by default. The maximum allowed by this library is 300 seconds. The SDK example uses 300 seconds and an in-memory dict; those are not the defaults here.

Pending-request fields: `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`, `resource`, `scopes`, `created_at`. `code_challenge_method` other than `S256` is rejected even if the host SDK would also reject it.

## `ApiKeyOAuthProvider` configuration

Both adapters take the same keyword arguments, implemented as `ApiKeyOAuthConfig` and stored on the provider.

```python
class ApiKeyOAuthProvider:
    def __init__(
        self,
        *,
        base_url: str,
        validate_key: ValidateKey,
        token_store: TokenStore | None = None,
        fernet_keys: Sequence[str] | None = None,
        keyring_id: str | None = None,
        resource_url: str | None = None,
        access_token_ttl: timedelta = timedelta(hours=1),
        refresh_token_ttl: timedelta = timedelta(days=30),
        auth_code_ttl: timedelta = timedelta(seconds=60),
        refresh_token_rotation: Literal["rotate", "reuse"] = "rotate",
        refresh_reuse_grace: timedelta = timedelta(seconds=30),
        accepted_scopes: frozenset[str] | None = None,
        form: FormOptions | None = None,
        rate_limit: RateLimit | None = None,
        allowed_redirects: Sequence[str] | None = None,
        allow_open_registration: bool = False,
        trusted_proxies: Sequence[str] | None = None,
        registration_limit: RegistrationLimit | None = None,
    ) -> None: ...
```

### `base_url`

Public origin of this process, scheme plus host plus port, no path, no trailing slash, unless the operator intentionally chooses a trailing slash and then uses that exact string in `AuthSettings.issuer_url` as well.

The library refuses to start when the scheme is not `https` and the host is not `localhost`, `127.0.0.1`, or `[::1]`. That matches the SDK's issuer rule and the MCP rule that authorization-server endpoints are HTTPS.

This string is the OAuth `issuer`. It is copied into metadata and into `iss` without normalization.

### `validate_key`

```python
ValidateKey = Callable[[str], Awaitable[None] | None]
```

Called once per successful form POST, before a code is issued. Return `None` to accept. Raise `InvalidApiKey` (or `ValueError`) to reject. A sync function is awaited via `asyncio.to_thread`. Timeouts and transport errors are failures. The function must not log its argument.

The library rate-limits calls so the form is not an oracle for testing stolen keys. Default: 5 failures per client IP per 10 minutes, then HTTP 429 with `Retry-After`. `/register` defaults to 30 requests per IP per 10 minutes, and `/authorize` defaults to 60. The client IP is `request.client.host`. `X-Forwarded-For` is ignored unless `trusted_proxies` lists the immediate peer; the default is no trusted proxies. With `MemoryStore` the counter is in process. With `SqliteTokenStore` the counter is stored in that database so workers on one host share it.

### Token store and Fernet keys

- `token_store` set: Option A. The store persists opaque tokens. The core encrypts the API key before the store sees it. See [Token storage](02-token-storage.md). `SqliteTokenStore` keeps those records, revocations, and registered clients across a restart.
- `token_store` omitted: Option B. Access and refresh tokens are Fernet tokens. A `MemoryStore` still holds single-use codes and pending transactions for the life of the process. That remains the default.
- `fernet_keys` omitted (`None`): load the Fernet wrapping key from the OS keyring, or generate one on first run and save it there so tokens survive a restart. The keyring username is `fernet:{base_url}`, or `fernet:{keyring_id}` when `keyring_id` is set. That prefix keeps the entry apart from stdio API-key usernames `{service}:{env_var}`.
- `fernet_keys` set: explicit override for remote or headless hosts, KMS-managed keys, and `MultiFernet` rotation. The keyring is not read.
- `fernet_keys=[]` or any empty sequence: `ValueError`. An empty explicit argument does not fall back to the keyring.
- If the OS keyring backend is unavailable and `fernet_keys` is omitted, construction fails closed. There is no plaintext wrapping-key file and no silent in-memory plaintext store of API keys.
- Localhost default for the README examples: Option B with the OS keyring wrapping key. Option B is localhost-only. Hosted servers use Option A (`SqliteTokenStore`) and explicit `fernet_keys` from the environment or from KMS, not a machine keyring.

`fernet_keys` is ordered like `MultiFernet`: the first key encrypts, every key decrypts. Non-loopback `base_url` deployments pass explicit `fernet_keys`. They may use the keyring default only when a backend is actually available; remote hosts should pass `fernet_keys` from the environment or from KMS. The wrapping key is not written to a plaintext file.

### `resource_url`

Audience bound into every code and token. Default: `base_url + "/mcp"`. Must equal the URL configured in the client. The official SDK resource check compares `AccessToken.resource` to `resource_server_url`.

### `trusted_proxies` and `registration_limit`

`trusted_proxies` defaults to unset. Forwarded client addresses are not trusted. Pass the reverse-proxy addresses or CIDR networks only when that proxy is the immediate peer.

`registration_limit` defaults to `RegistrationLimit(max_clients=256, unused_ttl=timedelta(days=30))`.

### Form customization

```python
@dataclass(frozen=True)
class FormOptions:
    title: str = "Connect an API key"
    instructions: str = "The key is stored by this server's token layer. It is not written into your MCP config."
    key_label: str = "API key"
    submit_label: str = "Connect"
```

All four values are text. The renderer HTML-escapes them. There is no raw-HTML slot. The page always adds the client display name (escaped), the redirect host, and the loopback warning when the host is exactly `localhost`, `127.0.0.1`, or `[::1]`. A `*.localhost` host gets the remote-host warning.

### Client-compatibility defaults

These defaults exist so a URL-only config works for the clients in [Client compatibility](../client-compatibility.md). They are not a Kiro-only mode.

| Default | Value | Why |
| --- | --- | --- |
| DCR | Enabled via `ClientRegistrationOptions(enabled=True)` on the official SDK, and the equivalent registration switch on FastMCP's `OAuthProvider` | `mcp` 2.3.0 does not advertise `client_id_metadata_document_supported`. Kiro uses DCR when a registration endpoint exists. Cursor, Claude Code, Claude Desktop, and VS Code all document a DCR path. |
| `accepted_scopes` | `openid`, `email`, `profile`, `offline_access` | Kiro requests this set when `oauthScopes` is unset. Other clients may send `offline_access` when they want a refresh token. Unknown scopes still fail with `invalid_scope`. |
| PRM `required_scopes` | Empty | The resource does not authorize by OAuth scope. The API key is the upstream credential. |
| `offline_access` in PRM or AS `scopes_supported` | Absent | MCP authorization says servers should not put `offline_access` in protected-resource scopes. Leaving it out of AS metadata avoids clients that copy `scopes_supported` into the request. |
| Refresh tokens | Issued | Cursor, Kiro, Claude Code, and Claude Desktop all re-prompt or show reconnect when an access token expires with no refresh token. |
| `refresh_token_rotation` | `"rotate"` | Public clients must have rotated refresh tokens (MCP authorization). `"reuse"` is an explicit escape hatch for Kiro issue #11850. It is off by default. |
| `refresh_reuse_grace` | 30 seconds | Claude Desktop's managed-MCP docs tell authorization servers that rotate refresh tokens to keep accepting the previous token for at least 30 seconds. |
| `access_token_ttl` | 1 hour | Short-lived, matching the official simple-auth example's 3600 seconds. |
| Redirect policy | Exact match against the registered list. Loopback HTTP or HTTPS only. `allowed_redirects` of hostnames or exact URIs. | MCP rule. Cursor's documented web callback `https://www.cursor.com/agents/mcp/oauth/callback` is an HTTPS redirect a DCR client may register. The form shows that host. A non-loopback `base_url` requires `allowed_redirects`, unless `allow_open_registration=True`. Loopback issuers keep the local default: when `allowed_redirects` is omitted, any structurally valid redirect may register. Loopback redirects stay allowed even when the list is set. Loopback is exactly `localhost`, `127.0.0.1`, or `[::1]`. `*.localhost` is not loopback. |
| Dynamic Client Registration | Cap 256 stored clients. Unused registrations expire after 30 days. `/register` is rate-limited per IP. | Stops unbounded growth of attacker-controlled redirect metadata. Local loopback use that registers a handful of desktop clients stays under the defaults. |

`client_registration_options()` on the official-SDK adapter returns `ClientRegistrationOptions(enabled=True, valid_scopes=sorted(accepted_scopes))`. Setting `valid_scopes` is required once the operator enables that field: the SDK rejects registration of a scope outside the list. The default list is the four scopes above, plus any extra scopes the operator passed.

`identity_assertion_enabled` stays false. This server does not implement `exchange_identity_assertion`. Enterprise cross-app access (VS Code's ID-JAG preview) is out of scope.

## `get_api_key()`

```python
def get_api_key() -> str: ...
```

Returns the upstream API key for the current authenticated HTTP request. Raises `ApiKeyOAuthError` when called outside one (stdio, in-memory test client, or a request the verifier rejected).

Resolution path:

1. The adapter's `TokenVerifier.verify_token` receives the raw bearer string. That is the official SDK hook (`mcp.server.auth.provider.TokenVerifier`). The FastMCP adapter uses the verified token object `OAuthProvider` already attached to the request. Phase 1 implementation binds to that public FastMCP 4.2.x object and does not re-parse `Authorization` if the framework exposes the token it just verified.
2. `resolve_bearer` either decrypts a Fernet token or loads an opaque record and decrypts the stored secret.
3. The API key is stored in a context variable for the request. It is not copied into `AccessToken.claims`, tool results, logs, or introspection responses.

`AccessToken` returned to the SDK contains the MCP bearer in the `token` field (the SDK's field), `client_id`, `scopes`, `resource`, and `expires_at`. On Option B that bearer unwraps to the API key. Operators must not enable debug logging of `Authorization` or of `AccessToken.token`. Option A is the hosted choice because a leaked bearer is then a revocable handle, not the upstream key.

Tool authors call `get_api_key()`, pass the result to the upstream HTTP client, and return only the upstream response. The helper does not redact tool return values. Returning the key from a tool publishes it to the model transcript.

`current_api_key()` is the same value. `current_tool_permissions()` returns the Read/Write policy saved at `/connect`, or `None` when the token was issued by the one-step form.

## Tool permissions

Optional on HTTP. Required for the stdio wrapper's first-run page.

`attach_tool_permissions(server, provider)` (or a `list_tools` callable on `ApiKeyOAuthProvider`) turns `/connect` into two steps. Step 1 validates the API key and lists tools. The key stays in the pending transaction, encrypted, until Step 2. Step 2 is not allowed to put the key in HTML, a cookie, or the URL. Read tools start checked. Write tools start unchecked. Classification uses `readOnlyHint` and `destructiveHint` when those booleans are set, then a name heuristic. Unknown names are Write. The saved policy is copied onto the authorization code, the access token, and the refresh token, including across refresh rotation. A tool name that was not known at save time is denied.

Without a tool source, HTTP `/connect` stays one POST and the token carries no policy, so enforcement allows every tool.

The stdio wrapper probes the child with `initialize` and `tools/list`, shows the same page, and stores the policy in the OS keychain next to the API key. `--probe-timeout` (default 30 seconds) is the probe deadline. When a key is missing, the wrapper answers the client's `initialize` immediately and lists a temporary `connect_api_key` tool until Save, then hot-swaps to the real child and emits `notifications/tools/list_changed`. While the client stdin pipe is open, `--timeout` does not close `/connect`. A failed child start after Save returns to that setup tool so Save can be retried. At runtime it proxies stdio JSON-RPC: `tools/list` is filtered, the wrapper appends `update_api_key_and_permissions`, and a disallowed `tools/call` is answered with an error and not forwarded. That update tool stays callable when the saved policy would hide other tools. Calling it returns the loopback `/connect?txn=...` URL. Save restarts the child with the new environment and emits `notifications/tools/list_changed`. A stored key is not deleted when it fails or expires. A clear authentication failure on `tools/call` is returned with an instruction to call the update tool. If a child tool already uses the update-tool name, the wrapper lists `fastmcp_update_api_key_and_permissions` and leaves the child tool in place. A key stored before a policy existed still allows every child tool until `--reset`. `key delete` removes the policy entry.

`key update` opens the same loopback page for keys that are already stored, then exits. It is an admin command. A blank field keeps the stored key. `--permissions-only` skips the key form. `stdio --reset` pre-checks a saved policy when one exists. `key status` and `key delete` accept repeated `--env-var`. `key status` prints allowed tool names and never prints a key.

HTTP servers that call `attach_tool_permissions` also mount `/manage` and register `update_api_key_and_permissions` unless `register_manage_tool=False`. The tool returns `create_manage_url()` / `create_current_manage_url()`: a single-use `/manage?txn=` URL for the active access token. The transaction lives for the same 10 minute TTL as `/connect`, carries its own CSRF token, and is consumed on Save. A new key is passed to `validate_key` before the grant changes. Save replaces the Fernet ciphertext and the saved policy on the active access token and its refresh token. The built-in tool stays listable and callable when the saved policy would deny it. Option B applies that replacement for the life of the process. Option A stores it in `TokenStore`.

## Official `mcp` adapter

`fastmcp_apikey_oauth.mcp.ApiKeyOAuthProvider` implements `OAuthAuthorizationServerProvider`. Methods the SDK defines (`src/mcp/server/auth/provider.py`):

| Method | Library behavior |
| --- | --- |
| `get_client` / `register_client` | DCR. Persist `redirect_uris` exactly. Reject any redirect that is not loopback HTTP or HTTPS. Public clients (`token_endpoint_auth_method="none"`) get no secret. |
| `authorize` | `begin_authorization`. Return the `/connect` URL. |
| `load_authorization_code` | Fetch without consuming, so the SDK can read the PKCE challenge. |
| `exchange_authorization_code` | Pass the token request's `code_verifier`, `redirect_uri`, and `resource` into the core, then consume the code and issue tokens. `mcp` 2.x, `mcp` 1.x, and FastMCP 4.x verify PKCE in `TokenHandler` and do not pass those fields into this method, so the adapter reads them from that handler frame only. |
| `load_refresh_token` / `exchange_refresh_token` | Honor rotation and the grace window. |
| `load_access_token` | `resolve_bearer` for the SDK's resource-server check. |
| `revoke_token` | Core `revoke`. |
| `exchange_identity_assertion` | Leave the SDK default, which rejects the grant. |

`token_verifier()` returns a `TokenVerifier` whose `verify_token` calls `resolve_bearer` and, on success, sets the context variable used by `get_api_key()`. Do not pass it together with `auth_server_provider`: `mcp` 2.3.0 and 1.30 raise `ValueError` if both are set. The embedded server passes only `auth_server_provider`. The SDK's `ProviderTokenVerifier` calls `load_access_token`, which sets the same context variable.

`mount_key_form(mcp, provider)` registers:

```python
@mcp.custom_route("/connect", methods=["GET"])
@mcp.custom_route("/connect", methods=["POST"])
```

Those routes are unauthenticated by the SDK's contract for `custom_route`. CSRF is what stops a cross-site post. The transaction id in the query string is a capability URL for the pending OAuth request; it is not the API key. `txn` values are single-use and expire with the pending request.

Wiring, 2.x:

```python
from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions
```

Wiring, 1.x:

```python
from mcp.server.fastmcp import FastMCP
```

`issuer_url` and `base_url` must be the same string. `resource_server_url` must equal `resource_url`.

## Standalone FastMCP adapter

`fastmcp_apikey_oauth.fastmcp.ApiKeyOAuthProvider` subclasses `fastmcp.server.auth.OAuthProvider` and is passed as `FastMCP(..., auth=provider)` with `base_url` forwarded to the base class, as the [FastMCP auth overview](https://gofastmcp.com/docs/servers/auth/authentication) shows.

The subclass implements the client-registration, authorization-code, and token-storage methods `OAuthProvider` requires, each delegating to the shared core. Method names follow the FastMCP 4.2.x guide if they differ from `OAuthAuthorizationServerProvider`. The core's operation list above is the behavior either way.

`get_api_key()` is the same function. The FastMCP adapter sets the same context variable when it accepts a bearer token.

FastMCP's `OAuthProxy` (encrypted upstream OAuth tokens, client JWT `jti` pointing at the stored token) is the model for Option A storage, not the base class. This server is not proxying an upstream OAuth grant. See [Token storage](02-token-storage.md).

## Host SDK notes (verified against installed packages)

`mcp` 2.3.0 and `mcp` 1.30 both raise if a server is constructed with `auth_server_provider` and `token_verifier` at the same time. Pass only `auth_server_provider`. The SDK builds a `ProviderTokenVerifier` that calls `load_access_token`, and that method sets the context variable `get_api_key()` reads. `token_verifier()` is still available for a resource server that does not embed this authorization server.

`mcp` 2.3.0 `AuthSettings` keeps a path-less issuer's spelling (`url_preserve_empty_path`). `mcp` 1.30 does not, so `AnyHttpUrl` adds a trailing slash. `finalize_app()` rewrites the discovery documents to the exact `base_url` string on both versions. Standalone FastMCP 4.2.10 also wraps `base_url` in `AnyHttpUrl` (which adds the slash); its adapter rewrites the same documents inside `get_routes`.

`build_metadata` copies `ClientRegistrationOptions.valid_scopes` into authorization-server `scopes_supported`. `valid_scopes` includes `offline_access` so Dynamic Client Registration accepts Kiro's default set. The rewrite then removes `offline_access` from the advertised list. Protected-resource metadata never receives it (`required_scopes` stays unset). The same rewrite adds `none` to `token_endpoint_auth_methods_supported`, which `mcp` 2.3.0's builder omits even though public clients authenticate. `mcp` 1.x metadata has no `authorization_response_iss_parameter_supported` field; the redirect still carries `iss`.

`mcp` 2.3.0 `TokenHandler` checks PKCE and `redirect_uri` before it calls the provider. It does not pass the token request's `code_verifier`, `redirect_uri`, or `resource` into `exchange_authorization_code`. The adapter reads those fields from the token handler frame, matching module and function, and ignores unrelated frames. The core verifies S256 itself, requires the token `redirect_uri` to match the code, and checks `resource` when the token request includes it. This library requires `resource` on the authorization request, stores that audience on the code and the token, and rejects a bearer whose audience is not `resource_url`.

`mcp` 1.x `FastMCP.streamable_http_app()` takes no keyword arguments. Stateless JSON mode is `settings.stateless_http` and `settings.json_response`.

## Errors

| Condition | OAuth / HTTP result |
| --- | --- |
| Bad or expired `txn` | 400, generic "sign-in expired", no key echo |
| CSRF mismatch | 400, same generic body |
| `validate_key` rejects | 401 page, form re-rendered with a generic failure. The upstream error body is not shown. |
| Rate limit | 429 |
| PKCE, redirect, or `resource` mismatch | The host SDK's error (`invalid_grant` / `invalid_request`). The core also returns `invalid_grant` when `code_verifier` or `redirect_uri` is missing, empty, or does not match, and `invalid_grant` when a token-request `resource` does not match. The library does not weaken those checks. |
| Scope outside `accepted_scopes` | `invalid_scope` |
| Bearer does not resolve | `verify_token` returns `None`. The SDK responds 401. |

## Out of scope for this API

- stdio transport and environment-variable API keys
- CIMD advertisement (`client_id_metadata_document_supported`) until Phase 3
- Multiple upstream keys or header profiles until Phase 3
- Acting as a resource server for tokens this process did not issue
- Passing the MCP bearer token to the upstream API
