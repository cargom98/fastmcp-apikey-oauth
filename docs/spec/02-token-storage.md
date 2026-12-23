# Token storage and credential handling

Status: initial specification (2026-12-18).

The MCP client stores an OAuth access token and, when this server issues one, a refresh token. The upstream API key is not a field in `mcp.json`. It lives in one of two places:

| | Option A. Opaque token, encrypted server-side store | Option B. Stateless token wrapping the API key |
| --- | --- | --- |
| Where the API key lives | On the server, encrypted at rest | Inside the token. The client stores the token. The server holds the wrapping key. |
| Server state | Required. Shared across processes if more than one serves traffic. | None for access and refresh tokens. Authorization codes and the `/connect` transaction still need short-lived state. An optional denylist brings state back. |
| Revoking one client | Delete the record, or `/revoke`. | Only by a `jti` denylist, or by rotating the wrapping key, which invalidates every token. |
| Rotating the wrapping key | Re-encrypt rows, or use envelope encryption / KMS. | `MultiFernet`: new key encrypts, old keys decrypt until every token issued under them has expired. Dropping the old key invalidates those tokens immediately. |
| If the client token file leaks | The attacker holds a revocable MCP token. The upstream key stays on the server. | The attacker holds a token this server will decrypt into the API key until expiry or key rotation. |
| Fit | Hosted or multi-user servers. Anywhere you need audit and revocation. | One user, one localhost process. |

Precedent, not code to copy blindly:

- FastMCP `OAuthProxy` is Option A. Upstream tokens are encrypted at rest. The default disk store uses a key derived from the JWT signing key. Custom stores are wrapped in `FernetEncryptionWrapper`. The client's JWT carries a `jti` that points at the stored token. The docs state that without encryption, upstream tokens sit in plaintext. Source: <https://gofastmcp.com/servers/auth/oauth-proxy>.
- Cloudflare `workers-oauth-provider` stores tokens and codes as hashes. `props` are encrypted with AES-GCM using key material wrapped by the token secret, so KV alone cannot decrypt them. Grants stay listable and revocable by user id. Source: <https://github.com/cloudflare/workers-oauth-provider/blob/main/docs/authorization-server.md>.
- MCP-Key2OAuth wraps the API key into the OAuth token (Option B) for an upstream MCP server that already takes a bearer key. Source: <https://github.com/t0saki/MCP-Key2OAuth>.

Phase 1 ships Option B plus the `TokenStore` interface, with a memory backend for codes and transactions. Phase 2 ships SQLite and Redis backends that satisfy Option A. Option B is localhost-only. Hosted deployments use Option A.

The Option B wrapping key is a Fernet key. When `fernet_keys` is omitted, the provider stores that key in the OS keyring under service `fastmcp-apikey-oauth` and username `fernet:{base_url}` (or `fernet:{keyring_id}`). A missing keyring backend fails closed. Operators may still pass `fernet_keys` for rotation, headless hosts, or KMS. The wrapping key is not written to a plaintext file and is not logged.

## What is encrypted

Fernet (cryptography library): a message encrypted with it cannot be read or altered without the key. The key is 32 bytes, url-safe base64. Source: <https://cryptography.io/en/latest/fernet/>.

`MultiFernet` implements key rotation: the first key encrypts, all keys try to decrypt.

Option B payload, inside the Fernet token (JSON, then encrypt):

```json
{
  "v": 1,
  "kind": "access",
  "api_key": "<upstream key>",
  "client_id": "<id>",
  "resource": "http://127.0.0.1:8000/mcp",
  "scope": "openid email profile offline_access",
  "iat": 0,
  "exp": 0,
  "jti": "<128-bit id>"
}
```

`kind` is `access` or `refresh`. On decrypt the server rejects a token whose `resource` is not this server's resource, whose `exp` is in the past, whose `kind` does not match the grant, or whose `v` is not 1. Fernet's own timestamp is not a substitute for the `resource` check.

The token string is the ciphertext. It must not be logged. It must not be placed in a URL.

Option A record, as stored:

```text
token_hash     SHA-256 of the opaque token (the raw token is not stored)
client_id
resource
scope
expires_at
secret         Fernet ciphertext of the API key, produced by the core
                before the backend write
jti
```

The opaque token the client holds is `secrets.token_urlsafe(32)`. It contains no key material. Lookup hashes the presented token and compares in constant time. A custom backend that stores the raw token or the raw API key violates this spec.

## `TokenStore` contract

Custom stores implement this protocol. The core never passes a plaintext API key into it.

```python
class TokenStore(Protocol):
    async def put_transaction(self, txn: PendingAuthorization) -> None: ...
    async def get_transaction(self, txn_id: str) -> PendingAuthorization | None: ...
    async def update_transaction(self, txn: PendingAuthorization) -> None: ...
    async def pop_transaction(self, txn_id: str) -> PendingAuthorization | None: ...

    async def put_authorization_code(self, record: AuthorizationCodeRecord) -> None: ...
    async def peek_authorization_code(self, code: str) -> AuthorizationCodeRecord | None: ...
    async def take_authorization_code(self, code: str) -> AuthorizationCodeRecord | None: ...

    async def put_refresh_token(self, record: RefreshTokenRecord) -> None: ...
    async def peek_refresh_token(self, token_hash: bytes) -> RefreshTokenRecord | None: ...
    async def take_refresh_token(self, token_hash: bytes) -> RefreshTokenRecord | None: ...

    async def put_access_token(self, record: AccessTokenRecord) -> None: ...
    async def get_access_token(self, token_hash: bytes) -> AccessTokenRecord | None: ...

    async def revoke(self, token_hash: bytes) -> None: ...
    async def deny_jti(self, jti: str, expires_at: datetime) -> None: ...
    async def jti_denied(self, jti: str) -> bool: ...
```

Rules for every implementation:

- `take_*` is compare-and-delete. Two concurrent exchanges of the same code or the same refresh token yield one success. A second take returns `None`.
- `peek_*` does not consume. The official SDK loads a code before it exchanges it.
- Records past `expires_at` behave as missing.
- `get_transaction` does not consume. The consent page is a GET and then a POST, so rendering must leave the transaction in place. `update_transaction` stores the CSRF token issued on that GET.
- `put_transaction` / `pop_transaction` are single-use. The pop that loses the race returns `None`. `pop_transaction` runs after the API key is accepted.
- The backend must not log values, keys, or hashes at info level. Hashes are still secrets for log retention purposes.
- Option B's access and refresh methods may be no-ops that return `None`. `resolve_bearer` decrypts the token itself and then checks `jti_denied`. Codes and transactions still use the store.
- `deny_jti` is required for Option B revocation. `MemoryStore` implements it in process memory, which does not survive a restart. Document that as "revocation lasts until restart" for the default Fernet deployment. `SqliteTokenStore` persists the denylist until the denied token's expiry.

`MemoryStore` is single-process and loses codes on restart. A restart during sign-in forces a new browser flow. That is acceptable for Phase 1 localhost. It is not acceptable for more than one worker.

`SqliteTokenStore` implements the full protocol for a single host. Pass it as `token_store` to select Option A and keep grants, refresh tokens, the `jti` denylist, and dynamically registered clients across a restart. `MemoryStore` remains the default. SQLite uses WAL and a single writer. Every row payload is Fernet ciphertext under the same `fernet_keys` as the provider. Lookup ids are hashes of codes, tokens, and `/connect` plus `/manage` capability transaction ids. The wrapping key is not written next to the database. The database directory is mode `0700`, the database file is mode `0600`, and WAL plus SHM files are chmod `0600` on every write. Rate-limit counters for a SQLite deployment are stored in the same database. Redis is not shipped yet. Operators may put the database on an encrypted volume; application-level encryption is still required so a database dump is not the API key.

A KMS envelope is a conforming `SecretBox` behind the core: the store still receives ciphertext. The interface does not grow a KMS-specific method in Phase 2. Operators who need KMS implement `SecretBox.encrypt` / `decrypt` and pass it to the core. `FernetSecretBox` and `MultiFernetSecretBox` ship with the library.

## Expiration

| Object | Default TTL | Bound to |
| --- | --- | --- |
| Pending `/connect` transaction | 10 minutes | client, redirect URI, PKCE, resource, scopes |
| Authorization code | 60 seconds (max 300) | the same, plus the API-key ciphertext or the store record |
| Access token | 1 hour | client id, resource, scopes |
| Refresh token | 30 days | the same |

The authorization server should issue short-lived access tokens. One hour is the default, not a floor. Operators may set a shorter `access_token_ttl`.

Expired rows may be deleted lazily on read. SQLite also deletes expired rows on a timer, and unused Dynamic Client Registration rows expire after `registration_limit.unused_ttl` (default 30 days). Redis uses key TTL plus an explicit check of `expires_at` inside the payload so a missed TTL cannot resurrect a secret.

## Refresh token rotation

MCP authorization: the authorization server must rotate refresh tokens for public clients. Clients in this design register as public clients (`token_endpoint_auth_method=none`).

On `exchange_refresh`:

1. `take_refresh_token` the presented hash.
2. If that returns a record, issue a new access token and a new refresh token. Persist the new refresh token. Keep the consumed record acceptable for `refresh_reuse_grace` (default 30 seconds) so a client that retries the same refresh during a lost response still succeeds once. Claude Desktop's managed-MCP documentation says authorization servers that rotate refresh tokens should keep accepting the previous token for at least 30 seconds. A second distinct rotation inside the grace window is not allowed: the grace path returns the same new pair that the first exchange issued, stored alongside the consumed hash. It does not mint a third token.
3. If the hash is unknown, the exchange fails with `invalid_grant`. Do not issue a replacement pair for a token that was never active. That stops a stolen already-rotated token from minting a new one after the grace window.

`refresh_token_rotation="reuse"` skips step 2's replacement and returns the same refresh token. It exists because Kiro issue #11850 (open, CLI 2.28.0, Linux) refreshed rotated tokens in memory and did not save them, so the next process start had to sign in again. A maintainer called that a spec-compliance gap. `"reuse"` violates the public-client rotation requirement. It is opt-in, logged once at startup at warning level without any token material, and covered in [Client compatibility](../client-compatibility.md). The default remains `"rotate"`.

Clients must not assume a refresh token exists. This server does issue one. It does not advertise `offline_access` in protected-resource metadata. See [Architecture](../architecture.md).

## Revocation

Phase 2 turns on the official SDK's `/revoke` route (`RevocationOptions(enabled=True)`), which is off by default in `mcp` 2.3.0.

- Option A: `revoke` deletes the access-token row and every refresh-token row for that grant.
- Option B: `revoke` calls `deny_jti` until `exp` for both the access token and the refresh token. Restart of a memory denylist forgets the denial. Document that next to the Phase 1 default.
- Revocation is best-effort on the client side. Kiro's `/mcp logout` removes stored credentials. Claude Code's `claude mcp logout` is the documented way to ask the authorization server to revoke before `claude mcp remove`, which deletes the client's copy and does not itself call the server's revocation endpoint.

Changing the upstream API key means the user signs in again. Option A replaces the ciphertext in a new grant; old grants are revoked. Option B cannot update a key inside tokens already issued. The user repeats the browser flow, and the old tokens remain valid until they expire unless the operator rotates the Fernet key or the denylist is in use.

## Logging

The core's logger redacts any string that matches a configured Fernet token prefix or that is passed through `validate_key`. Adapters must not log `Authorization`, form bodies, or `AccessToken.token`. A custom store that logs `secret` or the lookup hash is out of compliance.
