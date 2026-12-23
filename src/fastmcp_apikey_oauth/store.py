"""Token store contract and the in-memory backend.

The core never passes a plaintext API key into a store. ``secret`` is Fernet
ciphertext. ``take_*`` is compare-and-delete: one caller wins, the next gets
``None``. Records past ``expires_at`` behave as missing.

``get_transaction`` does not consume the pending sign-in. The consent page is
a GET followed by a POST, so rendering must leave the transaction in place.
``pop_transaction`` is the single-use take used after the key is accepted.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol


@dataclass
class PendingAuthorization:
    """A browser sign-in that has not yet produced an authorization code."""

    txn_id: str
    client_id: str
    client_name: str | None
    redirect_uri: str
    state: str | None
    code_challenge: str
    code_challenge_method: str
    resource: str
    scopes: list[str]
    created_at: datetime
    expires_at: datetime
    redirect_uri_provided_explicitly: bool = True
    csrf_token: str | None = None
    pending_secret: str | None = None
    discovered_tools: list[dict[str, str]] | None = None


@dataclass
class AuthorizationCodeRecord:
    """Single-use code. ``secret`` is the encrypted API key, not the key."""

    code: str
    client_id: str
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    scopes: list[str]
    code_challenge: str
    code_challenge_method: str
    resource: str
    expires_at: datetime
    secret: str
    tool_permissions: dict[str, Any] | None = None


@dataclass
class RefreshTokenRecord:
    """Opaque refresh token. Lookup is by SHA-256 of the token the client holds."""

    token_hash: bytes
    client_id: str
    resource: str
    scopes: list[str]
    expires_at: datetime
    secret: str
    jti: str
    grant_id: str
    tool_permissions: dict[str, Any] | None = None


@dataclass
class AccessTokenRecord:
    """Opaque access token. Same hashing rules as a refresh token."""

    token_hash: bytes
    client_id: str
    resource: str
    scopes: list[str]
    expires_at: datetime
    secret: str
    jti: str
    grant_id: str
    tool_permissions: dict[str, Any] | None = None


@dataclass
class PendingManage:
    """A short-lived, single-use page that updates one existing grant.

    ``current_secret`` and ``pending_secret`` are Fernet ciphertext. The API
    key and the bearer token are not stored on this record.
    """

    txn_id: str
    grant_id: str
    client_id: str
    created_at: datetime
    expires_at: datetime
    csrf_token: str | None = None
    current_secret: str = ""
    pending_secret: str | None = None
    discovered_tools: list[dict[str, str]] | None = None
    tool_permissions: dict[str, Any] | None = None
    update_keys: tuple[str, ...] = ()


@dataclass
class GrantCredentialUpdate:
    """Overlay for a Fernet-sealed token that the client already holds.

    ``secret`` is Fernet ciphertext. ``None`` leaves the key sealed in the
    token. Option A updates the grant records directly and does not need this.
    """

    secret: str | None
    tool_permissions: dict[str, Any] | None
    permissions_replaced: bool
    expires_at: datetime


class TokenStore(Protocol):
    """Pluggable storage. Option B may ignore access and refresh methods."""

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

    async def put_manage(self, txn: PendingManage) -> None: ...

    async def get_manage(self, txn_id: str) -> PendingManage | None: ...

    async def update_manage(self, txn: PendingManage) -> None: ...

    async def pop_manage(self, txn_id: str) -> PendingManage | None: ...

    async def update_grant_credentials(
        self,
        grant_id: str,
        *,
        secret: str | None = None,
        tool_permissions: dict[str, Any] | None = None,
        replace_permissions: bool = False,
    ) -> int: ...

    async def put_grant_update(self, keys: Sequence[str], update: GrantCredentialUpdate) -> None: ...

    async def get_grant_update(self, key: str) -> GrantCredentialUpdate | None: ...


@dataclass
class MemoryStore:
    """Single-process store for codes, transactions, opaque tokens, and the jti denylist.

    A restart drops every record. Option B revocation therefore lasts until the
    process restarts. That is the Phase 1 Fernet deployment, not a hosted store.
    """

    _transactions: dict[str, PendingAuthorization] = field(default_factory=dict)
    _codes: dict[str, AuthorizationCodeRecord] = field(default_factory=dict)
    _refresh: dict[bytes, RefreshTokenRecord] = field(default_factory=dict)
    _access: dict[bytes, AccessTokenRecord] = field(default_factory=dict)
    _denied: dict[str, datetime] = field(default_factory=dict)
    _grant_hashes: dict[str, set[bytes]] = field(default_factory=dict)
    _manage: dict[str, PendingManage] = field(default_factory=dict)
    _grant_updates: dict[str, GrantCredentialUpdate] = field(default_factory=dict)
    _clients: dict[str, tuple[str, datetime | None]] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def put_transaction(self, txn: PendingAuthorization) -> None:
        async with self._lock:
            self._transactions[txn.txn_id] = txn

    async def get_transaction(self, txn_id: str) -> PendingAuthorization | None:
        async with self._lock:
            return self._live_transaction(txn_id)

    async def update_transaction(self, txn: PendingAuthorization) -> None:
        async with self._lock:
            current = self._live_transaction(txn.txn_id)
            if current is None:
                return
            self._transactions[txn.txn_id] = txn

    async def pop_transaction(self, txn_id: str) -> PendingAuthorization | None:
        async with self._lock:
            txn = self._live_transaction(txn_id)
            if txn is None:
                return None
            del self._transactions[txn_id]
            return txn

    async def put_authorization_code(self, record: AuthorizationCodeRecord) -> None:
        async with self._lock:
            self._codes[record.code] = record

    async def peek_authorization_code(self, code: str) -> AuthorizationCodeRecord | None:
        async with self._lock:
            return self._live_code(code)

    async def take_authorization_code(self, code: str) -> AuthorizationCodeRecord | None:
        async with self._lock:
            record = self._live_code(code)
            if record is None:
                return None
            del self._codes[code]
            return record

    async def put_refresh_token(self, record: RefreshTokenRecord) -> None:
        async with self._lock:
            self._refresh[record.token_hash] = record
            self._grant_hashes.setdefault(record.grant_id, set()).add(record.token_hash)

    async def peek_refresh_token(self, token_hash: bytes) -> RefreshTokenRecord | None:
        async with self._lock:
            return self._live_refresh(token_hash)

    async def take_refresh_token(self, token_hash: bytes) -> RefreshTokenRecord | None:
        async with self._lock:
            record = self._live_refresh(token_hash)
            if record is None:
                return None
            del self._refresh[token_hash]
            return record

    async def put_access_token(self, record: AccessTokenRecord) -> None:
        async with self._lock:
            self._access[record.token_hash] = record
            self._grant_hashes.setdefault(record.grant_id, set()).add(record.token_hash)

    async def get_access_token(self, token_hash: bytes) -> AccessTokenRecord | None:
        async with self._lock:
            return self._live_access(token_hash)

    async def revoke(self, token_hash: bytes) -> None:
        async with self._lock:
            grant_id = None
            access = self._access.get(token_hash)
            refresh = self._refresh.get(token_hash)
            if access is not None:
                grant_id = access.grant_id
            elif refresh is not None:
                grant_id = refresh.grant_id
            if grant_id is None:
                return
            for digest in self._grant_hashes.pop(grant_id, set()):
                self._access.pop(digest, None)
                self._refresh.pop(digest, None)

    async def deny_jti(self, jti: str, expires_at: datetime) -> None:
        async with self._lock:
            self._denied[jti] = expires_at

    async def jti_denied(self, jti: str) -> bool:
        async with self._lock:
            return self._jti_denied(jti)

    async def put_manage(self, txn: PendingManage) -> None:
        async with self._lock:
            self._manage[txn.txn_id] = txn

    async def get_manage(self, txn_id: str) -> PendingManage | None:
        async with self._lock:
            return self._live_manage(txn_id)

    async def update_manage(self, txn: PendingManage) -> None:
        async with self._lock:
            current = self._live_manage(txn.txn_id)
            if current is None:
                return
            self._manage[txn.txn_id] = txn

    async def pop_manage(self, txn_id: str) -> PendingManage | None:
        async with self._lock:
            txn = self._live_manage(txn_id)
            if txn is None:
                return None
            del self._manage[txn_id]
            return txn

    async def update_grant_credentials(
        self,
        grant_id: str,
        *,
        secret: str | None = None,
        tool_permissions: dict[str, Any] | None = None,
        replace_permissions: bool = False,
    ) -> int:
        async with self._lock:
            count = 0
            for digest in list(self._grant_hashes.get(grant_id, set())):
                record = self._access.get(digest) or self._refresh.get(digest)
                if record is None or record.grant_id != grant_id:
                    continue
                if secret is not None:
                    record.secret = secret
                if replace_permissions:
                    record.tool_permissions = None if tool_permissions is None else dict(tool_permissions)
                count += 1
            return count

    async def put_grant_update(self, keys: Sequence[str], update: GrantCredentialUpdate) -> None:
        async with self._lock:
            for key in keys:
                if key:
                    self._grant_updates[key] = update

    async def get_grant_update(self, key: str) -> GrantCredentialUpdate | None:
        async with self._lock:
            return self._live_grant_update(key)

    async def put_registered_client(
        self,
        client_id: str,
        client_json: str,
        *,
        expires_at: datetime | None = None,
    ) -> None:
        async with self._lock:
            self._purge_expired_clients()
            self._clients[client_id] = (client_json, expires_at)

    async def get_registered_client(self, client_id: str) -> str | None:
        async with self._lock:
            return self._live_client(client_id)

    async def touch_registered_client(self, client_id: str, expires_at: datetime) -> None:
        async with self._lock:
            current = self._clients.get(client_id)
            if current is None or self._live_client(client_id) is None:
                return
            self._clients[client_id] = (current[0], expires_at)

    async def count_registered_clients(self) -> int:
        async with self._lock:
            self._purge_expired_clients()
            return len(self._clients)

    async def purge_expired(self) -> None:
        async with self._lock:
            self._purge_expired_clients()
            now = _wall_now()
            for txn_id, txn in list(self._transactions.items()):
                if txn.expires_at <= now:
                    self._transactions.pop(txn_id, None)
            for code, record in list(self._codes.items()):
                if record.expires_at <= now:
                    self._codes.pop(code, None)
            for digest, refresh_record in list(self._refresh.items()):
                if refresh_record.expires_at <= now:
                    self._refresh.pop(digest, None)
            for digest, access_record in list(self._access.items()):
                if access_record.expires_at <= now:
                    self._access.pop(digest, None)
            for jti, expires_at in list(self._denied.items()):
                if expires_at <= now:
                    self._denied.pop(jti, None)
            for txn_id, manage in list(self._manage.items()):
                if manage.expires_at <= now:
                    self._manage.pop(txn_id, None)
            for key, update in list(self._grant_updates.items()):
                if update.expires_at <= now:
                    self._grant_updates.pop(key, None)

    def get_grant_update_sync(self, key: str, now: datetime) -> GrantCredentialUpdate | None:
        """Synchronous overlay read for ``resolve_bearer_sync`` on this store."""

        update = self._grant_updates.get(key)
        if update is None:
            return None
        if update.expires_at <= now:
            self._grant_updates.pop(key, None)
            return None
        return update

    def jti_denied_sync(self, jti: str, now: datetime) -> bool:
        """Synchronous denylist read for ``get_api_key()`` fallback on this store."""

        expires_at = self._denied.get(jti)
        if expires_at is None:
            return False
        if expires_at <= now:
            self._denied.pop(jti, None)
            return False
        return True

    def get_access_token_sync(self, token_hash: bytes, now: datetime) -> AccessTokenRecord | None:
        record = self._access.get(token_hash)
        if record is None:
            return None
        if record.expires_at <= now:
            self._access.pop(token_hash, None)
            return None
        return record

    def _live_client(self, client_id: str) -> str | None:
        record = self._clients.get(client_id)
        if record is None:
            return None
        client_json, expires_at = record
        if expires_at is not None and expires_at <= _wall_now():
            self._clients.pop(client_id, None)
            return None
        return client_json

    def _purge_expired_clients(self) -> None:
        now = _wall_now()
        for client_id, (_client_json, expires_at) in list(self._clients.items()):
            if expires_at is not None and expires_at <= now:
                self._clients.pop(client_id, None)

    def _live_transaction(self, txn_id: str) -> PendingAuthorization | None:
        txn = self._transactions.get(txn_id)
        if txn is None:
            return None
        if txn.expires_at <= _wall_now():
            self._transactions.pop(txn_id, None)
            return None
        return txn

    def _live_code(self, code: str) -> AuthorizationCodeRecord | None:
        record = self._codes.get(code)
        if record is None:
            return None
        if record.expires_at <= _wall_now():
            self._codes.pop(code, None)
            return None
        return record

    def _live_refresh(self, token_hash: bytes) -> RefreshTokenRecord | None:
        record = self._refresh.get(token_hash)
        if record is None:
            return None
        if record.expires_at <= _wall_now():
            self._refresh.pop(token_hash, None)
            return None
        return record

    def _live_access(self, token_hash: bytes) -> AccessTokenRecord | None:
        record = self._access.get(token_hash)
        if record is None:
            return None
        if record.expires_at <= _wall_now():
            self._access.pop(token_hash, None)
            return None
        return record

    def _live_manage(self, txn_id: str) -> PendingManage | None:
        txn = self._manage.get(txn_id)
        if txn is None:
            return None
        if txn.expires_at <= _wall_now():
            self._manage.pop(txn_id, None)
            return None
        return txn

    def _live_grant_update(self, key: str) -> GrantCredentialUpdate | None:
        update = self._grant_updates.get(key)
        if update is None:
            return None
        if update.expires_at <= _wall_now():
            self._grant_updates.pop(key, None)
            return None
        return update

    def _jti_denied(self, jti: str) -> bool:
        expires_at = self._denied.get(jti)
        if expires_at is None:
            return False
        if expires_at <= _wall_now():
            self._denied.pop(jti, None)
            return False
        return True


def _wall_now() -> datetime:
    return datetime.now(UTC)
