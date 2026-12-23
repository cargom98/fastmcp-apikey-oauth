"""SQLite ``TokenStore`` with Fernet-encrypted rows.

The database file holds ciphertext only. Lookup keys are SHA-256 hashes of
codes, tokens, and capability transaction ids. The Fernet wrapping key is not
written next to the database. ``MemoryStore`` remains the default.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import sqlite3
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastmcp_apikey_oauth.crypto import FernetSecretBox
from fastmcp_apikey_oauth.ratelimit import hash_rate_key
from fastmcp_apikey_oauth.store import (
    AccessTokenRecord,
    AuthorizationCodeRecord,
    GrantCredentialUpdate,
    PendingAuthorization,
    PendingManage,
    RefreshTokenRecord,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    grant_id TEXT,
    expires_at REAL,
    payload TEXT NOT NULL,
    PRIMARY KEY (kind, id)
);
CREATE INDEX IF NOT EXISTS records_grant ON records (kind, grant_id);
CREATE TABLE IF NOT EXISTS rate_events (
    bucket TEXT NOT NULL,
    key TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_events_lookup ON rate_events (bucket, key, ts);
"""

_DEFAULT_CLEANUP_INTERVAL = 60.0


class SqliteTokenStore:
    """Single-host persistent store. Rows are Fernet ciphertext.

    Pass the same ``fernet_keys`` the provider uses. The wrapping key stays in
    the OS keyring, the environment, or KMS. It is not stored in this file.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        fernet_keys: Sequence[str],
        cleanup_interval: float = _DEFAULT_CLEANUP_INTERVAL,
    ) -> None:
        if not fernet_keys:
            raise ValueError("fernet_keys must contain at least one Fernet key")
        if cleanup_interval <= 0:
            raise ValueError("cleanup_interval must be positive")
        self.path = Path(path)
        self._box = FernetSecretBox(tuple(fernet_keys))
        self._lock = asyncio.Lock()
        self._db_lock = threading.Lock()
        self._cleanup_interval = cleanup_interval
        self._stop = threading.Event()
        _prepare_directory(self.path.parent)
        previous_umask = os.umask(0o077)
        try:
            self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(_SCHEMA)
        finally:
            os.umask(previous_umask)
        _restrict_permissions(self.path)
        with self._db_lock:
            self._purge_expired_sync(datetime.now(UTC))
            _restrict_permissions(self.path)
        self._cleaner = threading.Thread(target=self._cleanup_loop, name="sqlite-token-store-cleanup", daemon=True)
        self._cleaner.start()

    def close(self) -> None:
        self._stop.set()
        if self._cleaner.is_alive() and threading.current_thread() is not self._cleaner:
            self._cleaner.join(timeout=self._cleanup_interval + 1)
        with self._db_lock:
            self._conn.close()

    def rate_limiter(self) -> SqliteRateLimiter:
        return SqliteRateLimiter(self)

    async def purge_expired(self) -> None:
        async with self._lock:
            await asyncio.to_thread(self._purge_expired_locked)

    async def put_transaction(self, txn: PendingAuthorization) -> None:
        await self._put("txn", _hash_id(txn.txn_id), _pending_auth_payload(txn), txn.expires_at)

    async def get_transaction(self, txn_id: str) -> PendingAuthorization | None:
        payload = await self._get_capability("txn", txn_id)
        return None if payload is None else _pending_auth_from(payload)

    async def update_transaction(self, txn: PendingAuthorization) -> None:
        current = await self.get_transaction(txn.txn_id)
        if current is None:
            return
        await self._put("txn", _hash_id(txn.txn_id), _pending_auth_payload(txn), txn.expires_at)
        await self._delete_legacy("txn", txn.txn_id)

    async def pop_transaction(self, txn_id: str) -> PendingAuthorization | None:
        payload = await self._take_capability("txn", txn_id)
        return None if payload is None else _pending_auth_from(payload)

    async def put_authorization_code(self, record: AuthorizationCodeRecord) -> None:
        await self._put("code", _hash_id(record.code), _code_payload(record), record.expires_at)

    async def peek_authorization_code(self, code: str) -> AuthorizationCodeRecord | None:
        payload = await self._get("code", _hash_id(code))
        return None if payload is None else _code_from(payload)

    async def take_authorization_code(self, code: str) -> AuthorizationCodeRecord | None:
        payload = await self._take("code", _hash_id(code))
        return None if payload is None else _code_from(payload)

    async def put_refresh_token(self, record: RefreshTokenRecord) -> None:
        await self._put(
            "refresh",
            record.token_hash.hex(),
            _refresh_payload(record),
            record.expires_at,
            grant_id=record.grant_id,
        )

    async def peek_refresh_token(self, token_hash: bytes) -> RefreshTokenRecord | None:
        payload = await self._get("refresh", token_hash.hex())
        return None if payload is None else _refresh_from(payload)

    async def take_refresh_token(self, token_hash: bytes) -> RefreshTokenRecord | None:
        payload = await self._take("refresh", token_hash.hex())
        return None if payload is None else _refresh_from(payload)

    async def put_access_token(self, record: AccessTokenRecord) -> None:
        await self._put(
            "access",
            record.token_hash.hex(),
            _access_payload(record),
            record.expires_at,
            grant_id=record.grant_id,
        )

    async def get_access_token(self, token_hash: bytes) -> AccessTokenRecord | None:
        payload = await self._get("access", token_hash.hex())
        return None if payload is None else _access_from(payload)

    async def revoke(self, token_hash: bytes) -> None:
        async with self._lock:
            await asyncio.to_thread(self._revoke, token_hash.hex())

    async def deny_jti(self, jti: str, expires_at: datetime) -> None:
        await self._put("denied", jti, {"jti": jti, "expires_at": _iso(expires_at)}, expires_at)

    async def jti_denied(self, jti: str) -> bool:
        payload = await self._get("denied", jti)
        return payload is not None

    async def put_manage(self, txn: PendingManage) -> None:
        await self._put("manage", _hash_id(txn.txn_id), _manage_payload(txn), txn.expires_at)

    async def get_manage(self, txn_id: str) -> PendingManage | None:
        payload = await self._get_capability("manage", txn_id)
        return None if payload is None else _manage_from(payload)

    async def update_manage(self, txn: PendingManage) -> None:
        current = await self.get_manage(txn.txn_id)
        if current is None:
            return
        await self._put("manage", _hash_id(txn.txn_id), _manage_payload(txn), txn.expires_at)
        await self._delete_legacy("manage", txn.txn_id)

    async def pop_manage(self, txn_id: str) -> PendingManage | None:
        payload = await self._take_capability("manage", txn_id)
        return None if payload is None else _manage_from(payload)

    async def update_grant_credentials(
        self,
        grant_id: str,
        *,
        secret: str | None = None,
        tool_permissions: dict[str, Any] | None = None,
        replace_permissions: bool = False,
    ) -> int:
        async with self._lock:
            return await asyncio.to_thread(
                self._update_grant,
                grant_id,
                secret,
                tool_permissions,
                replace_permissions,
            )

    async def put_grant_update(self, keys: Sequence[str], update: GrantCredentialUpdate) -> None:
        payload = {
            "secret": update.secret,
            "tool_permissions": update.tool_permissions,
            "permissions_replaced": update.permissions_replaced,
            "expires_at": _iso(update.expires_at),
        }
        for key in keys:
            if key:
                await self._put("grant_update", key, payload, update.expires_at)

    async def get_grant_update(self, key: str) -> GrantCredentialUpdate | None:
        payload = await self._get("grant_update", key)
        if payload is None:
            return None
        return GrantCredentialUpdate(
            secret=payload.get("secret") if isinstance(payload.get("secret"), str) else None,
            tool_permissions=payload.get("tool_permissions")
            if isinstance(payload.get("tool_permissions"), dict)
            else None,
            permissions_replaced=bool(payload.get("permissions_replaced")),
            expires_at=_parse_dt(str(payload["expires_at"])),
        )

    async def put_registered_client(
        self,
        client_id: str,
        client_json: str,
        *,
        expires_at: datetime | None = None,
    ) -> None:
        await self._put("client", client_id, {"client": client_json}, expires_at=expires_at)

    async def get_registered_client(self, client_id: str) -> str | None:
        payload = await self._get("client", client_id)
        if payload is None:
            return None
        client = payload.get("client")
        return client if isinstance(client, str) else None

    async def touch_registered_client(self, client_id: str, expires_at: datetime) -> None:
        async with self._lock:
            await asyncio.to_thread(self._touch_client_sync, client_id, expires_at)

    async def count_registered_clients(self) -> int:
        async with self._lock:
            return await asyncio.to_thread(self._count_clients_sync)

    def get_access_token_sync(self, token_hash: bytes, now: datetime) -> AccessTokenRecord | None:
        with self._db_lock:
            payload = self._get_sync("access", token_hash.hex(), now)
        return None if payload is None else _access_from(payload)

    def jti_denied_sync(self, jti: str, now: datetime) -> bool:
        with self._db_lock:
            return self._get_sync("denied", jti, now) is not None

    def get_grant_update_sync(self, key: str, now: datetime) -> GrantCredentialUpdate | None:
        with self._db_lock:
            payload = self._get_sync("grant_update", key, now)
        if payload is None:
            return None
        return GrantCredentialUpdate(
            secret=payload.get("secret") if isinstance(payload.get("secret"), str) else None,
            tool_permissions=payload.get("tool_permissions")
            if isinstance(payload.get("tool_permissions"), dict)
            else None,
            permissions_replaced=bool(payload.get("permissions_replaced")),
            expires_at=_parse_dt(str(payload["expires_at"])),
        )

    async def _put(
        self,
        kind: str,
        record_id: str,
        payload: dict[str, Any],
        expires_at: datetime | None,
        *,
        grant_id: str | None = None,
    ) -> None:
        async with self._lock:
            await asyncio.to_thread(self._put_locked, kind, record_id, payload, expires_at, grant_id)

    async def _get(self, kind: str, record_id: str) -> dict[str, Any] | None:
        async with self._lock:
            return await asyncio.to_thread(self._get_locked, kind, record_id, datetime.now(UTC))

    async def _take(self, kind: str, record_id: str) -> dict[str, Any] | None:
        async with self._lock:
            return await asyncio.to_thread(self._take_locked, kind, record_id)

    async def _get_capability(self, kind: str, raw_id: str) -> dict[str, Any] | None:
        payload = await self._get(kind, _hash_id(raw_id))
        if payload is not None:
            return payload
        return await self._get(kind, raw_id)

    async def _take_capability(self, kind: str, raw_id: str) -> dict[str, Any] | None:
        payload = await self._take(kind, _hash_id(raw_id))
        if payload is not None:
            return payload
        return await self._take(kind, raw_id)

    async def _delete_legacy(self, kind: str, raw_id: str) -> None:
        hashed = _hash_id(raw_id)
        if hashed == raw_id:
            return
        async with self._lock:
            await asyncio.to_thread(self._delete_locked, kind, raw_id)

    def _put_locked(
        self,
        kind: str,
        record_id: str,
        payload: dict[str, Any],
        expires_at: datetime | None,
        grant_id: str | None,
    ) -> None:
        with self._db_lock:
            self._purge_expired_sync(datetime.now(UTC))
            self._put_sync(kind, record_id, payload, expires_at, grant_id)
            _restrict_permissions(self.path)

    def _get_locked(self, kind: str, record_id: str, now: datetime) -> dict[str, Any] | None:
        with self._db_lock:
            payload = self._get_sync(kind, record_id, now)
            _restrict_permissions(self.path)
            return payload

    def _take_locked(self, kind: str, record_id: str) -> dict[str, Any] | None:
        with self._db_lock:
            payload = self._take_sync(kind, record_id)
            _restrict_permissions(self.path)
            return payload

    def _delete_locked(self, kind: str, record_id: str) -> None:
        with self._db_lock:
            self._conn.execute("DELETE FROM records WHERE kind = ? AND id = ?", (kind, record_id))
            _restrict_permissions(self.path)

    def _purge_expired_locked(self) -> None:
        with self._db_lock:
            self._purge_expired_sync(datetime.now(UTC))
            _restrict_permissions(self.path)

    def _touch_client_sync(self, client_id: str, expires_at: datetime) -> None:
        with self._db_lock:
            now = datetime.now(UTC)
            payload = self._get_sync("client", client_id, now)
            if payload is None:
                return
            self._conn.execute(
                "UPDATE records SET expires_at = ? WHERE kind = ? AND id = ?",
                (expires_at.timestamp(), "client", client_id),
            )
            _restrict_permissions(self.path)

    def _count_clients_sync(self) -> int:
        with self._db_lock:
            self._purge_expired_sync(datetime.now(UTC))
            row = self._conn.execute("SELECT COUNT(*) FROM records WHERE kind = ?", ("client",)).fetchone()
            _restrict_permissions(self.path)
            return 0 if row is None else int(row[0])

    def _put_sync(
        self,
        kind: str,
        record_id: str,
        payload: dict[str, Any],
        expires_at: datetime | None,
        grant_id: str | None,
    ) -> None:
        blob = self._box.encrypt_json(payload)
        expiry = None if expires_at is None else expires_at.timestamp()
        self._conn.execute(
            """
            INSERT INTO records (kind, id, grant_id, expires_at, payload)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(kind, id) DO UPDATE SET
                grant_id=excluded.grant_id,
                expires_at=excluded.expires_at,
                payload=excluded.payload
            """,
            (kind, record_id, grant_id, expiry, blob),
        )

    def _get_sync(self, kind: str, record_id: str, now: datetime) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT expires_at, payload FROM records WHERE kind = ? AND id = ?",
            (kind, record_id),
        ).fetchone()
        if row is None:
            return None
        expires_at, blob = row
        if expires_at is not None and float(expires_at) <= now.timestamp():
            self._conn.execute("DELETE FROM records WHERE kind = ? AND id = ?", (kind, record_id))
            _restrict_permissions(self.path)
            return None
        payload = self._box.decrypt_json(str(blob))
        return payload

    def _take_sync(self, kind: str, record_id: str) -> dict[str, Any] | None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            payload = self._get_sync(kind, record_id, datetime.now(UTC))
            if payload is None:
                self._conn.execute("COMMIT")
                return None
            self._conn.execute("DELETE FROM records WHERE kind = ? AND id = ?", (kind, record_id))
            self._conn.execute("COMMIT")
            return payload
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def _revoke(self, token_hash: str) -> None:
        with self._db_lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT grant_id FROM records WHERE kind IN ('access', 'refresh') AND id = ?",
                    (token_hash,),
                ).fetchone()
                if row is None or not row[0]:
                    self._conn.execute("COMMIT")
                    _restrict_permissions(self.path)
                    return
                grant_id = str(row[0])
                self._conn.execute(
                    "DELETE FROM records WHERE kind IN ('access', 'refresh') AND grant_id = ?",
                    (grant_id,),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            _restrict_permissions(self.path)

    def _update_grant(
        self,
        grant_id: str,
        secret: str | None,
        tool_permissions: dict[str, Any] | None,
        replace_permissions: bool,
    ) -> int:
        with self._db_lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    "SELECT kind, id, payload FROM records WHERE kind IN ('access', 'refresh') AND grant_id = ?",
                    (grant_id,),
                ).fetchall()
                count = 0
                for kind, record_id, blob in rows:
                    payload = self._box.decrypt_json(str(blob))
                    if payload is None:
                        continue
                    if secret is not None:
                        payload["secret"] = secret
                    if replace_permissions:
                        payload["tool_permissions"] = tool_permissions
                    self._conn.execute(
                        "UPDATE records SET payload = ? WHERE kind = ? AND id = ?",
                        (self._box.encrypt_json(payload), kind, record_id),
                    )
                    count += 1
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            _restrict_permissions(self.path)
            return count

    def _purge_expired_sync(self, now: datetime) -> None:
        stamp = now.timestamp()
        self._conn.execute("DELETE FROM records WHERE expires_at IS NOT NULL AND expires_at <= ?", (stamp,))
        self._conn.execute("DELETE FROM rate_events WHERE ts <= ?", (stamp - 3600,))

    def _cleanup_loop(self) -> None:
        while not self._stop.wait(self._cleanup_interval):
            try:
                self._purge_expired_locked()
            except Exception:
                if self._stop.is_set():
                    return

    def rate_retry_after(self, bucket: str, key: str, *, max_hits: int, window: float, now: float) -> int | None:
        hashed = hash_rate_key(key)
        with self._db_lock:
            self._conn.execute(
                "DELETE FROM rate_events WHERE bucket = ? AND key = ? AND ts <= ?",
                (bucket, hashed, now - window),
            )
            rows = self._conn.execute(
                "SELECT ts FROM rate_events WHERE bucket = ? AND key = ? AND ts > ? ORDER BY ts ASC",
                (bucket, hashed, now - window),
            ).fetchall()
            _restrict_permissions(self.path)
        if len(rows) < max_hits:
            return None
        oldest = float(rows[0][0])
        return max(int(window - (now - oldest)) + 1, 1)

    def rate_hit(self, bucket: str, key: str, *, window: float, now: float) -> None:
        hashed = hash_rate_key(key)
        with self._db_lock:
            self._conn.execute("DELETE FROM rate_events WHERE ts <= ?", (now - max(window, 3600),))
            self._conn.execute("INSERT INTO rate_events (bucket, key, ts) VALUES (?, ?, ?)", (bucket, hashed, now))
            _restrict_permissions(self.path)


class SqliteRateLimiter:
    """Rate-limit counters stored in the same SQLite file as the token rows."""

    def __init__(self, store: SqliteTokenStore) -> None:
        self._store = store

    async def retry_after(self, bucket: str, key: str, *, max_hits: int, window: float, now: float) -> int | None:
        return await asyncio.to_thread(
            self._store.rate_retry_after,
            bucket,
            key,
            max_hits=max_hits,
            window=window,
            now=now,
        )

    async def hit(self, bucket: str, key: str, *, window: float, now: float) -> None:
        await asyncio.to_thread(self._store.rate_hit, bucket, key, window=window, now=now)


def _prepare_directory(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    resolved = directory.resolve()
    if resolved != Path("/"):
        os.chmod(resolved, 0o700)


def _restrict_permissions(path: Path) -> None:
    if path.exists():
        os.chmod(path, 0o600)
    for suffix in ("-wal", "-shm"):
        extra = Path(str(path) + suffix)
        if extra.exists():
            os.chmod(extra, 0o600)


def _hash_id(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def _parse_dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _pending_auth_payload(txn: PendingAuthorization) -> dict[str, Any]:
    return {
        "txn_id": txn.txn_id,
        "client_id": txn.client_id,
        "client_name": txn.client_name,
        "redirect_uri": txn.redirect_uri,
        "state": txn.state,
        "code_challenge": txn.code_challenge,
        "code_challenge_method": txn.code_challenge_method,
        "resource": txn.resource,
        "scopes": list(txn.scopes),
        "created_at": _iso(txn.created_at),
        "expires_at": _iso(txn.expires_at),
        "redirect_uri_provided_explicitly": txn.redirect_uri_provided_explicitly,
        "csrf_token": txn.csrf_token,
        "pending_secret": txn.pending_secret,
        "discovered_tools": txn.discovered_tools,
    }


def _pending_auth_from(payload: dict[str, Any]) -> PendingAuthorization:
    tools = payload.get("discovered_tools")
    return PendingAuthorization(
        txn_id=str(payload["txn_id"]),
        client_id=str(payload["client_id"]),
        client_name=payload.get("client_name") if isinstance(payload.get("client_name"), str) else None,
        redirect_uri=str(payload["redirect_uri"]),
        state=payload.get("state") if isinstance(payload.get("state"), str) else None,
        code_challenge=str(payload["code_challenge"]),
        code_challenge_method=str(payload["code_challenge_method"]),
        resource=str(payload["resource"]),
        scopes=[str(scope) for scope in payload.get("scopes") or []],
        created_at=_parse_dt(str(payload["created_at"])),
        expires_at=_parse_dt(str(payload["expires_at"])),
        redirect_uri_provided_explicitly=bool(payload.get("redirect_uri_provided_explicitly", True)),
        csrf_token=payload.get("csrf_token") if isinstance(payload.get("csrf_token"), str) else None,
        pending_secret=payload.get("pending_secret") if isinstance(payload.get("pending_secret"), str) else None,
        discovered_tools=tools if isinstance(tools, list) else None,
    )


def _code_payload(record: AuthorizationCodeRecord) -> dict[str, Any]:
    return {
        "code": record.code,
        "client_id": record.client_id,
        "redirect_uri": record.redirect_uri,
        "redirect_uri_provided_explicitly": record.redirect_uri_provided_explicitly,
        "scopes": list(record.scopes),
        "code_challenge": record.code_challenge,
        "code_challenge_method": record.code_challenge_method,
        "resource": record.resource,
        "expires_at": _iso(record.expires_at),
        "secret": record.secret,
        "tool_permissions": record.tool_permissions,
    }


def _code_from(payload: dict[str, Any]) -> AuthorizationCodeRecord:
    permissions = payload.get("tool_permissions")
    return AuthorizationCodeRecord(
        code=str(payload["code"]),
        client_id=str(payload["client_id"]),
        redirect_uri=str(payload["redirect_uri"]),
        redirect_uri_provided_explicitly=bool(payload.get("redirect_uri_provided_explicitly", True)),
        scopes=[str(scope) for scope in payload.get("scopes") or []],
        code_challenge=str(payload["code_challenge"]),
        code_challenge_method=str(payload["code_challenge_method"]),
        resource=str(payload["resource"]),
        expires_at=_parse_dt(str(payload["expires_at"])),
        secret=str(payload["secret"]),
        tool_permissions=permissions if isinstance(permissions, dict) else None,
    )


def _refresh_payload(record: RefreshTokenRecord) -> dict[str, Any]:
    return {
        "token_hash": record.token_hash.hex(),
        "client_id": record.client_id,
        "resource": record.resource,
        "scopes": list(record.scopes),
        "expires_at": _iso(record.expires_at),
        "secret": record.secret,
        "jti": record.jti,
        "grant_id": record.grant_id,
        "tool_permissions": record.tool_permissions,
    }


def _refresh_from(payload: dict[str, Any]) -> RefreshTokenRecord:
    permissions = payload.get("tool_permissions")
    return RefreshTokenRecord(
        token_hash=bytes.fromhex(str(payload["token_hash"])),
        client_id=str(payload["client_id"]),
        resource=str(payload["resource"]),
        scopes=[str(scope) for scope in payload.get("scopes") or []],
        expires_at=_parse_dt(str(payload["expires_at"])),
        secret=str(payload["secret"]),
        jti=str(payload["jti"]),
        grant_id=str(payload["grant_id"]),
        tool_permissions=permissions if isinstance(permissions, dict) else None,
    )


def _access_payload(record: AccessTokenRecord) -> dict[str, Any]:
    return {
        "token_hash": record.token_hash.hex(),
        "client_id": record.client_id,
        "resource": record.resource,
        "scopes": list(record.scopes),
        "expires_at": _iso(record.expires_at),
        "secret": record.secret,
        "jti": record.jti,
        "grant_id": record.grant_id,
        "tool_permissions": record.tool_permissions,
    }


def _access_from(payload: dict[str, Any]) -> AccessTokenRecord:
    permissions = payload.get("tool_permissions")
    return AccessTokenRecord(
        token_hash=bytes.fromhex(str(payload["token_hash"])),
        client_id=str(payload["client_id"]),
        resource=str(payload["resource"]),
        scopes=[str(scope) for scope in payload.get("scopes") or []],
        expires_at=_parse_dt(str(payload["expires_at"])),
        secret=str(payload["secret"]),
        jti=str(payload["jti"]),
        grant_id=str(payload["grant_id"]),
        tool_permissions=permissions if isinstance(permissions, dict) else None,
    )


def _manage_payload(txn: PendingManage) -> dict[str, Any]:
    return {
        "txn_id": txn.txn_id,
        "grant_id": txn.grant_id,
        "client_id": txn.client_id,
        "created_at": _iso(txn.created_at),
        "expires_at": _iso(txn.expires_at),
        "csrf_token": txn.csrf_token,
        "current_secret": txn.current_secret,
        "pending_secret": txn.pending_secret,
        "discovered_tools": txn.discovered_tools,
        "tool_permissions": txn.tool_permissions,
        "update_keys": list(txn.update_keys),
    }


def _manage_from(payload: dict[str, Any]) -> PendingManage:
    tools = payload.get("discovered_tools")
    permissions = payload.get("tool_permissions")
    keys = payload.get("update_keys") or []
    return PendingManage(
        txn_id=str(payload["txn_id"]),
        grant_id=str(payload["grant_id"]),
        client_id=str(payload["client_id"]),
        created_at=_parse_dt(str(payload["created_at"])),
        expires_at=_parse_dt(str(payload["expires_at"])),
        csrf_token=payload.get("csrf_token") if isinstance(payload.get("csrf_token"), str) else None,
        current_secret=str(payload.get("current_secret") or ""),
        pending_secret=payload.get("pending_secret") if isinstance(payload.get("pending_secret"), str) else None,
        discovered_tools=tools if isinstance(tools, list) else None,
        tool_permissions=permissions if isinstance(permissions, dict) else None,
        update_keys=tuple(str(key) for key in keys),
    )


# Imported by tests that assert the on-disk bytes are ciphertext.
def stored_payloads(path: str | Path) -> list[str]:
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute("SELECT payload FROM records").fetchall()
    finally:
        conn.close()
    return [str(row[0]) for row in rows]


def stored_record_ids(path: str | Path, kind: str) -> list[str]:
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute("SELECT id FROM records WHERE kind = ?", (kind,)).fetchall()
    finally:
        conn.close()
    return [str(row[0]) for row in rows]
