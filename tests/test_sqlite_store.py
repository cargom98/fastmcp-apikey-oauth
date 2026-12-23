from __future__ import annotations

import asyncio
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

from tests.conftest import API_KEY, BASE_URL, accept_key

from fastmcp_apikey_oauth.config import parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore, pkce_s256
from fastmcp_apikey_oauth.sqlite_store import SqliteTokenStore, stored_payloads
from fastmcp_apikey_oauth.store import AuthorizationCodeRecord, MemoryStore


async def _issue(core: OAuthCore) -> tuple[str, str]:
    verifier = "verifier-value-which-is-long-enough"
    url = await core.begin_authorization(
        client_id="client",
        client_name="Catalog",
        redirect_uri="http://127.0.0.1:9/callback",
        registered_redirects=["http://127.0.0.1:9/callback"],
        redirect_uri_provided_explicitly=True,
        state=None,
        code_challenge=pkce_s256(verifier),
        code_challenge_method="S256",
        resource=BASE_URL + "/mcp",
        scopes=["openid"],
    )
    txn = url.split("txn=", 1)[1]
    rendered = await core.render_connect(txn)
    submitted = await core.submit_key(
        txn_id=txn,
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert submitted.redirect_url is not None
    code = submitted.redirect_url.split("code=")[1].split("&")[0]
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier=verifier,
        redirect_uri="http://127.0.0.1:9/callback",
    )
    return issued.access_token, issued.refresh_token


async def test_sqlite_grants_survive_reopen(tmp_path: Path, fernet_key: str) -> None:
    path = tmp_path / "tokens.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key])
    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=accept_key(),
            token_store=store,
            fernet_keys=[fernet_key],
        )
    )
    access, refresh = await _issue(core)
    store.close()

    restored = SqliteTokenStore(path, fernet_keys=[fernet_key])
    restarted = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=accept_key(),
            token_store=restored,
            fernet_keys=[fernet_key],
        )
    )
    resolved = await restarted.resolve_bearer(access)
    assert resolved is not None and resolved.api_key == API_KEY
    refreshed = await restarted.exchange_refresh(
        refresh_token=refresh,
        client_id="client",
        scopes=["openid"],
    )
    assert await restarted.resolve_bearer(refreshed.access_token)
    restored.close()


async def test_sqlite_revocation_survives_reopen(tmp_path: Path, fernet_key: str) -> None:
    path = tmp_path / "tokens.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key])
    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=accept_key(),
            token_store=store,
            fernet_keys=[fernet_key],
        )
    )
    access, _refresh = await _issue(core)
    await core.revoke(access)
    assert await core.resolve_bearer(access) is None
    store.close()

    restored = SqliteTokenStore(path, fernet_keys=[fernet_key])
    restarted = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=accept_key(),
            token_store=restored,
            fernet_keys=[fernet_key],
        )
    )
    assert await restarted.resolve_bearer(access) is None
    restored.close()


async def test_sqlite_denylist_survives_reopen(tmp_path: Path, fernet_key: str) -> None:
    path = tmp_path / "tokens.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key])
    await store.deny_jti("jti-1", datetime.now(UTC) + timedelta(hours=1))
    store.close()
    restored = SqliteTokenStore(path, fernet_keys=[fernet_key])
    assert await restored.jti_denied("jti-1")
    restored.close()


async def test_registered_clients_survive_reopen(tmp_path: Path, fernet_key: str) -> None:
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    path = tmp_path / "tokens.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key])
    provider = ApiKeyOAuthProvider(
        base_url=BASE_URL,
        validate_key=accept_key(),
        token_store=store,
        fernet_keys=[fernet_key],
    )
    client = OAuthClientInformationFull(
        client_id="persisted",
        redirect_uris=[AnyUrl("http://127.0.0.1:9/callback")],
        client_name="Catalog",
    )
    await provider.register_client(client)
    store.close()

    restored = SqliteTokenStore(path, fernet_keys=[fernet_key])
    again = ApiKeyOAuthProvider(
        base_url=BASE_URL,
        validate_key=accept_key(),
        token_store=restored,
        fernet_keys=[fernet_key],
    )
    loaded = await again.get_client("persisted")
    assert loaded is not None
    assert loaded.client_name == "Catalog"
    restored.close()


async def test_sqlite_take_is_single_use(tmp_path: Path, fernet_key: str) -> None:
    store = SqliteTokenStore(tmp_path / "tokens.sqlite", fernet_keys=[fernet_key])
    record = AuthorizationCodeRecord(
        code="code-1",
        client_id="client",
        redirect_uri="http://127.0.0.1:9/callback",
        redirect_uri_provided_explicitly=True,
        scopes=["openid"],
        code_challenge="challenge",
        code_challenge_method="S256",
        resource=BASE_URL + "/mcp",
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
        secret="ciphertext",
    )
    await store.put_authorization_code(record)
    first, second = await asyncio.gather(
        store.take_authorization_code("code-1"),
        store.take_authorization_code("code-1"),
    )
    winners = [item for item in (first, second) if item is not None]
    assert len(winners) == 1
    store.close()


async def test_sqlite_file_has_no_plaintext_secrets(tmp_path: Path, fernet_key: str) -> None:
    path = tmp_path / "tokens.sqlite"
    store = SqliteTokenStore(path, fernet_keys=[fernet_key])
    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=accept_key(),
            token_store=store,
            fernet_keys=[fernet_key],
        )
    )
    access, refresh = await _issue(core)
    blob = path.read_bytes()
    wal = Path(str(path) + "-wal")
    if wal.exists():
        blob += wal.read_bytes()
    assert API_KEY.encode() not in blob
    assert access.encode() not in blob
    assert refresh.encode() not in blob
    assert fernet_key.encode() not in blob
    for payload in stored_payloads(path):
        assert API_KEY not in payload
        assert payload.startswith("gAAAA")
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode == 0o600
    store.close()


def test_default_store_is_still_memory(fernet_key: str) -> None:
    core = OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=accept_key(), fernet_keys=[fernet_key]))
    assert isinstance(core.store, MemoryStore)
