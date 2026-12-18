from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.fernet import Fernet

from fastmcp_apikey_oauth.crypto import FernetSecretBox
from fastmcp_apikey_oauth.store import AuthorizationCodeRecord, MemoryStore


def test_multifernet_decrypts_tokens_from_the_previous_key() -> None:
    first = Fernet.generate_key().decode()
    second = Fernet.generate_key().decode()
    old = FernetSecretBox([first])
    token = old.encrypt(b"upstream-key")
    rotated = FernetSecretBox([second, first])
    assert rotated.decrypt(token) == b"upstream-key"
    assert rotated.decrypt(rotated.encrypt(b"new")) == b"new"
    assert FernetSecretBox([second]).decrypt(token) is None


def test_memory_store_take_is_single_use() -> None:
    store = MemoryStore()
    record = AuthorizationCodeRecord(
        code="code-1",
        client_id="client",
        redirect_uri="http://127.0.0.1:9/callback",
        redirect_uri_provided_explicitly=True,
        scopes=["openid"],
        code_challenge="challenge",
        code_challenge_method="S256",
        resource="http://127.0.0.1:8765/mcp",
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
        secret="ciphertext",
    )

    async def scenario() -> None:
        await store.put_authorization_code(record)
        first, second = await asyncio.gather(
            store.take_authorization_code("code-1"),
            store.take_authorization_code("code-1"),
        )
        winners = [item for item in (first, second) if item is not None]
        assert len(winners) == 1
        assert await store.peek_authorization_code("code-1") is None

    asyncio.run(scenario())


def test_expired_code_is_missing() -> None:
    store = MemoryStore()
    record = AuthorizationCodeRecord(
        code="code-old",
        client_id="client",
        redirect_uri="http://127.0.0.1:9/callback",
        redirect_uri_provided_explicitly=True,
        scopes=[],
        code_challenge="challenge",
        code_challenge_method="S256",
        resource="http://127.0.0.1:8765/mcp",
        expires_at=datetime.now(UTC) - timedelta(seconds=1),
        secret="ciphertext-not-the-key",
    )

    async def scenario() -> None:
        await store.put_authorization_code(record)
        assert await store.peek_authorization_code("code-old") is None

    asyncio.run(scenario())


def test_pop_transaction_loses_the_race() -> None:
    store = MemoryStore()

    async def scenario() -> None:
        from fastmcp_apikey_oauth.store import PendingAuthorization

        txn = PendingAuthorization(
            txn_id="txn",
            client_id="client",
            client_name=None,
            redirect_uri="http://127.0.0.1:9/cb",
            state=None,
            code_challenge="c",
            code_challenge_method="S256",
            resource="http://127.0.0.1:8765/mcp",
            scopes=[],
            created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
        await store.put_transaction(txn)
        assert await store.get_transaction("txn") is not None
        first, second = await asyncio.gather(store.pop_transaction("txn"), store.pop_transaction("txn"))
        assert sum(item is not None for item in (first, second)) == 1

    asyncio.run(scenario())


def test_plaintext_api_key_is_not_required_by_the_store_types() -> None:
    """The record field is named secret and is expected to be ciphertext."""

    with pytest.raises(TypeError):
        AuthorizationCodeRecord(  # type: ignore[call-arg]
            code="c",
            client_id="client",
            redirect_uri="http://127.0.0.1/cb",
            redirect_uri_provided_explicitly=True,
            scopes=[],
            code_challenge="c",
            code_challenge_method="S256",
            resource="http://127.0.0.1/mcp",
            expires_at=datetime.now(UTC),
        )
