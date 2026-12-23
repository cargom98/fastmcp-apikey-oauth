from __future__ import annotations

from collections.abc import Iterator

import keyring
import pytest
from cryptography.fernet import Fernet
from keyring.backend import KeyringBackend
from keyring.backends.fail import Keyring as FailKeyring
from keyring.errors import PasswordDeleteError
from tests.conftest import BASE_URL, accept_key

from fastmcp_apikey_oauth.config import parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore
from fastmcp_apikey_oauth.keychain import (
    KEYRING_SERVICE,
    credential_username,
    get_wrapping_key,
    wrapping_key_username,
)
from fastmcp_apikey_oauth.store import MemoryStore


class MemoryKeyring(KeyringBackend):
    """In-memory keyring used by unit tests."""

    priority = 1  # type: ignore[assignment]

    def __init__(self) -> None:
        super().__init__()
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        try:
            del self._store[(service, username)]
        except KeyError as exc:
            raise PasswordDeleteError("not found") from exc


@pytest.fixture
def memory_keyring() -> Iterator[MemoryKeyring]:
    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    try:
        yield backend
    finally:
        keyring.set_keyring(previous)


def test_omitted_fernet_keys_create_and_reuse_a_keyring_entry(memory_keyring: MemoryKeyring) -> None:
    first = parse_provider_args(base_url=BASE_URL, validate_key=accept_key())
    stored = memory_keyring.get_password(KEYRING_SERVICE, wrapping_key_username(BASE_URL))
    assert stored is not None
    assert first.fernet_keys == (stored,)
    Fernet(stored.encode("ascii"))

    second = parse_provider_args(base_url=BASE_URL, validate_key=accept_key())
    assert second.fernet_keys == first.fernet_keys
    assert memory_keyring.get_password(KEYRING_SERVICE, wrapping_key_username(BASE_URL)) == stored


def test_wrapping_key_survives_a_new_provider_instance(memory_keyring: MemoryKeyring) -> None:
    first = OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=accept_key()))
    token = first.box.encrypt(b"persisted")
    second = OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=accept_key()))
    assert second.box.decrypt(token) == b"persisted"
    assert first.config.fernet_keys == second.config.fernet_keys
    assert get_wrapping_key(BASE_URL) == first.config.fernet_keys[0]


def test_explicit_fernet_keys_override_the_keyring(memory_keyring: MemoryKeyring) -> None:
    generated = parse_provider_args(base_url=BASE_URL, validate_key=accept_key())
    override = Fernet.generate_key().decode()
    explicit = parse_provider_args(base_url=BASE_URL, validate_key=accept_key(), fernet_keys=[override])
    assert explicit.fernet_keys == (override,)
    assert explicit.fernet_keys != generated.fernet_keys
    assert memory_keyring.get_password(KEYRING_SERVICE, wrapping_key_username(BASE_URL)) == generated.fernet_keys[0]


def test_empty_fernet_keys_are_rejected(memory_keyring: MemoryKeyring) -> None:
    with pytest.raises(ValueError, match="at least one Fernet key"):
        parse_provider_args(base_url=BASE_URL, validate_key=accept_key(), fernet_keys=[])
    assert memory_keyring.get_password(KEYRING_SERVICE, wrapping_key_username(BASE_URL)) is None


def test_missing_keyring_backend_fails_closed() -> None:
    previous = keyring.get_keyring()
    keyring.set_keyring(FailKeyring())
    try:
        with pytest.raises(ValueError, match="fernet_keys") as caught:
            parse_provider_args(base_url=BASE_URL, validate_key=accept_key())
    finally:
        keyring.set_keyring(previous)
    message = str(caught.value).lower()
    assert "keychain" in message or "keyring" in message
    assert "plaintext" in message


def test_distinct_issuers_do_not_share_a_wrapping_key(memory_keyring: MemoryKeyring) -> None:
    first = parse_provider_args(base_url="http://127.0.0.1:8000", validate_key=accept_key())
    second = parse_provider_args(base_url="http://127.0.0.1:8001", validate_key=accept_key())
    assert first.fernet_keys != second.fernet_keys
    assert (
        memory_keyring.get_password(KEYRING_SERVICE, wrapping_key_username("http://127.0.0.1:8000"))
        == (first.fernet_keys[0])
    )
    assert (
        memory_keyring.get_password(KEYRING_SERVICE, wrapping_key_username("http://127.0.0.1:8001"))
        == (second.fernet_keys[0])
    )


def test_keyring_id_scopes_the_wrapping_key(memory_keyring: MemoryKeyring) -> None:
    default = parse_provider_args(base_url=BASE_URL, validate_key=accept_key())
    named = parse_provider_args(base_url=BASE_URL, validate_key=accept_key(), keyring_id="catalog")
    assert named.fernet_keys != default.fernet_keys
    assert (
        memory_keyring.get_password(KEYRING_SERVICE, wrapping_key_username(BASE_URL, "catalog")) == named.fernet_keys[0]
    )


def test_wrapping_key_username_does_not_collide_with_stdio_entries() -> None:
    wrapping = wrapping_key_username(BASE_URL)
    stdio = credential_username("demo", "DEMO_API_KEY")
    assert wrapping.startswith("fernet:")
    assert wrapping != stdio
    assert wrapping != credential_username("fernet", "http")


def test_option_a_omitted_keys_use_the_keyring(memory_keyring: MemoryKeyring) -> None:
    config = parse_provider_args(
        base_url=BASE_URL,
        validate_key=accept_key(),
        token_store=MemoryStore(),
    )
    assert config.option_a
    assert config.fernet_keys == (get_wrapping_key(BASE_URL),)


def test_https_remote_still_accepts_explicit_fernet_keys() -> None:
    key = Fernet.generate_key().decode()
    config = parse_provider_args(
        base_url="https://mcp.example.com",
        validate_key=accept_key(),
        fernet_keys=[key],
        allowed_redirects=["www.cursor.com"],
    )
    assert config.fernet_keys == (key,)


def test_invalid_stored_wrapping_key_fails_without_echoing_it(memory_keyring: MemoryKeyring) -> None:
    memory_keyring.set_password(KEYRING_SERVICE, wrapping_key_username(BASE_URL), "not-a-fernet-key")
    with pytest.raises(ValueError, match="not a valid") as caught:
        parse_provider_args(base_url=BASE_URL, validate_key=accept_key())
    assert "not-a-fernet-key" not in str(caught.value)


def test_adapter_constructs_without_fernet_keys(memory_keyring: MemoryKeyring) -> None:
    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    provider = ApiKeyOAuthProvider(base_url=BASE_URL, validate_key=accept_key())
    stored = get_wrapping_key(BASE_URL)
    assert stored is not None
    assert provider.config.fernet_keys == (stored,)
    again = ApiKeyOAuthProvider(base_url=BASE_URL, validate_key=accept_key())
    assert again.config.fernet_keys == provider.config.fernet_keys
