from __future__ import annotations

from datetime import timedelta

import pytest
from tests.conftest import accept_key

from fastmcp_apikey_oauth.config import parse_provider_args
from fastmcp_apikey_oauth.store import MemoryStore


def test_base_url_is_not_rewritten() -> None:
    config = parse_provider_args(
        base_url="http://127.0.0.1:8000",
        validate_key=accept_key(),
        fernet_keys=["key"],
    )
    assert config.base_url == "http://127.0.0.1:8000"
    assert config.resource_url == "http://127.0.0.1:8000/mcp"

    slashed = parse_provider_args(
        base_url="http://127.0.0.1:8000/",
        validate_key=accept_key(),
        fernet_keys=["key"],
    )
    assert slashed.base_url == "http://127.0.0.1:8000/"


def test_non_loopback_http_is_refused() -> None:
    with pytest.raises(ValueError, match="https"):
        parse_provider_args(
            base_url="http://192.168.1.20:8000",
            validate_key=accept_key(),
            fernet_keys=["key"],
        )


def test_https_off_loopback_is_allowed() -> None:
    config = parse_provider_args(
        base_url="https://mcp.example.com",
        validate_key=accept_key(),
        fernet_keys=["key"],
    )
    assert config.base_url == "https://mcp.example.com"


def test_empty_fernet_keys_are_refused() -> None:
    with pytest.raises(ValueError, match="at least one Fernet key"):
        parse_provider_args(
            base_url="http://127.0.0.1:8000",
            validate_key=accept_key(),
            fernet_keys=[],
        )


def test_option_a_still_rejects_an_empty_fernet_key_list() -> None:
    with pytest.raises(ValueError, match="at least one Fernet key"):
        parse_provider_args(
            base_url="http://127.0.0.1:8000",
            validate_key=accept_key(),
            token_store=MemoryStore(),
            fernet_keys=[],
        )


def test_auth_code_ttl_is_capped() -> None:
    with pytest.raises(ValueError, match="300"):
        parse_provider_args(
            base_url="http://127.0.0.1:8000",
            validate_key=accept_key(),
            fernet_keys=["key"],
            auth_code_ttl=timedelta(seconds=301),
        )


def test_advertised_scopes_omit_offline_access() -> None:
    config = parse_provider_args(
        base_url="http://127.0.0.1:8000",
        validate_key=accept_key(),
        fernet_keys=["key"],
    )
    assert "offline_access" in config.accepted_scopes
    assert "offline_access" not in config.advertised_scopes
    assert config.advertised_scopes == ["email", "openid", "profile"]
