from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from fastmcp_apikey_oauth.config import parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore

API_KEY = "sk-test-VERY-UNIQUE-API-KEY-9f3a"
BASE_URL = "http://127.0.0.1:8765"
RESOURCE = BASE_URL + "/mcp"


@pytest.fixture
def fernet_key() -> str:
    return Fernet.generate_key().decode()


@pytest.fixture
def accepted_key() -> str:
    return API_KEY


def accept_key(expected: str = API_KEY):
    def validate(api_key: str) -> None:
        if api_key != expected:
            raise ValueError("rejected")

    return validate


@pytest.fixture
def core(fernet_key: str) -> OAuthCore:
    config = parse_provider_args(
        base_url=BASE_URL,
        validate_key=accept_key(),
        fernet_keys=[fernet_key],
    )
    return OAuthCore(config)
