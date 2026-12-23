from __future__ import annotations

import importlib.util

import pytest
from tests.conftest import BASE_URL, accept_key

from fastmcp_apikey_oauth.config import parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore, pkce_s256
from fastmcp_apikey_oauth.urls import is_loopback_host, issuer_is_loopback, redirect_is_allowed


def test_allow_list_matches_hosts_and_exact_uris() -> None:
    allowed = ("www.cursor.com", "https://vscode.dev/redirect")
    assert redirect_is_allowed("https://www.cursor.com/agents/mcp/oauth/callback", allowed)
    assert redirect_is_allowed("https://vscode.dev/redirect", allowed)
    assert not redirect_is_allowed("https://attacker.example/callback", allowed)
    assert not redirect_is_allowed("https://vscode.dev/other", allowed)
    assert redirect_is_allowed("http://127.0.0.1:9/callback", allowed)
    assert redirect_is_allowed("http://localhost:8787/callback", allowed)
    assert redirect_is_allowed("http://[::1]:9/callback", allowed)


def test_star_localhost_is_not_loopback_for_the_allow_list() -> None:
    allowed = ("www.cursor.com",)
    assert is_loopback_host("localhost")
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("::1")
    assert is_loopback_host("[::1]")
    assert not is_loopback_host("anything.localhost")
    assert not is_loopback_host("phish.localhost")
    assert not issuer_is_loopback("https://app.localhost")
    assert issuer_is_loopback("http://localhost:8000")
    assert not redirect_is_allowed("https://anything.localhost/callback", allowed)
    assert not redirect_is_allowed("https://phish.localhost/oauth/callback", allowed)
    assert redirect_is_allowed("https://localhost/callback", allowed)
    assert redirect_is_allowed("https://anything.localhost/callback")


def test_without_an_allow_list_https_redirects_stay_open() -> None:
    assert redirect_is_allowed("https://attacker.example/callback")
    assert redirect_is_allowed("http://127.0.0.1:9/callback")
    assert not redirect_is_allowed("http://evil.example/callback")


async def test_allow_list_rejects_authorization_outside_it(fernet_key: str) -> None:
    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=accept_key(),
            fernet_keys=[fernet_key],
            allowed_redirects=["www.cursor.com"],
        )
    )
    with pytest.raises(Exception, match="redirect"):
        await core.begin_authorization(
            client_id="client",
            client_name="Catalog",
            redirect_uri="https://attacker.example/callback",
            registered_redirects=["https://attacker.example/callback"],
            redirect_uri_provided_explicitly=True,
            state=None,
            code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
            code_challenge_method="S256",
            resource=BASE_URL + "/mcp",
            scopes=["openid"],
        )
    url = await core.begin_authorization(
        client_id="client",
        client_name="Catalog",
        redirect_uri="https://www.cursor.com/agents/mcp/oauth/callback",
        registered_redirects=["https://www.cursor.com/agents/mcp/oauth/callback"],
        redirect_uri_provided_explicitly=True,
        state=None,
        code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
        code_challenge_method="S256",
        resource=BASE_URL + "/mcp",
        scopes=["openid"],
    )
    assert "txn=" in url
    loopback = await core.begin_authorization(
        client_id="client",
        client_name="Catalog",
        redirect_uri="http://127.0.0.1:9/callback",
        registered_redirects=["http://127.0.0.1:9/callback"],
        redirect_uri_provided_explicitly=True,
        state=None,
        code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
        code_challenge_method="S256",
        resource=BASE_URL + "/mcp",
        scopes=["openid"],
    )
    assert "txn=" in loopback
    with pytest.raises(Exception, match="redirect"):
        await core.begin_authorization(
            client_id="client",
            client_name="Catalog",
            redirect_uri="https://anything.localhost/callback",
            registered_redirects=["https://anything.localhost/callback"],
            redirect_uri_provided_explicitly=True,
            state=None,
            code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
            code_challenge_method="S256",
            resource=BASE_URL + "/mcp",
            scopes=["openid"],
        )


def test_empty_allow_list_is_refused(fernet_key: str) -> None:
    with pytest.raises(ValueError, match="allowed_redirects"):
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=accept_key(),
            fernet_keys=[fernet_key],
            allowed_redirects=[],
        )


async def test_registration_honors_the_allow_list(fernet_key: str) -> None:
    from mcp.server.auth.provider import RegistrationError
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    provider = ApiKeyOAuthProvider(
        base_url=BASE_URL,
        validate_key=accept_key(),
        fernet_keys=[fernet_key],
        allowed_redirects=["www.cursor.com"],
    )
    denied = OAuthClientInformationFull(
        client_id="denied",
        redirect_uris=[AnyUrl("https://attacker.example/callback")],
    )
    with pytest.raises(RegistrationError):
        await provider.register_client(denied)
    allowed = OAuthClientInformationFull(
        client_id="cursor",
        redirect_uris=[AnyUrl("https://www.cursor.com/agents/mcp/oauth/callback")],
    )
    await provider.register_client(allowed)
    loopback = OAuthClientInformationFull(
        client_id="local",
        redirect_uris=[AnyUrl("http://127.0.0.1:9876/callback")],
    )
    await provider.register_client(loopback)
    star_localhost = OAuthClientInformationFull(
        client_id="star-localhost",
        redirect_uris=[AnyUrl("https://anything.localhost/callback")],
    )
    with pytest.raises(RegistrationError):
        await provider.register_client(star_localhost)
    assert await provider.get_client("cursor") is not None
    assert await provider.get_client("local") is not None
    assert await provider.get_client("denied") is None
    assert await provider.get_client("star-localhost") is None


async def test_open_registration_without_an_allow_list(fernet_key: str) -> None:
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    provider = ApiKeyOAuthProvider(
        base_url=BASE_URL,
        validate_key=accept_key(),
        fernet_keys=[fernet_key],
    )
    remote = OAuthClientInformationFull(
        client_id="remote",
        redirect_uris=[AnyUrl("https://attacker.example/callback")],
    )
    await provider.register_client(remote)
    assert await provider.get_client("remote") is not None


def test_hosted_issuer_requires_an_allow_list_or_opt_in(fernet_key: str) -> None:
    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    with pytest.raises(ValueError, match="allowed_redirects"):
        ApiKeyOAuthProvider(
            base_url="https://mcp.example.com",
            validate_key=accept_key(),
            fernet_keys=[fernet_key],
        )
    if importlib.util.find_spec("fastmcp") is None:
        return
    from fastmcp_apikey_oauth.fastmcp import ApiKeyOAuthProvider as FastMCPProvider

    with pytest.raises(ValueError, match="allowed_redirects"):
        FastMCPProvider(
            base_url="https://mcp.example.com",
            validate_key=accept_key(),
            fernet_keys=[fernet_key],
        )


async def test_hosted_open_registration_opt_in_keeps_https_redirects(fernet_key: str) -> None:
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    provider = ApiKeyOAuthProvider(
        base_url="https://mcp.example.com",
        validate_key=accept_key(),
        fernet_keys=[fernet_key],
        allow_open_registration=True,
    )
    remote = OAuthClientInformationFull(
        client_id="remote",
        redirect_uris=[AnyUrl("https://attacker.example/callback")],
    )
    await provider.register_client(remote)
    assert await provider.get_client("remote") is not None


async def test_hosted_allow_list_rejects_unlisted_https_redirect(fernet_key: str) -> None:
    from mcp.server.auth.provider import RegistrationError
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    provider = ApiKeyOAuthProvider(
        base_url="https://mcp.example.com",
        validate_key=accept_key(),
        fernet_keys=[fernet_key],
        allowed_redirects=["www.cursor.com"],
    )
    denied = OAuthClientInformationFull(
        client_id="denied",
        redirect_uris=[AnyUrl("https://attacker.example/callback")],
    )
    with pytest.raises(RegistrationError):
        await provider.register_client(denied)
    allowed = OAuthClientInformationFull(
        client_id="cursor",
        redirect_uris=[AnyUrl("https://www.cursor.com/agents/mcp/oauth/callback")],
    )
    await provider.register_client(allowed)
    loopback = OAuthClientInformationFull(
        client_id="local",
        redirect_uris=[AnyUrl("http://127.0.0.1:9876/callback")],
    )
    await provider.register_client(loopback)
    assert await provider.get_client("cursor") is not None
    assert await provider.get_client("local") is not None
    assert await provider.get_client("denied") is None
