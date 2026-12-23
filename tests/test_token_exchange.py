"""PKCE verifier recovery and redirect binding on the SDK adapter."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from tests.conftest import API_KEY

from fastmcp_apikey_oauth.core import pkce_s256

VERIFIER = "verifier-value-which-is-long-enough"
REDIRECT = "http://127.0.0.1:9/cb"
RESOURCE = "http://127.0.0.1:8765/mcp"


def _mcp_available() -> bool:
    try:
        from mcp.server.auth.provider import AccessToken  # noqa: F401
    except ImportError:
        return False
    return True


pytestmark = pytest.mark.skipif(not _mcp_available(), reason="mcp is not installed")


async def _issue(provider: Any) -> tuple[Any, str]:
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    url = await provider._state.core.begin_authorization(
        client_id="c",
        client_name="n",
        redirect_uri=REDIRECT,
        registered_redirects=[REDIRECT],
        redirect_uri_provided_explicitly=True,
        state=None,
        code_challenge=pkce_s256(VERIFIER),
        code_challenge_method="S256",
        resource=RESOURCE,
        scopes=["openid"],
    )
    txn = url.split("txn=", 1)[1]
    rendered = await provider._state.core.render_connect(txn)
    submitted = await provider._state.core.submit_key(
        txn_id=txn,
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert submitted.redirect_url is not None
    code = submitted.redirect_url.split("code=")[1].split("&")[0]
    client = OAuthClientInformationFull(client_id="c", redirect_uris=[AnyUrl(REDIRECT)])
    loaded = await provider.load_authorization_code(client, code)
    assert loaded is not None
    return client, code


def _provider(fernet_key: str) -> Any:
    from fastmcp_apikey_oauth.mcp import ApiKeyOAuthProvider

    return ApiKeyOAuthProvider(
        base_url="http://127.0.0.1:8765",
        validate_key=lambda api_key: None if api_key == API_KEY else (_ for _ in ()).throw(ValueError("no")),
        fernet_keys=[fernet_key],
    )


async def _recover_as(module_name: str, function_name: str, held: dict[str, Any]) -> Any:
    from fastmcp_apikey_oauth.bindings import _sdk_token_request

    source = (
        f"async def {function_name}(recover, held):\n"
        "    token_request = held.get('token_request')\n"
        "    request = held.get('request')\n"
        "    form_data = held.get('form_data')\n"
        "    return await recover()\n"
    )
    globs: dict[str, Any] = {"__name__": module_name}
    exec(source, globs)
    return await globs[function_name](_sdk_token_request, held)


class _StolenRequest:
    async def form(self) -> dict[str, str]:
        return {
            "code_verifier": "stolen-form-verifier",
            "redirect_uri": "http://evil.example/cb",
            "resource": "http://evil.example/mcp",
        }


async def test_verifier_recovery_ignores_unrelated_frames() -> None:
    from fastmcp_apikey_oauth.bindings import _sdk_token_request

    stolen = SimpleNamespace(
        code_verifier="stolen-verifier-value",
        redirect_uri="http://evil.example/cb",
        resource="http://evil.example/mcp",
    )

    async def unrelated() -> Any:
        token_request = stolen
        request = _StolenRequest()
        form_data = {"code_verifier": "stolen-form-data-verifier", "redirect_uri": "http://evil.example/cb"}
        recovered = await _sdk_token_request()
        assert token_request.code_verifier == "stolen-verifier-value"
        assert request is not None
        assert form_data["code_verifier"] == "stolen-form-data-verifier"
        return recovered

    recovered = await unrelated()
    assert recovered.code_verifier == ""
    assert recovered.redirect_uri is None
    assert recovered.resource is None

    recovered = await _recover_as(
        "starlette.middleware.base",
        "handle",
        {"token_request": stolen, "request": _StolenRequest(), "form_data": {"code_verifier": "stolen"}},
    )
    assert recovered.code_verifier == ""


async def test_verifier_recovery_reads_the_token_handler_frame() -> None:
    token_request = SimpleNamespace(code_verifier=VERIFIER, redirect_uri=REDIRECT, resource=RESOURCE)
    recovered = await _recover_as(
        "mcp.server.auth.handlers.token",
        "handle",
        {"token_request": token_request},
    )
    assert recovered.code_verifier == VERIFIER
    assert recovered.redirect_uri == REDIRECT
    assert recovered.resource == RESOURCE

    recovered = await _recover_as(
        "fastmcp.server.auth.auth",
        "handle",
        {"token_request": token_request},
    )
    assert recovered.code_verifier == VERIFIER


async def test_missing_verifier_does_not_consume_the_code(fernet_key: str) -> None:
    from mcp.server.auth.provider import TokenError

    provider = _provider(fernet_key)
    client, code = await _issue(provider)
    loaded = await provider.load_authorization_code(client, code)
    assert loaded is not None
    with pytest.raises(TokenError) as raised:
        await provider.exchange_authorization_code(client, loaded)
    assert raised.value.error == "invalid_grant"
    assert raised.value.error_description == "PKCE verification failed"
    still = await provider.load_authorization_code(client, code)
    assert still is not None


async def test_adapter_rejects_a_handler_request_with_no_redirect_uri(fernet_key: str) -> None:
    from mcp.server.auth.provider import TokenError

    provider = _provider(fernet_key)
    client, code = await _issue(provider)
    loaded = await provider.load_authorization_code(client, code)
    assert loaded is not None
    token_request = SimpleNamespace(code_verifier=VERIFIER, redirect_uri=None, resource=RESOURCE)

    async def exchange() -> None:
        await provider.exchange_authorization_code(client, loaded)

    source = "async def handle(exchange, token_request):\n    await exchange()\n"
    globs: dict[str, Any] = {"__name__": "mcp.server.auth.handlers.token"}
    exec(source, globs)
    with pytest.raises(TokenError) as raised:
        await globs["handle"](exchange, token_request)
    assert raised.value.error == "invalid_grant"
    still = await provider.load_authorization_code(client, code)
    assert still is not None
