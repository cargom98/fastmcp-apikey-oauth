from __future__ import annotations

import httpx
import pytest
from starlette.applications import Starlette
from starlette.routing import Route
from tests.conftest import API_KEY, BASE_URL

from fastmcp_apikey_oauth.config import parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore, pkce_s256
from fastmcp_apikey_oauth.form import LOOPBACK_WARNING
from fastmcp_apikey_oauth.http import connect_handlers


def _app(core: OAuthCore) -> Starlette:
    get_handler, post_handler = connect_handlers(core)
    return Starlette(
        routes=[
            Route("/connect", get_handler, methods=["GET"]),
            Route("/connect", post_handler, methods=["POST"]),
        ]
    )


async def _txn(core: OAuthCore) -> str:
    url = await core.begin_authorization(
        client_id="client",
        client_name="Catalog",
        redirect_uri="http://localhost:9/callback",
        registered_redirects=["http://localhost:9/callback"],
        redirect_uri_provided_explicitly=True,
        state="abc",
        code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
        code_challenge_method="S256",
        resource=BASE_URL + "/mcp",
        scopes=["openid"],
    )
    return url.split("txn=", 1)[1]


@pytest.fixture
def form_core(fernet_key: str) -> OAuthCore:
    def validate(api_key: str) -> None:
        if api_key != API_KEY:
            raise ValueError("no")

    return OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=validate, fernet_keys=[fernet_key]))


async def test_form_headers_warning_and_post_body(form_core: OAuthCore) -> None:
    txn = await _txn(form_core)
    app = _app(form_core)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        response = await client.get("/connect", params={"txn": txn})
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors" in response.headers["content-security-policy"]
        assert 'method="post"' in response.text
        assert 'type="password"' in response.text
        assert "Redirect host: localhost" in response.text
        assert LOOPBACK_WARNING in response.text
        assert API_KEY not in str(response.url)
        csrf = response.cookies["apikey_oauth_csrf"]
        posted = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "api_key": API_KEY},
        )
        assert posted.status_code == 302
        location = posted.headers["location"]
        assert location.startswith("http://localhost:9/callback?")
        assert "code=" in location
        assert "iss=" in location
        assert API_KEY not in location


async def test_cross_site_post_does_not_validate(fernet_key: str) -> None:
    calls = {"n": 0}

    def validate(api_key: str) -> None:
        calls["n"] += 1

    core = OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=validate, fernet_keys=[fernet_key]))
    txn = await _txn(core)
    app = _app(core)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE_URL) as client:
        page = await client.get("/connect", params={"txn": txn})
        csrf = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
        client.cookies.clear()
        rejected = await client.post(
            "/connect",
            data={"txn": txn, "csrf_token": csrf, "api_key": API_KEY},
        )
        assert rejected.status_code == 400
        assert calls["n"] == 0
        queried = await client.post(
            "/connect",
            params={"api_key": API_KEY},
            data={"txn": txn, "csrf_token": csrf, "api_key": API_KEY},
        )
        assert queried.status_code == 400
        assert calls["n"] == 0
