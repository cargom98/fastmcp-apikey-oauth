from __future__ import annotations

import logging
from urllib.parse import parse_qs, urlparse

import pytest
from tests.conftest import API_KEY, BASE_URL, accept_key

from fastmcp_apikey_oauth.config import parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore, pkce_matches, pkce_s256
from fastmcp_apikey_oauth.errors import ApiKeyOAuthError, InvalidApiKey
from fastmcp_apikey_oauth.form import KEY_REJECTED, LOOPBACK_WARNING
from fastmcp_apikey_oauth.store import MemoryStore


def test_pkce_s256_matches_rfc7636_vector() -> None:
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert pkce_s256(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert pkce_matches(verifier, pkce_s256(verifier))
    assert not pkce_matches(verifier, pkce_s256("other-verifier-value"))


async def _begin(core: OAuthCore, **overrides: object) -> str:
    params: dict[str, object] = {
        "client_id": "client",
        "client_name": "Catalog",
        "redirect_uri": "http://127.0.0.1:9/callback",
        "registered_redirects": ["http://127.0.0.1:9/callback"],
        "redirect_uri_provided_explicitly": True,
        "state": "state-1",
        "code_challenge": pkce_s256("verifier-value-which-is-long-enough"),
        "code_challenge_method": "S256",
        "resource": BASE_URL + "/mcp",
        "scopes": ["openid", "email", "profile", "offline_access"],
    }
    params.update(overrides)
    return await core.begin_authorization(**params)  # type: ignore[arg-type]


def _txn(url: str) -> str:
    return url.split("txn=", 1)[1]


async def test_kiro_scopes_and_iss_are_preserved(core: OAuthCore) -> None:
    url = await _begin(core)
    rendered = await core.render_connect(_txn(url))
    assert LOOPBACK_WARNING in rendered.html
    assert "Redirect host: 127.0.0.1" in rendered.html
    assert "Client: Catalog" in rendered.html
    result = await core.submit_key(
        txn_id=_txn(url),
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert result.redirect_url is not None
    query = parse_qs(urlparse(result.redirect_url).query)
    assert query["iss"] == [BASE_URL]
    assert query["state"] == ["state-1"]
    assert API_KEY not in result.redirect_url
    assert "api_key" not in result.redirect_url


async def test_plain_pkce_and_redirect_mismatch_are_rejected(core: OAuthCore) -> None:
    with pytest.raises(Exception, match="S256"):
        await _begin(core, code_challenge_method="plain")
    with pytest.raises(Exception, match="redirect"):
        await _begin(core, redirect_uri="http://127.0.0.1:10/callback")


async def test_unknown_scope_is_rejected(core: OAuthCore) -> None:
    with pytest.raises(Exception, match="scope"):
        await _begin(core, scopes=["openid", "not-a-real-scope"])


async def test_resource_must_match(core: OAuthCore) -> None:
    with pytest.raises(Exception, match="resource"):
        await _begin(core, resource="http://127.0.0.1:8765/other")


async def test_csrf_failure_does_not_call_validate(fernet_key: str) -> None:
    calls = {"n": 0}

    def validate(api_key: str) -> None:
        calls["n"] += 1

    core = OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=validate, fernet_keys=[fernet_key]))
    url = await _begin(core)
    rendered = await core.render_connect(_txn(url))
    result = await core.submit_key(
        txn_id=_txn(url),
        api_key=API_KEY,
        form_csrf="not-the-token",
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert result.status_code == 400
    assert calls["n"] == 0


async def test_query_string_key_is_rejected_without_validation(fernet_key: str) -> None:
    calls = {"n": 0}

    def validate(api_key: str) -> None:
        calls["n"] += 1

    core = OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=validate, fernet_keys=[fernet_key]))
    url = await _begin(core)
    rendered = await core.render_connect(_txn(url))
    result = await core.submit_key(
        txn_id=_txn(url),
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=True,
    )
    assert result.status_code == 400
    assert calls["n"] == 0


async def test_validate_key_failure_rerenders_and_rate_limits(fernet_key: str) -> None:
    calls = {"n": 0}

    def validate(api_key: str) -> None:
        calls["n"] += 1
        raise InvalidApiKey()

    core = OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=validate, fernet_keys=[fernet_key]))
    url = await _begin(core)
    rendered = await core.render_connect(_txn(url))
    for _ in range(5):
        failed = await core.submit_key(
            txn_id=_txn(url),
            api_key="wrong-key-value-0001",
            form_csrf=rendered.csrf_token,
            cookie_csrf=rendered.csrf_token,
            client_ip="10.0.0.8",
            api_key_in_query=False,
        )
        assert failed.status_code == 401
        assert failed.html is not None and KEY_REJECTED in failed.html
        assert "wrong-key-value-0001" not in failed.html
    blocked = await core.submit_key(
        txn_id=_txn(url),
        api_key="wrong-key-value-0001",
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="10.0.0.8",
        api_key_in_query=False,
    )
    assert blocked.status_code == 429
    assert blocked.retry_after is not None
    assert calls["n"] == 5


async def test_code_exchange_pkce_and_single_use(core: OAuthCore) -> None:
    verifier = "verifier-value-which-is-long-enough"
    url = await _begin(core, code_challenge=pkce_s256(verifier))
    rendered = await core.render_connect(_txn(url))
    result = await core.submit_key(
        txn_id=_txn(url),
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert result.redirect_url is not None
    code = result.redirect_url.split("code=")[1].split("&")[0]
    peeked = await core.peek_authorization_code(code, "client")
    assert peeked is not None
    assert peeked.code_challenge == pkce_s256(verifier)
    assert API_KEY not in peeked.secret
    redirect_uri = "http://127.0.0.1:9/callback"
    with pytest.raises(Exception, match="PKCE"):
        await core.exchange_code(
            code=code,
            client_id="client",
            code_verifier="wrong-verifier-value-here",
            redirect_uri=redirect_uri,
        )
    with pytest.raises(Exception, match="PKCE"):
        await core.exchange_code(code=code, client_id="client", code_verifier="", redirect_uri=redirect_uri)
    with pytest.raises(Exception, match="PKCE"):
        await core.exchange_code(code=code, client_id="client", redirect_uri=redirect_uri)
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier=verifier,
        redirect_uri=redirect_uri,
    )
    with pytest.raises(Exception, match="not valid"):
        await core.exchange_code(
            code=code,
            client_id="client",
            code_verifier=verifier,
            redirect_uri=redirect_uri,
        )
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None
    assert resolved.api_key == API_KEY
    assert resolved.resource == BASE_URL + "/mcp"


async def test_refresh_rotation_grace_does_not_mint_a_third_token(core: OAuthCore) -> None:
    verifier = "verifier-value-which-is-long-enough"
    url = await _begin(core, code_challenge=pkce_s256(verifier))
    rendered = await core.render_connect(_txn(url))
    submitted = await core.submit_key(
        txn_id=_txn(url),
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert submitted.redirect_url is not None
    code = submitted.redirect_url.split("code=")[1].split("&")[0]
    first = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier=verifier,
        redirect_uri="http://127.0.0.1:9/callback",
    )
    rotated = await core.exchange_refresh(
        refresh_token=first.refresh_token,
        client_id="client",
        scopes=["openid", "email"],
    )
    assert rotated.refresh_token != first.refresh_token
    again = await core.exchange_refresh(
        refresh_token=first.refresh_token,
        client_id="client",
        scopes=["openid"],
    )
    assert again.refresh_token == rotated.refresh_token
    assert again.access_token == rotated.access_token
    core.clock = lambda: __import__("time").time() + 120
    with pytest.raises(Exception, match="no longer valid"):
        await core.exchange_refresh(
            refresh_token=first.refresh_token,
            client_id="client",
            scopes=["openid"],
        )
    still = await core.resolve_bearer(rotated.access_token)
    assert still is not None and still.api_key == API_KEY


async def test_reuse_mode_keeps_the_refresh_token_and_warns(fernet_key: str, caplog: pytest.LogCaptureFixture) -> None:
    config = parse_provider_args(
        base_url=BASE_URL,
        validate_key=accept_key(),
        fernet_keys=[fernet_key],
        refresh_token_rotation="reuse",
    )
    with caplog.at_level(logging.WARNING, logger="fastmcp_apikey_oauth"):
        core = OAuthCore(config)
    assert "11850" in caplog.text
    assert API_KEY not in caplog.text
    verifier = "verifier-value-which-is-long-enough"
    url = await _begin(core, code_challenge=pkce_s256(verifier))
    rendered = await core.render_connect(_txn(url))
    submitted = await core.submit_key(
        txn_id=_txn(url),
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
    refreshed = await core.exchange_refresh(
        refresh_token=issued.refresh_token,
        client_id="client",
        scopes=["openid"],
    )
    assert refreshed.refresh_token == issued.refresh_token
    assert refreshed.access_token != issued.access_token


async def test_option_a_store_never_sees_the_plaintext_key(fernet_key: str) -> None:
    store = MemoryStore()
    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=accept_key(),
            token_store=store,
            fernet_keys=[fernet_key],
        )
    )
    verifier = "verifier-value-which-is-long-enough"
    url = await _begin(core, code_challenge=pkce_s256(verifier))
    rendered = await core.render_connect(_txn(url))
    submitted = await core.submit_key(
        txn_id=_txn(url),
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert submitted.redirect_url is not None
    code = submitted.redirect_url.split("code=")[1].split("&")[0]
    peeked = await core.peek_authorization_code(code, "client")
    assert peeked is not None and API_KEY not in peeked.secret
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier=verifier,
        redirect_uri="http://127.0.0.1:9/callback",
    )
    assert API_KEY not in issued.access_token
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None and resolved.api_key == API_KEY
    for record in store._access.values():
        assert record.secret != API_KEY
        assert API_KEY not in record.secret
    refreshed = await core.exchange_refresh(
        refresh_token=issued.refresh_token,
        client_id="client",
        scopes=["profile"],
    )
    assert await core.resolve_bearer(refreshed.access_token)


async def test_library_logs_do_not_contain_the_key(core: OAuthCore, caplog: pytest.LogCaptureFixture) -> None:
    url = await _begin(core)
    rendered = await core.render_connect(_txn(url))
    with caplog.at_level(logging.DEBUG, logger="fastmcp_apikey_oauth"):
        await core.submit_key(
            txn_id=_txn(url),
            api_key=API_KEY,
            form_csrf=rendered.csrf_token,
            cookie_csrf=rendered.csrf_token,
            client_ip="127.0.0.1",
            api_key_in_query=False,
        )
        logging.getLogger("fastmcp_apikey_oauth").info("submitted %s", API_KEY)
    assert API_KEY not in caplog.text
    assert "[redacted]" in caplog.text


def test_get_api_key_outside_a_request() -> None:
    from fastmcp_apikey_oauth import get_api_key
    from fastmcp_apikey_oauth.context import bind_api_key

    bind_api_key(None)
    with pytest.raises(ApiKeyOAuthError, match="authenticated"):
        get_api_key()
    bind_api_key(API_KEY)
    try:
        assert get_api_key() == API_KEY
    finally:
        bind_api_key(None)


async def test_non_loopback_redirect_is_allowed_only_for_https(core: OAuthCore) -> None:
    with pytest.raises(Exception, match="redirect"):
        await _begin(
            core,
            redirect_uri="http://evil.example/callback",
            registered_redirects=["http://evil.example/callback"],
        )
    url = await _begin(
        core,
        redirect_uri="https://www.cursor.com/agents/mcp/oauth/callback",
        registered_redirects=["https://www.cursor.com/agents/mcp/oauth/callback"],
    )
    rendered = await core.render_connect(_txn(url))
    assert "Redirect host: www.cursor.com" in rendered.html
    assert LOOPBACK_WARNING not in rendered.html
    assert "authorization code will be sent to www.cursor.com" in rendered.html


async def test_star_localhost_redirect_shows_the_remote_host_warning(core: OAuthCore) -> None:
    url = await _begin(
        core,
        redirect_uri="https://anything.localhost/callback",
        registered_redirects=["https://anything.localhost/callback"],
    )
    rendered = await core.render_connect(_txn(url))
    assert "Redirect host: anything.localhost" in rendered.html
    assert LOOPBACK_WARNING not in rendered.html
    assert "authorization code will be sent to anything.localhost" in rendered.html


async def test_client_name_is_escaped(core: OAuthCore) -> None:
    url = await _begin(core, client_name="<script>alert(1)</script>")
    rendered = await core.render_connect(_txn(url))
    assert "<script>alert" not in rendered.html
    assert "&lt;script&gt;" in rendered.html


async def test_sync_and_async_validate_key(fernet_key: str) -> None:
    async def validate(api_key: str) -> None:
        if api_key != API_KEY:
            raise ValueError("no")

    core = OAuthCore(parse_provider_args(base_url=BASE_URL, validate_key=validate, fernet_keys=[fernet_key]))
    url = await _begin(core)
    rendered = await core.render_connect(_txn(url))
    result = await core.submit_key(
        txn_id=_txn(url),
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert result.status_code == 302


async def _issue_code(core: OAuthCore, verifier: str) -> str:
    url = await _begin(core, code_challenge=pkce_s256(verifier))
    rendered = await core.render_connect(_txn(url))
    submitted = await core.submit_key(
        txn_id=_txn(url),
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert submitted.redirect_url is not None
    return submitted.redirect_url.split("code=")[1].split("&")[0]


async def test_exchange_code_rejects_missing_or_mismatched_redirect_uri(core: OAuthCore) -> None:
    verifier = "verifier-value-which-is-long-enough"
    redirect_uri = "http://127.0.0.1:9/callback"
    code = await _issue_code(core, verifier)
    with pytest.raises(Exception, match="redirect_uri"):
        await core.exchange_code(code=code, client_id="client", code_verifier=verifier)
    with pytest.raises(Exception, match="redirect_uri"):
        await core.exchange_code(code=code, client_id="client", code_verifier=verifier, redirect_uri="")
    with pytest.raises(Exception, match="redirect_uri"):
        await core.exchange_code(
            code=code,
            client_id="client",
            code_verifier=verifier,
            redirect_uri="http://127.0.0.1:9/other",
        )
    peeked = await core.peek_authorization_code(code, "client")
    assert peeked is not None
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier=verifier,
        redirect_uri=redirect_uri,
    )
    assert issued.access_token


async def test_exchange_code_checks_resource_when_the_token_request_includes_it(core: OAuthCore) -> None:
    verifier = "verifier-value-which-is-long-enough"
    redirect_uri = "http://127.0.0.1:9/callback"
    code = await _issue_code(core, verifier)
    with pytest.raises(Exception, match="resource"):
        await core.exchange_code(
            code=code,
            client_id="client",
            code_verifier=verifier,
            redirect_uri=redirect_uri,
            resource="http://127.0.0.1:8765/other",
        )
    peeked = await core.peek_authorization_code(code, "client")
    assert peeked is not None
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier=verifier,
        redirect_uri=redirect_uri,
        resource=BASE_URL + "/mcp",
    )
    assert issued.resource == BASE_URL + "/mcp"
