"""In-place updates for a stored API key and tool permissions."""

from __future__ import annotations

import time
from datetime import timedelta

import pytest
from tests.conftest import API_KEY, BASE_URL
from tests.test_permissions import _sample_tools, _txn

from fastmcp_apikey_oauth.config import RateLimit, parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore
from fastmcp_apikey_oauth.errors import CoreError
from fastmcp_apikey_oauth.form import MANAGE_UPDATED, UPDATE_PERMISSIONS_INSTRUCTIONS
from fastmcp_apikey_oauth.permissions import ToolInfo, ToolPermissionPolicy, display_policy, format_permission_status
from fastmcp_apikey_oauth.store import MemoryStore

NEW_KEY = "sk-test-REPLACEMENT-KEY-22"
VERIFIER = "verifier-value-which-is-long-enough"


def test_display_policy_keeps_saved_choices_and_defaults_new_tools() -> None:
    saved = ToolPermissionPolicy(
        allow_read=False,
        allow_write=True,
        tools={"lookup_item": False, "remove_item": True},
        known=("lookup_item", "remove_item"),
    )
    tools = [
        ToolInfo("lookup_item", "look", "read"),
        ToolInfo("remove_item", "remove", "write"),
        ToolInfo("search_docs", "search", "read"),
        ToolInfo("purge_all", "purge", "write"),
    ]
    shown = display_policy(saved, tools)
    assert not shown.allows("lookup_item")
    assert shown.allows("remove_item")
    assert shown.allows("search_docs")
    assert not shown.allows("purge_all")
    assert display_policy(None, tools).allows("search_docs")
    assert not display_policy(None, tools).allows("purge_all")


def test_permission_status_lists_allowed_names_only() -> None:
    policy = ToolPermissionPolicy(
        allow_read=True,
        allow_write=False,
        tools={"lookup_item": True, "remove_item": False},
        known=("lookup_item", "remove_item"),
    )
    text = format_permission_status("demo", policy)
    assert text == "Tool permissions for demo: 1 of 2 tools allowed (lookup_item)."
    assert API_KEY not in text
    assert "No tool permission policy stored for demo." == format_permission_status("demo", None)


async def test_option_b_manage_updates_the_live_token_and_refresh(fernet_key: str) -> None:
    core, issued = await _issued(fernet_key, option_a=False)
    await _keep_key_and_enable_remove(core, issued.access_token)
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None
    assert resolved.api_key == API_KEY
    assert resolved.tool_permissions is not None
    assert resolved.tool_permissions.allows("remove_item")
    synced = core.resolve_bearer_sync(issued.access_token)
    assert synced is not None and synced.api_key == API_KEY
    assert synced.tool_permissions is not None and synced.tool_permissions.allows("remove_item")

    refreshed = await core.exchange_refresh(
        refresh_token=issued.refresh_token,
        client_id="client",
        scopes=["openid"],
    )
    rotated = await core.resolve_bearer(refreshed.access_token)
    assert rotated is not None
    assert rotated.api_key == API_KEY
    assert rotated.tool_permissions is not None
    assert rotated.tool_permissions.allows("remove_item")
    assert API_KEY not in refreshed.access_token


async def test_option_a_manage_updates_grant_records_and_refresh(fernet_key: str) -> None:
    core, issued = await _issued(fernet_key, option_a=True)
    before = _secrets(core)
    await _replace_key_keep_permissions(core, issued.access_token)
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None
    assert resolved.api_key == NEW_KEY
    assert resolved.tool_permissions is not None
    assert resolved.tool_permissions.allows("lookup_item")
    assert not resolved.tool_permissions.allows("remove_item")
    assert all(NEW_KEY not in secret for secret in _secrets(core))
    assert before != _secrets(core)
    refreshed = await core.exchange_refresh(
        refresh_token=issued.refresh_token,
        client_id="client",
        scopes=["openid"],
    )
    rotated = await core.resolve_bearer(refreshed.access_token)
    assert rotated is not None
    assert rotated.api_key == NEW_KEY
    assert rotated.tool_permissions is not None
    assert rotated.tool_permissions.allows("lookup_item")
    assert not rotated.tool_permissions.allows("remove_item")


async def test_manage_can_change_the_key_and_the_permissions_together(fernet_key: str) -> None:
    core, issued = await _issued(fernet_key, option_a=True)
    url = await core.create_manage_url(issued.access_token)
    assert url is not None
    assert "api_key" not in url
    assert API_KEY not in url
    assert issued.access_token not in url
    txn = url.split("txn=", 1)[1]
    rendered = await core.render_manage(txn)
    saved_key = await core.submit_manage_key(
        txn_id=txn,
        api_key=NEW_KEY,
        keep_current=True,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert saved_key.html is not None
    assert NEW_KEY not in saved_key.html
    assert API_KEY not in saved_key.html
    assert 'value="remove_item"' in saved_key.html
    assert "checked" not in saved_key.html.split('value="remove_item"', 1)[1].split(">", 1)[0]
    done = await core.submit_manage_permissions(
        txn_id=txn,
        enabled_tools=["lookup_item", "remove_item"],
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert done.html is not None
    assert MANAGE_UPDATED in done.html
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None
    assert resolved.api_key == NEW_KEY
    assert resolved.tool_permissions is not None
    assert resolved.tool_permissions.allows("remove_item")


async def test_rejected_key_keeps_the_grant_and_can_be_retried(fernet_key: str) -> None:
    core, issued = await _issued(fernet_key, option_a=False)
    url = await core.create_manage_url(issued.access_token)
    assert url is not None
    txn = url.split("txn=", 1)[1]
    rendered = await core.render_manage(txn)
    rejected = await core.submit_manage_key(
        txn_id=txn,
        api_key="not-the-key",
        keep_current=False,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert rejected.status_code == 401
    assert rejected.html is not None
    assert "not-the-key" not in rejected.html
    assert API_KEY not in rejected.html
    unchanged = await core.resolve_bearer(issued.access_token)
    assert unchanged is not None and unchanged.api_key == API_KEY
    assert unchanged.tool_permissions is not None
    assert not unchanged.tool_permissions.allows("remove_item")
    retried = await core.submit_manage_key(
        txn_id=txn,
        api_key=None,
        keep_current=True,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert retried.status_code == 200
    assert retried.html is not None
    assert UPDATE_PERMISSIONS_INSTRUCTIONS in retried.html


async def test_manage_txn_is_single_use_csrf_protected_and_expires(fernet_key: str) -> None:
    core, issued = await _issued(fernet_key, option_a=True)
    missing = await core.create_manage_url("not-a-token")
    assert missing is None
    url = await core.create_manage_url(issued.access_token)
    assert url is not None
    txn = url.split("txn=", 1)[1]
    rendered = await core.render_manage(txn)
    bad_csrf = await core.submit_manage_key(
        txn_id=txn,
        api_key=NEW_KEY,
        keep_current=False,
        form_csrf="wrong",
        cookie_csrf="wrong",
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert bad_csrf.status_code == 400
    queried = await core.submit_manage_key(
        txn_id=txn,
        api_key=NEW_KEY,
        keep_current=False,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=True,
    )
    assert queried.status_code == 400
    still = await core.resolve_bearer(issued.access_token)
    assert still is not None and still.api_key == API_KEY
    started = time.time()
    core.clock = lambda: started + 601
    with pytest.raises(CoreError):
        await core.render_manage(txn)


async def test_manage_link_is_single_use(fernet_key: str) -> None:
    core, issued = await _issued(fernet_key, option_a=False)
    url = await core.create_manage_url(issued.access_token)
    assert url is not None
    txn = url.split("txn=", 1)[1]
    rendered = await core.render_manage(txn)
    first = await core.submit_manage_key(
        txn_id=txn,
        api_key=NEW_KEY,
        keep_current=False,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert first.status_code == 200
    done = await core.submit_manage_permissions(
        txn_id=txn,
        enabled_tools=["lookup_item"],
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert done.html is not None and MANAGE_UPDATED in done.html
    again = await core.submit_manage_permissions(
        txn_id=txn,
        enabled_tools=["remove_item"],
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert again.status_code == 400
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None
    assert resolved.api_key == NEW_KEY
    assert resolved.tool_permissions is not None
    assert not resolved.tool_permissions.allows("remove_item")


async def test_manage_rate_limit_does_not_change_the_grant(fernet_key: str) -> None:
    calls: list[str] = []

    def validate(api_key: str) -> None:
        calls.append(api_key)
        if api_key not in {API_KEY, NEW_KEY}:
            raise ValueError("rejected")

    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=validate,
            fernet_keys=[fernet_key],
            rate_limit=RateLimit(max_failures=1, window=timedelta(minutes=10)),
        ),
        list_tools=_sample_tools,
    )
    _txn_id, rendered, issued = await _connect(core)
    url = await core.create_manage_url(issued.access_token)
    assert url is not None
    txn = url.split("txn=", 1)[1]
    page = await core.render_manage(txn)
    failed = await core.submit_manage_key(
        txn_id=txn,
        api_key="nope",
        keep_current=False,
        form_csrf=page.csrf_token,
        cookie_csrf=page.csrf_token,
        client_ip="10.0.0.8",
        api_key_in_query=False,
    )
    assert failed.status_code == 401
    limited = await core.submit_manage_key(
        txn_id=txn,
        api_key=NEW_KEY,
        keep_current=False,
        form_csrf=page.csrf_token,
        cookie_csrf=page.csrf_token,
        client_ip="10.0.0.8",
        api_key_in_query=False,
    )
    assert limited.status_code == 429
    assert limited.retry_after is not None
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None and resolved.api_key == API_KEY
    assert NEW_KEY not in calls


async def test_new_tools_default_read_on_and_write_off_on_the_manage_page(fernet_key: str) -> None:
    extra = {"on": False}

    async def tools() -> list[dict[str, str]]:
        rows = await _sample_tools()
        if extra["on"]:
            rows.append({"name": "search_docs", "description": "Search the docs."})
            rows.append({"name": "purge_all", "description": "Delete everything."})
        return rows

    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=_accept_either,
            fernet_keys=[fernet_key],
        ),
        list_tools=tools,
    )
    _txn_id, _rendered, issued = await _connect(core)
    extra["on"] = True
    url = await core.create_manage_url(issued.access_token)
    assert url is not None
    txn = url.split("txn=", 1)[1]
    page = await core.render_manage(txn)
    continued = await core.submit_manage_key(
        txn_id=txn,
        api_key="",
        keep_current=True,
        form_csrf=page.csrf_token,
        cookie_csrf=page.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert continued.html is not None
    assert _checked(continued.html, "lookup_item")
    assert not _checked(continued.html, "remove_item")
    assert _checked(continued.html, "search_docs")
    assert not _checked(continued.html, "purge_all")
    assert API_KEY not in continued.html


def _accept_either(api_key: str) -> None:
    if api_key not in {API_KEY, NEW_KEY}:
        raise ValueError("rejected")


def _checked(html: str, name: str) -> bool:
    return "checked" in html.split(f'value="{name}"', 1)[1].split(">", 1)[0]


def _secrets(core: OAuthCore) -> list[str]:
    store = core.store
    assert isinstance(store, MemoryStore)
    return [record.secret for record in list(store._access.values()) + list(store._refresh.values())]


async def _issued(fernet_key: str, *, option_a: bool) -> tuple[OAuthCore, object]:
    store = MemoryStore() if option_a else None
    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=_accept_either,
            fernet_keys=[fernet_key],
            token_store=store,
        ),
        list_tools=_sample_tools,
    )
    _txn_id, _rendered, issued = await _connect(core)
    return core, issued


async def _connect(core: OAuthCore) -> tuple[str, object, object]:
    txn = await _txn(core)
    rendered = await core.render_connect(txn)
    listed = await core.submit_key(
        txn_id=txn,
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert listed.status_code == 200
    saved = await core.submit_permissions(
        txn_id=txn,
        enabled_tools=["lookup_item"],
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert saved.redirect_url is not None
    code = saved.redirect_url.split("code=", 1)[1].split("&", 1)[0]
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier=VERIFIER,
        redirect_uri="http://127.0.0.1:9/callback",
    )
    return txn, rendered, issued


async def _keep_key_and_enable_remove(core: OAuthCore, access_token: str) -> None:
    url = await core.create_manage_url(access_token)
    assert url is not None
    txn = url.split("txn=", 1)[1]
    rendered = await core.render_manage(txn)
    assert rendered.html is not None
    assert "Keep current API key" in rendered.html
    assert API_KEY not in rendered.html
    assert access_token not in rendered.html
    continued = await core.submit_manage_key(
        txn_id=txn,
        api_key=None,
        keep_current=True,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert continued.status_code == 200
    assert continued.html is not None
    assert _checked(continued.html, "lookup_item")
    assert not _checked(continued.html, "remove_item")
    assert API_KEY not in continued.html
    done = await core.submit_manage_permissions(
        txn_id=txn,
        enabled_tools=["lookup_item", "remove_item"],
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert done.html is not None and MANAGE_UPDATED in done.html


async def _replace_key_keep_permissions(core: OAuthCore, access_token: str) -> None:
    url = await core.create_manage_url(access_token)
    assert url is not None
    txn = url.split("txn=", 1)[1]
    rendered = await core.render_manage(txn)
    continued = await core.submit_manage_key(
        txn_id=txn,
        api_key=NEW_KEY,
        keep_current=False,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert continued.html is not None and NEW_KEY not in continued.html
    done = await core.submit_manage_permissions(
        txn_id=txn,
        enabled_tools=["lookup_item"],
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert done.html is not None and MANAGE_UPDATED in done.html
