from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

from tests.conftest import API_KEY, BASE_URL

from fastmcp_apikey_oauth.config import parse_provider_args
from fastmcp_apikey_oauth.core import OAuthCore, pkce_s256
from fastmcp_apikey_oauth.permissions import (
    ToolInfo,
    ToolPermissionPolicy,
    classify_tool,
    default_policy,
    enabled_names_from_form,
    filter_listed_tools,
    normalize_tools,
    policy_from_selection,
)
from fastmcp_apikey_oauth.store import MemoryStore


def test_annotations_win_over_the_name() -> None:
    assert classify_tool("delete_all", {"readOnlyHint": True}) == "read"
    assert classify_tool("get_user", {"readOnlyHint": False}) == "write"
    assert classify_tool("get_user", {"destructiveHint": True}) == "write"
    assert classify_tool("delete_all", {"readOnlyHint": True, "destructiveHint": True}) == "read"


def test_name_heuristic_and_unknown_fail_closed() -> None:
    read_names = [
        "get_user",
        "listTools",
        "read-file",
        "search",
        "findOne",
        "fetch_page",
        "query",
        "describe_server",
        "show",
        "check_health",
        "status",
        "count_rows",
        "inspect_schema",
        "lookup",
        "view_item",
        "verify_token",
        "resolve_name",
    ]
    for name in read_names:
        assert classify_tool(name) == "read", name
    for name in ("delete_user", "create_item", "update_row", "mystery", "forget", "run_job"):
        assert classify_tool(name) == "write"
    assert classify_tool("GetSomething") == "read"
    assert classify_tool("") == "write"


def test_normalize_dedupes_and_classifies_objects() -> None:
    class Tool:
        def __init__(self, name: str, description: str, annotations: object = None) -> None:
            self.name = name
            self.description = description
            self.annotations = annotations

    tools = normalize_tools(
        [
            Tool("lookup_item", "Look up"),
            {"name": "lookup_item", "description": "duplicate"},
            {"name": "remove_item", "description": "Remove", "annotations": {"destructiveHint": True}},
            Tool("list_secret", "Listed but mutating", {"read_only_hint": False}),
            {"name": "", "description": "nope"},
        ]
    )
    assert [tool.category for tool in tools] == ["read", "write", "write"]
    assert tools[0].description == "Look up"


def test_default_policy_enables_read_and_denies_write_and_unknown() -> None:
    tools = [
        ToolInfo("lookup_item", "Look up", "read"),
        ToolInfo("remove_item", "Remove", "write"),
    ]
    policy = default_policy(tools)
    assert policy.allows("lookup_item")
    assert not policy.allows("remove_item")
    assert not policy.allows("brand_new_tool")
    selected = enabled_names_from_form(["lookup_item", "not-a-tool", "lookup_item"], tools)
    saved = policy_from_selection(tools, selected)
    assert saved.allows("lookup_item")
    assert not saved.allows("remove_item")
    listed = filter_listed_tools(
        [{"name": "lookup_item"}, {"name": "remove_item"}, {"name": "brand_new_tool"}],
        saved,
    )
    assert listed == [{"name": "lookup_item"}]
    assert filter_listed_tools([{"name": "remove_item"}], None) == [{"name": "remove_item"}]


async def test_two_step_connect_stores_permissions_on_access_and_refresh(fernet_key: str) -> None:
    core = _permission_core(fernet_key)
    txn = await _txn(core)
    rendered = await core.render_connect(txn)
    assert "Test and continue" in rendered.html
    listed = await core.submit_key(
        txn_id=txn,
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert listed.status_code == 200
    assert listed.html is not None
    assert API_KEY not in listed.html
    assert 'value="lookup_item"' in listed.html
    assert "checked" in listed.html.split('value="lookup_item"', 1)[1].split(">", 1)[0]
    assert "checked" not in listed.html.split('value="remove_item"', 1)[1].split(">", 1)[0]
    pending = await core.store.get_transaction(txn)
    assert pending is not None
    assert pending.pending_secret is not None
    assert API_KEY not in pending.pending_secret
    saved = await core.submit_permissions(
        txn_id=txn,
        enabled_tools=["lookup_item", "not-a-tool"],
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert saved.redirect_url is not None
    assert API_KEY not in saved.redirect_url
    code = parse_qs(urlparse(saved.redirect_url).query)["code"][0]
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier="verifier-value-which-is-long-enough",
        redirect_uri="http://127.0.0.1:9/callback",
    )
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None
    assert resolved.api_key == API_KEY
    assert resolved.tool_permissions is not None
    assert resolved.tool_permissions.allows("lookup_item")
    assert not resolved.tool_permissions.allows("remove_item")
    assert not resolved.tool_permissions.allows("future_tool")
    refreshed = await core.exchange_refresh(
        refresh_token=issued.refresh_token,
        client_id="client",
        scopes=["openid"],
    )
    rotated = await core.resolve_bearer(refreshed.access_token)
    assert rotated is not None
    assert rotated.tool_permissions is not None
    assert rotated.tool_permissions.allows("lookup_item")
    assert not rotated.tool_permissions.allows("remove_item")
    assert API_KEY not in issued.access_token
    assert API_KEY not in refreshed.access_token


async def test_option_a_refresh_keeps_the_saved_policy(fernet_key: str) -> None:
    store = MemoryStore()
    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=_validate,
            fernet_keys=[fernet_key],
            token_store=store,
        ),
        list_tools=_sample_tools,
    )
    txn = await _txn(core)
    rendered = await core.render_connect(txn)
    await core.submit_key(
        txn_id=txn,
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    saved = await core.submit_permissions(
        txn_id=txn,
        enabled_tools=["lookup_item"],
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert saved.redirect_url is not None
    code = parse_qs(urlparse(saved.redirect_url).query)["code"][0]
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier="verifier-value-which-is-long-enough",
        redirect_uri="http://127.0.0.1:9/callback",
    )
    refreshed = await core.exchange_refresh(
        refresh_token=issued.refresh_token,
        client_id="client",
        scopes=["openid"],
    )
    resolved = await core.resolve_bearer(refreshed.access_token)
    assert resolved is not None
    assert resolved.tool_permissions is not None
    assert resolved.tool_permissions.allows("lookup_item")
    assert not resolved.tool_permissions.allows("remove_item")
    assert API_KEY not in json.dumps([record.secret for record in store._access.values()])


async def test_tool_listing_failure_does_not_keep_the_key(fernet_key: str) -> None:
    def explode() -> None:
        raise RuntimeError(API_KEY)

    core = _permission_core(fernet_key, list_tools=explode)
    txn = await _txn(core)
    rendered = await core.render_connect(txn)
    failed = await core.submit_key(
        txn_id=txn,
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert failed.status_code == 502
    assert failed.html is not None
    assert API_KEY not in failed.html
    pending = await core.store.get_transaction(txn)
    assert pending is not None
    assert pending.pending_secret is None


async def test_one_step_connect_without_a_tool_source(fernet_key: str) -> None:
    core = OAuthCore(
        parse_provider_args(
            base_url=BASE_URL,
            validate_key=_validate,
            fernet_keys=[fernet_key],
        )
    )
    txn = await _txn(core)
    rendered = await core.render_connect(txn)
    assert "Choose tool permissions" not in rendered.html
    saved = await core.submit_key(
        txn_id=txn,
        api_key=API_KEY,
        form_csrf=rendered.csrf_token,
        cookie_csrf=rendered.csrf_token,
        client_ip="127.0.0.1",
        api_key_in_query=False,
    )
    assert saved.status_code == 302
    assert saved.redirect_url is not None
    code = parse_qs(urlparse(saved.redirect_url).query)["code"][0]
    issued = await core.exchange_code(
        code=code,
        client_id="client",
        code_verifier="verifier-value-which-is-long-enough",
        redirect_uri="http://127.0.0.1:9/callback",
    )
    resolved = await core.resolve_bearer(issued.access_token)
    assert resolved is not None
    assert resolved.tool_permissions is None


def _validate(api_key: str) -> None:
    if api_key != API_KEY:
        raise ValueError("rejected")


async def _sample_tools() -> list[dict[str, str]]:
    return [
        {"name": "lookup_item", "description": "Look up one item."},
        {"name": "remove_item", "description": "Remove one item."},
    ]


def _permission_core(fernet_key: str, list_tools: object | None = None) -> OAuthCore:
    source = _sample_tools if list_tools is None else list_tools
    return OAuthCore(
        parse_provider_args(base_url=BASE_URL, validate_key=_validate, fernet_keys=[fernet_key]),
        list_tools=source,  # type: ignore[arg-type]
    )


async def _txn(core: OAuthCore) -> str:
    url = await core.begin_authorization(
        client_id="client",
        client_name="Catalog",
        redirect_uri="http://127.0.0.1:9/callback",
        registered_redirects=["http://127.0.0.1:9/callback"],
        redirect_uri_provided_explicitly=True,
        state="state-1",
        code_challenge=pkce_s256("verifier-value-which-is-long-enough"),
        code_challenge_method="S256",
        resource=BASE_URL + "/mcp",
        scopes=["openid"],
    )
    return url.split("txn=", 1)[1]


def test_policy_round_trip_ignores_garbage() -> None:
    policy = ToolPermissionPolicy(
        allow_read=True,
        allow_write=False,
        tools={"lookup_item": True, "remove_item": False},
        known=("lookup_item", "remove_item"),
    )
    restored = ToolPermissionPolicy.from_json(policy.to_json())
    assert restored == policy
    assert ToolPermissionPolicy.from_json("not-json") is None
    assert ToolPermissionPolicy.from_json(None) is None
