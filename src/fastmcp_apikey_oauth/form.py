"""HTML for ``GET /connect`` and ``POST /connect``.

Every interpolated value is HTML-escaped. There is no raw HTML slot. An optional
nonce-scoped script toggles a whole Read or Write category; the form still
submits without JavaScript because each tool has its own checkbox.
"""

from __future__ import annotations

from collections.abc import Sequence
from html import escape

from fastmcp_apikey_oauth.config import FormOptions
from fastmcp_apikey_oauth.permissions import MANAGE_TOOL_NAME, ToolInfo, ToolPermissionPolicy, default_policy
from fastmcp_apikey_oauth.urls import is_loopback_host

SIGN_IN_EXPIRED = "Sign-in expired. Start the connection again from your MCP client."
KEY_REJECTED = "The API key was not accepted."
RATE_LIMITED = "Too many attempts. Try again later."
LOOPBACK_WARNING = (
    "Warning: the redirect host is loopback (localhost, 127.0.0.1, or ::1). "
    "Only continue if you started this sign-in from your own MCP client."
)
STDIO_KEYCHAIN_NOTICE = (
    "The key is saved in the OS keychain and passed only to the child process environment. "
    "It is not written to mcp.json."
)
STDIO_CONNECTED = "Connected — you can close this tab"
EMPTY_API_KEY = "Enter an API key."
UPDATE_KEY_REQUIRED = "Enter an API key, or keep the stored key."
PROBE_FAILED = "The MCP server could not be started or did not list tools. Check the key and try again."
PROBE_TIMEOUT = (
    "The MCP server timed out starting up. Raise --probe-timeout and try again. Check the key if the timeout continues."
)
TOOLS_UNAVAILABLE = "Could not list tools. Try again."
PERMISSIONS_TITLE = "Choose tool permissions"
PERMISSIONS_INSTRUCTIONS = (
    "Read tools start enabled. Write tools start disabled. Change a category or an individual tool, then save."
)
UPDATE_PERMISSIONS_INSTRUCTIONS = (
    "Your saved choices are already checked. A tool that was not in that saved list starts enabled when it is "
    "Read and disabled when it is Write. Change a category or an individual tool, then save."
)
MANAGE_UPDATED = "Updated — you can close this tab"
MANAGE_EXPIRED = "This update link has expired or was already used. Ask your MCP client for a new one."
STDIO_KEEP_KEY = "Keep stored API key"
HTTP_KEEP_KEY = "Keep current API key"
STDIO_UPDATE_HINT = (
    "Leave a field blank, or keep its box checked, to keep that stored key. Enter a new key to replace it. "
    "Stored keys are not shown."
)
HTTP_UPDATE_HINT = (
    "Leave the field blank, or keep the box checked, to keep the current API key. "
    "Enter a new key to replace it. The current key is not shown."
)

_BASE_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


def security_headers(*, nonce: str | None = None) -> dict[str, str]:
    """Headers required on every ``/connect`` and ``/manage`` response."""

    script = f"script-src 'nonce-{nonce}'" if nonce else "script-src 'none'"
    headers = dict(_BASE_HEADERS)
    headers["Content-Security-Policy"] = (
        f"default-src 'none'; style-src 'unsafe-inline'; {script}; "
        "img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    return headers


def message_page(text: str, *, title: str = "Connect an API key") -> str:
    """A page with one escaped sentence and no form."""

    return _document(title, f"<p>{escape(text)}</p>")


def stdio_connect_page(
    *,
    service_name: str,
    env_var: str | Sequence[str],
    command: str,
    csrf_token: str,
    error: str | None = None,
    allow_keep: bool = False,
    stored_env_vars: Sequence[str] = (),
) -> str:
    """Password form for the stdio launcher. Each key is a POST field.

    When ``allow_keep`` is set, a stored variable can be left blank. The
    password input is not filled with the stored key.
    """

    env_vars = [env_var] if isinstance(env_var, str) else list(env_var)
    stored = set(stored_env_vars)
    error_html = f"<p class='error'>{escape(error)}</p>" if error else ""
    fields: list[str] = []
    for index, name in enumerate(env_vars):
        field_name = "api_key" if index == 0 else f"api_key__{name}"
        keep_name = "keep_api_key" if index == 0 else f"keep_api_key__{name}"
        can_keep = allow_keep and name in stored
        required = "" if can_keep else " required"
        keep_box = ""
        if can_keep:
            keep_box = (
                "<label class='keep'>"
                f'<input type="checkbox" name="{escape(keep_name, quote=True)}" value="yes" checked> '
                f"{escape(STDIO_KEEP_KEY)}"
                "</label>"
            )
        fields.append(
            "<label>"
            f"{escape(name)}"
            f'<input type="password" name="{escape(field_name, quote=True)}" autocomplete="off"{required}>'
            "</label>"
            f"{keep_box}"
        )
    env_label = ", ".join(env_vars)
    title = "Update an API key" if allow_keep else "Connect an API key"
    hint = f"<p>{escape(STDIO_UPDATE_HINT)}</p>" if allow_keep else ""
    body = f"""
{error_html}
<h1>{escape(title)}</h1>
<p>{escape(STDIO_KEYCHAIN_NOTICE)}</p>
<p>Service: {escape(service_name)}</p>
<p>Command: {escape(command)}</p>
<p>Environment variable: {escape(env_label)}</p>
{hint}
<form method="post" action="/connect">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  <input type="hidden" name="step" value="key">
  {"".join(fields)}
  <button type="submit">Test and continue</button>
</form>
"""
    return _document(title, body)


def stdio_connected_page() -> str:
    """Confirmation after the stdio launcher stores a key."""

    return message_page(STDIO_CONNECTED)


def connect_page(
    *,
    form: FormOptions,
    txn_id: str,
    csrf_token: str,
    client_name: str | None,
    redirect_uri: str,
    error: str | None = None,
    two_step: bool = False,
) -> str:
    """Password form. The key is a POST field. ``txn`` is not the key."""

    from fastmcp_apikey_oauth.urls import redirect_host

    host = redirect_host(redirect_uri)
    name = client_name or "MCP client"
    error_html = f"<p class='error'>{escape(error)}</p>" if error else ""
    warning = ""
    if is_loopback_host(host):
        warning = f"<p class='warning'>{escape(LOOPBACK_WARNING)}</p>"
    submit = "Test and continue" if two_step else form.submit_label
    step = '<input type="hidden" name="step" value="key">' if two_step else ""
    body = f"""
{error_html}
<h1>{escape(form.title)}</h1>
<p>{escape(form.instructions)}</p>
<p>Client: {escape(name)}</p>
<p>Redirect host: {escape(host)}</p>
{warning}
<form method="post" action="/connect">
  <input type="hidden" name="txn" value="{escape(txn_id, quote=True)}">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  {step}
  <label>{escape(form.key_label)}
    <input type="password" name="api_key" autocomplete="off" required>
  </label>
  <button type="submit">{escape(submit)}</button>
</form>
"""
    return _document(form.title, body)


def permissions_page(
    *,
    tools: Sequence[ToolInfo],
    csrf_token: str,
    nonce: str,
    txn_id: str | None = None,
    client_name: str | None = None,
    redirect_uri: str | None = None,
    policy: ToolPermissionPolicy | None = None,
    error: str | None = None,
    stdio: bool = False,
    action: str = "/connect",
    instructions: str | None = None,
) -> str:
    """Step 2: Read and Write tool checkboxes. The API key is not in this HTML."""

    visible = [tool for tool in tools if tool.name != MANAGE_TOOL_NAME]
    chosen = policy if policy is not None else default_policy(visible)
    error_html = f"<p class='error'>{escape(error)}</p>" if error else ""
    guidance = instructions if instructions is not None else PERMISSIONS_INSTRUCTIONS
    meta = ""
    if client_name:
        meta += f"<p>Client: {escape(client_name)}</p>"
    if redirect_uri:
        from fastmcp_apikey_oauth.urls import redirect_host

        meta += f"<p>Redirect host: {escape(redirect_host(redirect_uri))}</p>"
    txn_field = ""
    if txn_id is not None:
        txn_field = f'<input type="hidden" name="txn" value="{escape(txn_id, quote=True)}">'
    read_tools = [tool for tool in visible if tool.category == "read"]
    write_tools = [tool for tool in visible if tool.category == "write"]
    body = f"""
{error_html}
<h1>{escape(PERMISSIONS_TITLE)}</h1>
<p>{escape(guidance)}</p>
{meta}
<form method="post" action="{escape(action, quote=True)}" id="permissions-form">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  <input type="hidden" name="step" value="permissions">
  {txn_field}
  {_category_section("read", "Read", read_tools, chosen)}
  {_category_section("write", "Write", write_tools, chosen)}
  <button type="submit">Save</button>
</form>
"""
    _ = stdio
    return _document(PERMISSIONS_TITLE, body, nonce=nonce)


def manage_key_page(
    *,
    txn_id: str,
    csrf_token: str,
    error: str | None = None,
    two_step: bool = False,
) -> str:
    """Key step for ``/manage``. The current key is not copied into the page."""

    error_html = f"<p class='error'>{escape(error)}</p>" if error else ""
    submit = "Continue to permissions" if two_step else "Save"
    body = f"""
{error_html}
<h1>Update an API key</h1>
<p>{escape(HTTP_UPDATE_HINT)}</p>
<form method="post" action="/manage">
  <input type="hidden" name="txn" value="{escape(txn_id, quote=True)}">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  <input type="hidden" name="step" value="key">
  <label class="keep">
    <input type="checkbox" name="keep_api_key" value="yes" checked> {escape(HTTP_KEEP_KEY)}
  </label>
  <label>API key
    <input type="password" name="api_key" autocomplete="off">
  </label>
  <button type="submit">{escape(submit)}</button>
</form>
"""
    return _document("Update an API key", body)


def updated_page() -> str:
    """Confirmation after an in-place key or permission update."""

    return _document("Updated", f"<p>{escape(MANAGE_UPDATED)}</p>")


def _category_section(
    category: str,
    label: str,
    tools: Sequence[ToolInfo],
    policy: ToolPermissionPolicy,
) -> str:
    all_on = bool(tools) and all(policy.allows(tool.name) for tool in tools)
    checked = " checked" if all_on else ""
    rows = []
    if not tools:
        rows.append(f"<p>No {escape(label.lower())} tools were listed.</p>")
    for tool in tools:
        tool_checked = " checked" if policy.allows(tool.name) else ""
        description = f" — {escape(tool.description)}" if tool.description else ""
        rows.append(
            "<label class='tool'>"
            f'<input type="checkbox" name="tool" value="{escape(tool.name, quote=True)}"'
            f' data-category="{escape(category, quote=True)}"{tool_checked}> '
            f"<strong>{escape(tool.name)}</strong>{description}"
            "</label>"
        )
    return (
        f"<fieldset data-category='{escape(category, quote=True)}'>"
        f"<legend>{escape(label)}</legend>"
        f"<label class='category'><input type='checkbox' class='category-toggle' "
        f"data-category='{escape(category, quote=True)}'{checked}> Enable all {escape(label.lower())} tools</label>"
        f"{''.join(rows)}"
        "</fieldset>"
    )


def _document(title: str, body: str, *, nonce: str | None = None) -> str:
    style = (
        "<style>"
        "body{font-family:sans-serif;max-width:42rem;margin:2rem auto;padding:0 1rem;line-height:1.45}"
        "label{display:block;margin:0.45rem 0}"
        "fieldset{margin:1rem 0;padding:0.75rem 1rem}"
        "button{margin-top:1rem;padding:0.4rem 0.9rem}"
        ".error{color:#9a3412}"
        ".warning{color:#9a3412}"
        "</style>"
    )
    script = ""
    if nonce:
        script = (
            f'<script nonce="{escape(nonce, quote=True)}">'
            "(function(){"
            "function boxes(cat){return document.querySelectorAll('input[name=tool][data-category=\"'+cat+'\"]');}"
            "document.querySelectorAll('.category-toggle').forEach(function(toggle){"
            "toggle.addEventListener('change',function(){"
            "boxes(toggle.getAttribute('data-category')).forEach(function(box){box.checked=toggle.checked;});"
            "});"
            "});"
            "document.querySelectorAll('input[name=tool]').forEach(function(box){"
            "box.addEventListener('change',function(){"
            "var cat=box.getAttribute('data-category');"
            "var toggle=document.querySelector('.category-toggle[data-category=\"'+cat+'\"]');"
            "if(!toggle)return;"
            "var all=true;boxes(cat).forEach(function(item){if(!item.checked)all=false;});"
            "toggle.checked=all;"
            "});"
            "});"
            "})();"
            "</script>"
        )
    return (
        "<!DOCTYPE html>"
        '<html lang="en"><head><meta charset="utf-8">'
        f"<title>{escape(title)}</title>"
        '<meta name="referrer" content="no-referrer">'
        f"{style}"
        "</head><body>"
        f"{body}"
        f"{script}"
        "</body></html>"
    )
