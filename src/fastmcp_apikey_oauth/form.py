"""HTML for ``GET /connect`` and ``POST /connect``. No raw HTML slot, no scripts."""

from __future__ import annotations

from html import escape

from fastmcp_apikey_oauth.config import FormOptions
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

_SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
}


def security_headers() -> dict[str, str]:
    """Headers required on every ``/connect`` response."""

    return dict(_SECURITY_HEADERS)


def message_page(text: str) -> str:
    """A page with one escaped sentence and no form."""

    return _document("Connect an API key", f"<p>{escape(text)}</p>")


def stdio_connect_page(
    *,
    service_name: str,
    env_var: str,
    command: str,
    csrf_token: str,
    error: str | None = None,
) -> str:
    """Password form for the stdio launcher. The key is a POST field."""

    error_html = f"<p class='error'>{escape(error)}</p>" if error else ""
    body = f"""
{error_html}
<h1>Connect an API key</h1>
<p>{escape(STDIO_KEYCHAIN_NOTICE)}</p>
<p>Service: {escape(service_name)}</p>
<p>Command: {escape(command)}</p>
<p>Environment variable: {escape(env_var)}</p>
<form method="post" action="/connect">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  <label>API key
    <input type="password" name="api_key" autocomplete="off" required>
  </label>
  <button type="submit">Connect</button>
</form>
"""
    return _document("Connect an API key", body)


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
) -> str:
    """Password form. The key is a POST field. ``txn`` is not the key."""

    from fastmcp_apikey_oauth.urls import redirect_host

    host = redirect_host(redirect_uri)
    name = client_name or "MCP client"
    error_html = f"<p class='error'>{escape(error)}</p>" if error else ""
    warning = ""
    if is_loopback_host(host):
        warning = f"<p class='warning'>{escape(LOOPBACK_WARNING)}</p>"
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
  <label>{escape(form.key_label)}
    <input type="password" name="api_key" autocomplete="off" required>
  </label>
  <button type="submit">{escape(form.submit_label)}</button>
</form>
"""
    return _document(form.title, body)


def _document(title: str, body: str) -> str:
    return (
        "<!DOCTYPE html>"
        '<html lang="en"><head><meta charset="utf-8">'
        f"<title>{escape(title)}</title>"
        '<meta name="referrer" content="no-referrer">'
        "</head><body>"
        f"{body}"
        "</body></html>"
    )
