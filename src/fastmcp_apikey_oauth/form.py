"""HTML for ``GET /connect`` and ``POST /connect``.

Every interpolated value is HTML-escaped. There is no raw HTML slot. A
nonce-scoped script toggles secret visibility, category checkboxes, and the
in-place Step 1 probe. The form still submits without JavaScript because each
tool has its own checkbox and the POST handlers keep an HTML fallback.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from html import escape
from typing import Any

from fastmcp_apikey_oauth.config import FormOptions
from fastmcp_apikey_oauth.permissions import (
    MANAGE_TOOL_NAME,
    ToolInfo,
    ToolPermissionPolicy,
    default_policy,
)
from fastmcp_apikey_oauth.urls import is_loopback_host

SIGN_IN_EXPIRED = "Sign-in expired. Start the connection again from your MCP client."
KEY_REJECTED = "The API key was not accepted."
RATE_LIMITED = "Too many attempts. Try again later."
LOOPBACK_WARNING = (
    "Warning: the redirect host is loopback (localhost, 127.0.0.1, or ::1). "
    "Only continue if you started this sign-in from your own MCP client."
)
REMOTE_REDIRECT_WARNING = (
    "The authorization code will be sent to {host}. Only continue if you started this sign-in and recognize that host."
)
STDIO_KEYCHAIN_NOTICE = (
    "The key is saved in the OS keychain and passed only to the child process environment. "
    "It is not written to mcp.json."
)
PROXY_KEYCHAIN_NOTICE = (
    "The key is saved in the OS keychain and sent only as the configured header to the remote MCP server. "
    "It is not written to mcp.json."
)
STDIO_CONNECTED = "Connected — you can close this tab"
STDIO_UPDATED = "Updated — you can close this tab"
CONNECT_PAGE_DENIED = "Open the connect URL printed by the launcher."
LOOPBACK_HOST_REQUIRED = "This page only accepts a loopback Host."
EMPTY_API_KEY = "Enter an API key."
UPDATE_KEY_REQUIRED = "Enter an API key, or keep the stored key."
UPDATE_RESTART_FAILED = (
    "The MCP server could not be restarted with the new credentials. The previous key was kept. Try again."
)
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
PROBE_LOADING = "Testing connection & discovering tools..."
BACK_TO_KEYS = "Back to API keys"

_BASE_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}

LOGO_SVG = """<svg class="logo" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"
 role="img" aria-label="fastmcp-apikey-oauth" width="40" height="40">
  <defs>
    <linearGradient id="fmcp-logo-grad" x1="10" y1="4" x2="54" y2="60"
     gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#22d3ee"/>
      <stop offset="1" stop-color="#6366f1"/>
    </linearGradient>
    <linearGradient id="fmcp-logo-key" x1="24" y1="22" x2="42" y2="46"
     gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#ecfeff"/>
      <stop offset="1" stop-color="#a5b4fc"/>
    </linearGradient>
  </defs>
  <path fill="url(#fmcp-logo-grad)"
   d="M32 3.5 54.5 12v17.2c0 13.6-9.2 24.2-22.5 29.3C18.7 53.4 9.5 42.8 9.5 29.2V12L32 3.5Z"/>
  <path fill="#0b1220"
   d="M32 8.2 50 14.8v14.2c0 11.1-7.4 19.8-18 24.1-10.6-4.3-18-13-18-24.1V14.8L32 8.2Z"/>
  <circle cx="27.2" cy="27.4" r="6.1" fill="none" stroke="url(#fmcp-logo-key)" stroke-width="3.1"/>
  <circle cx="27.2" cy="27.4" r="2.15" fill="url(#fmcp-logo-key)"/>
  <path fill="url(#fmcp-logo-key)"
   d="M32.4 29.6h13.1c.7 0 1.2.5 1.2 1.2v2.1c0 .7-.5 1.2-1.2 1.2h-2.1v2.4
      c0 .6-.5 1.1-1.1 1.1h-2.2c-.6 0-1.1-.5-1.1-1.1v-2.4h-6.6c-.7 0-1.2-.5-1.2-1.2v-2.1
      c0-.7.5-1.2 1.2-1.2Z"/>
</svg>"""

_EYE_SVG = (
    '<svg class="icon-eye" viewBox="0 0 24 24" aria-hidden="true" width="18" height="18">'
    '<path fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
    'stroke-linejoin="round" d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/>'
    '<circle cx="12" cy="12" r="2.6" fill="none" stroke="currentColor" stroke-width="1.8"/>'
    "</svg>"
)
_EYE_OFF_SVG = (
    '<svg class="icon-eye-off" viewBox="0 0 24 24" aria-hidden="true" width="18" height="18">'
    '<path fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
    'stroke-linejoin="round" d="M3 3l18 18M10.6 10.6A2.6 2.6 0 0 0 12 14.6a2.6 2.6 0 0 0 2.5-1.9M9.9 '
    "5.7A10.4 10.4 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a16.6 16.6 0 0 1-3.2 3.8M6.1 6.1A16.4 16.4 0 0 0 "
    '2.5 12S6 18.5 12 18.5c1.3 0 2.5-.3 3.6-.8"/>'
    "</svg>"
)

_STYLE = """
:root{
  --bg:#0b0f17;--card:#121826;--line:rgba(148, 163, 184, 0.16);--text:#f8fafc;--muted:#94a3b8;
  --accent:#22d3ee;--accent-2:#6366f1;--ok:#34d399;--err:#fb7185;--warn:#fbbf24;
  --read:#67e8f9;--write:#c4b5fd;--focus:rgba(34,211,238,.45);
  --sans:"Inter", ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --mono:"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{
  font-family:var(--sans);color:var(--text);line-height:1.5;
  background:
    radial-gradient(1200px 480px at 12% -10%,rgba(34,211,238,.16),transparent 55%),
    radial-gradient(900px 420px at 100% 0%,rgba(99,102,241,.18),transparent 50%),
    var(--bg);
}
.shell{max-width:42rem;margin:0 auto;padding:1.5rem 1rem 2.5rem}
.card{
  background:var(--card);border:1px solid var(--line);border-radius:18px;
  padding:1.35rem 1.25rem 1.45rem;box-shadow:0 18px 50px rgba(0,0,0,.35);
}
.brand{display:flex;align-items:center;gap:.8rem;margin:0 0 1.15rem}
.logo{flex:0 0 auto;display:block}
.brand-name{margin:0;font-size:.78rem;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.brand-sub{margin:.1rem 0 0;font-size:1.02rem;font-weight:650}
h1{margin:0 0 .55rem;font-size:1.45rem;letter-spacing:-.03em;line-height:1.25}
p{margin:.45rem 0;color:var(--text)}
.muted,.meta{color:var(--muted)}
.mono,code,kbd{font-family:var(--mono);font-size:.92em}
.banner{border-radius:12px;padding:.7rem .85rem;margin:0 0 .9rem;border:1px solid var(--line)}
.error,.banner.error{color:#fecdd3;background:rgba(244,63,94,.12);border-color:rgba(251,113,133,.35)}
.warning,.banner.warning{color:#fde68a;background:rgba(245,158,11,.12);border-color:rgba(251,191,36,.32)}
.success,.banner.success{color:#a7f3d0;background:rgba(16,185,129,.12);border-color:rgba(52,211,153,.32)}
label{display:block;margin:.7rem 0 .3rem;color:var(--text);font-weight:560}
.keep,.tool,.category{display:flex;align-items:flex-start;gap:.55rem;font-weight:450;margin:.45rem 0}
.keep input,.tool input,.category input{margin-top:.2rem;accent-color:var(--accent)}
.secret-field{position:relative;display:flex;align-items:center}
.secret-field input{
  width:100%;padding:.7rem 2.7rem .7rem .8rem;border-radius:12px;border:1px solid var(--line);
  background:#0d1320;color:var(--text);font:inherit;
}
.secret-field input:focus{outline:2px solid var(--focus);border-color:rgba(34,211,238,.55)}
.toggle-secret{
  position:absolute;right:.35rem;top:50%;transform:translateY(-50%);
  border:0;background:transparent;color:var(--muted);padding:.35rem;border-radius:8px;cursor:pointer;
}
.toggle-secret:hover,.toggle-secret:focus-visible{color:var(--text);outline:2px solid var(--focus)}
.toggle-secret .icon-eye-off{display:none}
.toggle-secret[aria-pressed="true"] .icon-eye{display:none}
.toggle-secret[aria-pressed="true"] .icon-eye-off{display:block}
button.primary,button[type="submit"]{
  margin-top:1rem;border:0;border-radius:12px;padding:.7rem 1rem;width:100%;
  font:inherit;font-weight:650;color:#041016;cursor:pointer;
  background:linear-gradient(135deg,var(--accent),var(--accent-2));
}
button[type="submit"]:disabled{opacity:.7;cursor:wait}
button.secondary{
  margin-top:.7rem;width:100%;border-radius:12px;padding:.65rem 1rem;font:inherit;cursor:pointer;
  background:transparent;color:var(--text);border:1px solid var(--line);
}
.loading{display:none;align-items:center;gap:.55rem;margin:.85rem 0 0;color:var(--muted)}
.loading.is-on{display:flex}
.spinner{
  width:1rem;height:1rem;border-radius:50%;border:2px solid rgba(148,163,184,.25);
  border-top-color:var(--accent);animation:spin .7s linear infinite;
}
@keyframes spin{to{transform:rotate(360deg)}}
fieldset{
  margin:1rem 0;padding:.85rem .95rem;border:1px solid var(--line);border-radius:14px;background:#0e1420;
}
legend{padding:0 .35rem;font-weight:650}
.badge{
  display:inline-block;margin-left:.4rem;padding:.08rem .45rem;border-radius:999px;
  font-size:.72rem;letter-spacing:.04em;text-transform:uppercase;font-weight:700;
}
.badge.read{color:#083344;background:var(--read)}
.badge.write{color:#2e1065;background:var(--write)}
.tool strong{font-family:var(--mono);font-weight:600}
[hidden]{display:none!important}
@media (max-width:520px){
  .shell{padding:1rem .7rem 1.6rem}
  .card{padding:1.05rem .9rem 1.15rem;border-radius:14px}
  h1{font-size:1.25rem}
}
"""

_SCRIPT = r"""
(function(){
function boxes(cat){return document.querySelectorAll('input[name=tool][data-category="'+cat+'"]');}
function bindCategories(root){
  (root||document).querySelectorAll('.category-toggle').forEach(function(toggle){
    toggle.addEventListener('change',function(){
      boxes(toggle.getAttribute('data-category')).forEach(function(box){box.checked=toggle.checked;});
    });
  });
  (root||document).querySelectorAll('input[name=tool]').forEach(function(box){
    box.addEventListener('change',function(){
      var cat=box.getAttribute('data-category');
      var toggle=document.querySelector('.category-toggle[data-category="'+cat+'"]');
      if(!toggle)return;
      var all=true;boxes(cat).forEach(function(item){if(!item.checked)all=false;});
      toggle.checked=all;
    });
  });
}
function bindToggles(){
  document.querySelectorAll('.toggle-secret').forEach(function(btn){
    btn.addEventListener('click',function(){
      var input=document.getElementById(btn.getAttribute('data-target'));
      if(!input)return;
      var show=input.type==='password';
      input.type=show?'text':'password';
      btn.setAttribute('aria-pressed',show?'true':'false');
      btn.setAttribute('aria-label',show?'Hide value':'Show value');
    });
  });
}
function showError(text){
  var banner=document.getElementById('form-error');
  if(!banner)return;
  banner.hidden=false;
  banner.textContent=text||'The API key was not accepted.';
}
function hideError(){
  var banner=document.getElementById('form-error');
  if(!banner)return;
  banner.hidden=true;
  banner.textContent='';
}
function setLoading(form,on){
  var button=form.querySelector('button[type=submit]');
  var loading=document.getElementById('probe-loading');
  if(button){
    button.disabled=!!on;
    if(on){
      button.setAttribute('data-label',button.textContent);
      button.textContent='Testing connection & discovering tools...';
    }else if(button.getAttribute('data-label')){
      button.textContent=button.getAttribute('data-label');
    }
  }
  if(loading){loading.classList.toggle('is-on',!!on);}
}
function el(name,attrs,text){
  var node=document.createElement(name);
  if(attrs){Object.keys(attrs).forEach(function(key){if(attrs[key]!=null)node.setAttribute(key,attrs[key]);});}
  if(text!=null)node.textContent=text;
  return node;
}
function renderTools(host,tools){
  host.textContent='';
  ['read','write'].forEach(function(category){
    var group=(tools||[]).filter(function(tool){return tool.category===category;});
    var fieldset=el('fieldset',{'data-category':category});
    var legend=el('legend',null,category==='read'?'Read':'Write');
    var badge=el('span',{'class':'badge '+category},category==='read'?'Read':'Write');
    legend.appendChild(badge);
    fieldset.appendChild(legend);
    var allOn=group.length>0&&group.every(function(tool){return !!tool.enabled;});
    var catLabel=el('label',{'class':'category'});
    var catBox=el('input',{'type':'checkbox','class':'category-toggle','data-category':category});
    if(allOn)catBox.checked=true;
    catLabel.appendChild(catBox);
    catLabel.appendChild(document.createTextNode(' Enable all '+category+' tools'));
    fieldset.appendChild(catLabel);
    if(!group.length){
      fieldset.appendChild(el('p',{'class':'muted'},'No '+category+' tools were listed.'));
    }
    group.forEach(function(tool){
      var row=el('label',{'class':'tool'});
      var box=el('input',{'type':'checkbox','name':'tool','value':tool.name,'data-category':category});
      if(tool.enabled)box.checked=true;
      row.appendChild(box);
      var strong=el('strong',null,tool.name);
      row.appendChild(strong);
      if(tool.description)row.appendChild(document.createTextNode(' — '+tool.description));
      fieldset.appendChild(row);
    });
    host.appendChild(fieldset);
  });
  bindCategories(host);
}
function showStep(step){
  var key=document.getElementById('step-key');
  var perms=document.getElementById('step-permissions');
  if(key)key.hidden=step!=='key';
  if(perms)perms.hidden=step!=='permissions';
}
function bindAjax(){
  var form=document.querySelector('form[data-ajax="step1"]');
  if(!form)return;
  form.addEventListener('submit',function(event){
    event.preventDefault();
    hideError();
    setLoading(form,true);
    fetch(form.getAttribute('action')||window.location.pathname,{
      method:'POST',
      body:new URLSearchParams(new FormData(form)).toString(),
      credentials:'same-origin',
      headers:{'Accept':'application/json','Content-Type':'application/x-www-form-urlencoded'}
    }).then(function(response){
      return response.json().then(function(payload){return {ok:response.ok,status:response.status,payload:payload};})
        .catch(function(){return {ok:false,status:response.status,payload:{error:'The API key was not accepted.'}};});
    }).then(function(result){
      setLoading(form,false);
      var payload=result.payload||{};
      if(!result.ok||payload.ok===false){
        showError(payload.error||'The API key was not accepted.');
        return;
      }
      var perms=document.getElementById('permissions-form');
      if(perms&&payload.csrf_token){
        var csrf=perms.querySelector('input[name=csrf_token]');
        if(csrf)csrf.value=payload.csrf_token;
      }
      var host=document.getElementById('tool-groups');
      if(host)renderTools(host,payload.tools||[]);
      var instructions=document.getElementById('permissions-instructions');
      if(instructions&&payload.instructions)instructions.textContent=payload.instructions;
      showStep('permissions');
    }).catch(function(){
      setLoading(form,false);
      showError('The API key was not accepted.');
    });
  });
  var back=document.getElementById('back-to-keys');
  if(back){
    back.addEventListener('click',function(){
      hideError();
      showStep('key');
    });
  }
}
bindToggles();
bindCategories(document);
bindAjax();
})();
"""


def security_headers(*, nonce: str | None = None) -> dict[str, str]:
    """Headers required on every ``/connect`` and ``/manage`` response."""

    script = f"script-src 'nonce-{nonce}'" if nonce else "script-src 'none'"
    headers = dict(_BASE_HEADERS)
    headers["Content-Security-Policy"] = (
        f"default-src 'none'; style-src 'unsafe-inline'; {script}; "
        "connect-src 'self'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    return headers


def wants_json_response(accept: str | None) -> bool:
    """True when the client asked for JSON instead of the HTML fallback."""

    if not accept:
        return False
    for part in accept.split(","):
        media = part.split(";", 1)[0].strip().lower()
        if media == "application/json":
            return True
    return False


def error_payload(message: str) -> dict[str, Any]:
    """JSON error body. The message must never contain a secret."""

    return {"ok": False, "error": message}


def _redirect_warning(host: str) -> str:
    if is_loopback_host(host):
        return f"<p class='warning banner warning'>{escape(LOOPBACK_WARNING)}</p>"
    if not host:
        return ""
    text = REMOTE_REDIRECT_WARNING.format(host=host)
    return f"<p class='warning banner warning redirect-host'>{escape(text)}</p>"


def permissions_payload(
    *,
    tools: Sequence[ToolInfo],
    csrf_token: str,
    policy: ToolPermissionPolicy | None = None,
    txn_id: str | None = None,
    action: str = "/connect",
    instructions: str | None = None,
    client_name: str | None = None,
    redirect_host: str | None = None,
) -> dict[str, Any]:
    """JSON Step 2 state. Tool names and descriptions only; never an API key."""

    visible = [tool for tool in tools if tool.name != MANAGE_TOOL_NAME]
    chosen = policy if policy is not None else default_policy(visible)
    grouped = []
    for tool in visible:
        grouped.append(
            {
                "name": tool.name,
                "description": tool.description,
                "category": tool.category,
                "enabled": chosen.allows(tool.name),
            }
        )
    payload: dict[str, Any] = {
        "ok": True,
        "step": "permissions",
        "csrf_token": csrf_token,
        "action": action,
        "instructions": instructions if instructions is not None else PERMISSIONS_INSTRUCTIONS,
        "tools": grouped,
    }
    if txn_id is not None:
        payload["txn"] = txn_id
    if client_name:
        payload["client_name"] = client_name
    if redirect_host:
        payload["redirect_host"] = redirect_host
    return payload


def message_page(text: str, *, title: str = "Connect an API key") -> str:
    """A page with one escaped sentence and no form."""

    kind = "success" if text in {STDIO_CONNECTED, STDIO_UPDATED, MANAGE_UPDATED} else "muted"
    return _document(title, f"<p class='{kind}'>{escape(text)}</p>")


def stdio_connect_page(
    *,
    service_name: str,
    env_var: str | Sequence[str],
    command: str,
    csrf_token: str,
    nonce: str,
    error: str | None = None,
    allow_keep: bool = False,
    stored_env_vars: Sequence[str] = (),
    notice: str | None = None,
    target_label: str = "Command",
    secret_label: str = "Environment variable",
    target_text: str | None = None,
    secret_text: str | None = None,
    txn_id: str | None = None,
    action: str = "/connect",
) -> str:
    """Password form for the stdio launcher. Each key is a POST field.

    When ``allow_keep`` is set, a stored variable can be left blank. The
    password input is not filled with the stored key. ``txn_id`` is the
    launcher capability, not an API key.
    """

    env_vars = [env_var] if isinstance(env_var, str) else list(env_var)
    stored = set(stored_env_vars)
    fields: list[str] = []
    for index, name in enumerate(env_vars):
        field_name = "api_key" if index == 0 else f"api_key__{name}"
        keep_name = "keep_api_key" if index == 0 else f"keep_api_key__{name}"
        can_keep = allow_keep and name in stored
        required = not can_keep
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
            f"<span class='mono'>{escape(name)}</span>"
            f"{_secret_input(field_id=f'secret-{index}', name=field_name, required=required)}"
            "</label>"
            f"{keep_box}"
        )
    env_label = secret_text if secret_text is not None else ", ".join(env_vars)
    shown_target = command if target_text is None else target_text
    shown_notice = STDIO_KEYCHAIN_NOTICE if notice is None else notice
    title = "Update an API key" if allow_keep else "Connect an API key"
    hint = f"<p class='muted'>{escape(STDIO_UPDATE_HINT)}</p>" if allow_keep else ""
    txn_field = ""
    if txn_id is not None:
        txn_field = f'<input type="hidden" name="txn" value="{escape(txn_id, quote=True)}">'
    body = f"""
{_error_banner(error)}
<div id="step-key">
<h1>{escape(title)}</h1>
<p class="muted">{escape(shown_notice)}</p>
<p class="meta">Service: <span class="mono">{escape(service_name)}</span></p>
<p class="meta">{escape(target_label)}: <span class="mono">{escape(shown_target)}</span></p>
<p class="meta">{escape(secret_label)}: <span class="mono">{escape(env_label)}</span></p>
{hint}
<form method="post" action="{escape(action, quote=True)}" data-ajax="step1">
  {txn_field}
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  <input type="hidden" name="step" value="key">
  {"".join(fields)}
  {_loading_html()}
  <button type="submit">Test and continue</button>
</form>
</div>
{_permissions_shell(csrf_token=csrf_token, action=action, txn_id=txn_id)}
"""
    return _document(title, body, nonce=nonce)


def stdio_connected_page() -> str:
    """Confirmation after the stdio launcher stores a key."""

    return message_page(STDIO_CONNECTED)


def stdio_updated_page() -> str:
    """Confirmation after a running stdio session stores replacement credentials."""

    return message_page(STDIO_UPDATED)


def connect_page(
    *,
    form: FormOptions,
    txn_id: str,
    csrf_token: str,
    client_name: str | None,
    redirect_uri: str,
    nonce: str,
    error: str | None = None,
    two_step: bool = False,
) -> str:
    """Password form. The key is a POST field. ``txn`` is not the key."""

    from fastmcp_apikey_oauth.urls import redirect_host

    host = redirect_host(redirect_uri)
    name = client_name or "MCP client"
    warning = _redirect_warning(host)
    submit = "Test and continue" if two_step else form.submit_label
    step = '<input type="hidden" name="step" value="key">' if two_step else ""
    ajax = ' data-ajax="step1"' if two_step else ""
    shell = _permissions_shell(csrf_token=csrf_token, action="/connect", txn_id=txn_id) if two_step else ""
    body = f"""
{_error_banner(error)}
<div id="step-key">
<h1>{escape(form.title)}</h1>
<p class="muted">{escape(form.instructions)}</p>
<p class="meta">Client: {escape(name)}</p>
<p class="meta">Redirect host: {escape(host)}</p>
{warning}
<form method="post" action="/connect"{ajax}>
  <input type="hidden" name="txn" value="{escape(txn_id, quote=True)}">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  {step}
  <label>{escape(form.key_label)}
    {_secret_input(field_id="secret-0", name="api_key", required=True)}
  </label>
  {_loading_html() if two_step else ""}
  <button type="submit">{escape(submit)}</button>
</form>
</div>
{shell}
"""
    return _document(form.title, body, nonce=nonce)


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
    guidance = instructions if instructions is not None else PERMISSIONS_INSTRUCTIONS
    meta = ""
    if client_name:
        meta += f"<p class='meta'>Client: {escape(client_name)}</p>"
    if redirect_uri:
        from fastmcp_apikey_oauth.urls import redirect_host

        host = redirect_host(redirect_uri)
        meta += f"<p class='meta'>Redirect host: {escape(host)}</p>"
        meta += _redirect_warning(host)
    txn_field = ""
    if txn_id is not None:
        txn_field = f'<input type="hidden" name="txn" value="{escape(txn_id, quote=True)}">'
    read_tools = [tool for tool in visible if tool.category == "read"]
    write_tools = [tool for tool in visible if tool.category == "write"]
    _ = stdio
    body = f"""
{_error_banner(error)}
<div id="step-permissions">
<h1>{escape(PERMISSIONS_TITLE)}</h1>
<p class="muted" id="permissions-instructions">{escape(guidance)}</p>
{meta}
<form method="post" action="{escape(action, quote=True)}" id="permissions-form">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  <input type="hidden" name="step" value="permissions">
  {txn_field}
  <div id="tool-groups">
  {_category_section("read", "Read", read_tools, chosen)}
  {_category_section("write", "Write", write_tools, chosen)}
  </div>
  <button type="submit">Save</button>
</form>
</div>
"""
    return _document(PERMISSIONS_TITLE, body, nonce=nonce)


def manage_key_page(
    *,
    txn_id: str,
    csrf_token: str,
    nonce: str,
    error: str | None = None,
    two_step: bool = False,
) -> str:
    """Key step for ``/manage``. The current key is not copied into the page."""

    submit = "Continue to permissions" if two_step else "Save"
    ajax = ' data-ajax="step1"' if two_step else ""
    shell = _permissions_shell(csrf_token=csrf_token, action="/manage", txn_id=txn_id) if two_step else ""
    body = f"""
{_error_banner(error)}
<div id="step-key">
<h1>Update an API key</h1>
<p class="muted">{escape(HTTP_UPDATE_HINT)}</p>
<form method="post" action="/manage"{ajax}>
  <input type="hidden" name="txn" value="{escape(txn_id, quote=True)}">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  <input type="hidden" name="step" value="key">
  <label class="keep">
    <input type="checkbox" name="keep_api_key" value="yes" checked> {escape(HTTP_KEEP_KEY)}
  </label>
  <label>API key
    {_secret_input(field_id="secret-0", name="api_key", required=False)}
  </label>
  {_loading_html() if two_step else ""}
  <button type="submit">{escape(submit)}</button>
</form>
</div>
{shell}
"""
    return _document("Update an API key", body, nonce=nonce)


def updated_page() -> str:
    """Confirmation after an in-place key or permission update."""

    return _document("Updated", f"<p class='success'>{escape(MANAGE_UPDATED)}</p>")


def _secret_input(*, field_id: str, name: str, required: bool) -> str:
    req = " required" if required else ""
    return (
        '<div class="secret-field">'
        f'<input id="{escape(field_id, quote=True)}" type="password" name="{escape(name, quote=True)}" '
        f'autocomplete="off" autocapitalize="off" spellcheck="false"{req}>'
        f'<button type="button" class="toggle-secret" data-target="{escape(field_id, quote=True)}" '
        f'aria-controls="{escape(field_id, quote=True)}" aria-label="Show value" aria-pressed="false">'
        f"{_EYE_SVG}{_EYE_OFF_SVG}"
        "</button></div>"
    )


def _error_banner(error: str | None) -> str:
    if error:
        return f"<p class='error banner error' id='form-error'>{escape(error)}</p>"
    return "<p class='error banner error' id='form-error' hidden></p>"


def _loading_html() -> str:
    return (
        f"<p class='loading' id='probe-loading' role='status' aria-live='polite'>"
        f"<span class='spinner' aria-hidden='true'></span>{escape(PROBE_LOADING)}</p>"
    )


def _permissions_shell(*, csrf_token: str, action: str, txn_id: str | None = None) -> str:
    txn_field = ""
    if txn_id is not None:
        txn_field = f'<input type="hidden" name="txn" value="{escape(txn_id, quote=True)}">'
    return f"""
<div id="step-permissions" hidden>
<h1>{escape(PERMISSIONS_TITLE)}</h1>
<p class="muted" id="permissions-instructions">{escape(PERMISSIONS_INSTRUCTIONS)}</p>
<form method="post" action="{escape(action, quote=True)}" id="permissions-form">
  <input type="hidden" name="csrf_token" value="{escape(csrf_token, quote=True)}">
  <input type="hidden" name="step" value="permissions">
  {txn_field}
  <div id="tool-groups"></div>
  <button type="submit">Save</button>
  <button type="button" class="secondary" id="back-to-keys">{escape(BACK_TO_KEYS)}</button>
</form>
</div>
"""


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
        rows.append(f"<p class='muted'>No {escape(label.lower())} tools were listed.</p>")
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
        f"<legend>{escape(label)}<span class='badge {escape(category, quote=True)}'>{escape(label)}</span></legend>"
        f"<label class='category'><input type='checkbox' class='category-toggle' "
        f"data-category='{escape(category, quote=True)}'{checked}> Enable all {escape(label.lower())} tools</label>"
        f"{''.join(rows)}"
        "</fieldset>"
    )


def _document(title: str, body: str, *, nonce: str | None = None) -> str:
    script = ""
    if nonce:
        script = f'<script nonce="{escape(nonce, quote=True)}">{_SCRIPT}</script>'
    header = (
        '<header class="brand">'
        f"{LOGO_SVG}"
        "<div><p class='brand-name'>fastmcp-apikey-oauth</p>"
        "<p class='brand-sub'>API key sign-in</p></div>"
        "</header>"
    )
    return (
        "<!DOCTYPE html>"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="dark">'
        f"<title>{escape(title)}</title>"
        '<meta name="referrer" content="no-referrer">'
        f"<style>{_STYLE}</style>"
        "</head><body><div class='shell'><div class='card'>"
        f"{header}"
        f"{body}"
        "</div></div>"
        f"{script}"
        "</body></html>"
    )


def json_body_has_secret(payload: Mapping[str, Any], secret: str) -> bool:
    """Return True when ``secret`` appears anywhere in a JSON-ready mapping."""

    if not secret:
        return False
    stack: list[Any] = [payload]
    while stack:
        current = stack.pop()
        if isinstance(current, str) and secret in current:
            return True
        if isinstance(current, Mapping):
            stack.extend(current.values())
        elif isinstance(current, Sequence) and not isinstance(current, str | bytes):
            stack.extend(current)
    return False
