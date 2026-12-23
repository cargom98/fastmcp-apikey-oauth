"""Ephemeral browser prompt and child-process launch for stdio MCP servers.

The wrapper never writes to stdout. MCP stdio uses stdout for JSON-RPC frames.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import webbrowser
from collections.abc import Callable, Mapping, Sequence
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import FrameType
from typing import IO, Any
from urllib.parse import parse_qs, urlencode, urlsplit

from fastmcp_apikey_oauth.form import (
    CONNECT_PAGE_DENIED,
    EMPTY_API_KEY,
    KEY_REJECTED,
    LOOPBACK_HOST_REQUIRED,
    PROBE_FAILED,
    PROBE_TIMEOUT,
    UPDATE_KEY_REQUIRED,
    UPDATE_PERMISSIONS_INSTRUCTIONS,
    UPDATE_RESTART_FAILED,
    error_payload,
    message_page,
    permissions_page,
    permissions_payload,
    security_headers,
    stdio_connect_page,
    stdio_connected_page,
    stdio_updated_page,
    wants_json_response,
)
from fastmcp_apikey_oauth.keychain import (
    KeychainUnavailable,
    delete_tool_permissions,
    get_api_key,
    get_tool_permissions,
    set_api_key,
    set_tool_permissions,
)
from fastmcp_apikey_oauth.permissions import (
    ToolInfo,
    ToolPermissionPolicy,
    display_policy,
    enabled_names_from_form,
    policy_from_selection,
    tools_from_payload,
    tools_to_payload,
)
from fastmcp_apikey_oauth.redact import register_secret, scrub
from fastmcp_apikey_oauth.stdio_rpc import (
    StdioProbeError,
    StdioProbeTimeout,
    probe_stdio_tools,
    run_stdio_runtime,
)

CSRF_COOKIE = "apikey_oauth_csrf"
_MAX_BODY = 256 * 1024
_ENV_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SLUG = re.compile(r"[^a-z0-9]+")
_DEFAULT_TIMEOUT = 300.0
_DEFAULT_PROBE_TIMEOUT = 30.0


class StdioLaunchError(Exception):
    """The stdio launcher cannot collect a key or start the child."""


def validate_env_var(env_var: str) -> str:
    """Return ``env_var`` when it is a legal environment variable name."""

    if not isinstance(env_var, str) or not _ENV_VAR.fullmatch(env_var):
        raise StdioLaunchError("--env-var must be a name such as FIRECRAWL_API_KEY")
    return env_var


def command_slug(command: Sequence[str]) -> str:
    """Deterministic keychain service slug derived from the wrapped command."""

    parts: list[str] = []
    for index, part in enumerate(command):
        token = os.path.basename(part) if index == 0 else part
        parts.append(token)
    slug = _SLUG.sub("-", "-".join(parts).lower()).strip("-")
    return slug or "stdio"


def resolve_service_name(service: str | None, command: Sequence[str] | None) -> str:
    """``--service`` wins. Otherwise slug the wrapped command."""

    if service is not None:
        cleaned = service.strip()
        if not cleaned:
            raise StdioLaunchError("--service must be a non-empty name")
        slug = _SLUG.sub("-", cleaned.lower()).strip("-")
        if not slug:
            raise StdioLaunchError("--service must contain a letter or digit")
        return slug
    if not command:
        raise StdioLaunchError("Pass --service NAME or a command after -- so the keychain entry can be named")
    return command_slug(command)


def strip_remainder(command: Sequence[str]) -> list[str]:
    """Drop a leading ``--`` left by argparse.REMAINDER."""

    values = list(command)
    if values and values[0] == "--":
        values = values[1:]
    return values


def eprint(message: str, stream: IO[str] | None = None) -> None:
    """Write one status line to stderr. Never write wrapper output to stdout."""

    target = sys.stderr if stream is None else stream
    target.write(message + "\n")
    target.flush()


def load_or_prompt_api_key(
    *,
    service_name: str,
    env_var: str,
    command: Sequence[str],
    reset: bool,
    timeout: float,
    open_browser: bool,
    stderr: IO[str] | None = None,
    prompt: Callable[..., str] | None = None,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
) -> str:
    """Return a keychain hit, or run the ephemeral ``/connect`` prompt."""

    secrets, _policy = load_or_prompt_stdio(
        service_name=service_name,
        env_vars=[env_var],
        command=command,
        reset=reset,
        timeout=timeout,
        open_browser=open_browser,
        stderr=stderr,
        prompt=prompt,
        probe_timeout=probe_timeout,
    )
    return secrets[env_var]


def load_or_prompt_stdio(
    *,
    service_name: str,
    env_vars: Sequence[str],
    command: Sequence[str],
    reset: bool,
    timeout: float,
    open_browser: bool,
    stderr: IO[str] | None = None,
    prompt: Callable[..., Any] | None = None,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
) -> tuple[dict[str, str], ToolPermissionPolicy | None]:
    """Load stored keys, or run the two-step ``/connect`` prompt."""

    if timeout <= 0:
        raise StdioLaunchError("--timeout must be greater than 0")
    if probe_timeout <= 0:
        raise StdioLaunchError("--probe-timeout must be greater than 0")
    secrets: dict[str, str] = {}
    missing = False
    if not reset:
        for env_var in env_vars:
            stored = get_api_key(service_name, env_var)
            if stored is None:
                missing = True
                break
            register_secret(stored)
            secrets[env_var] = stored
    else:
        missing = True
    policy = ToolPermissionPolicy.from_json(get_tool_permissions(service_name))
    if not missing:
        return secrets, policy
    collector = prompt if prompt is not None else prompt_for_stdio_connect
    prompt_kwargs: dict[str, Any] = {}
    if prompt is None:
        prompt_kwargs["existing_policy"] = policy
        prompt_kwargs["probe_timeout"] = probe_timeout
    collected = collector(
        service_name=service_name,
        env_var=list(env_vars),
        command=command,
        timeout=timeout,
        open_browser=open_browser,
        stderr=stderr,
        **prompt_kwargs,
    )
    if isinstance(collected, str):
        if len(env_vars) != 1:
            raise StdioLaunchError("The API key form closed without a key")
        secrets = {env_vars[0]: collected}
        policy = None
    elif isinstance(collected, tuple) and len(collected) == 2:
        secrets = dict(collected[0])
        policy = collected[1]
    else:
        raise StdioLaunchError("The API key form closed without a key")
    for env_var, api_key in secrets.items():
        register_secret(api_key)
        set_api_key(service_name, env_var, api_key)
    if policy is not None:
        set_tool_permissions(service_name, policy.to_json())
    return secrets, policy


def prompt_for_api_key(
    *,
    service_name: str,
    env_var: str | Sequence[str],
    command: Sequence[str],
    timeout: float = _DEFAULT_TIMEOUT,
    open_browser: bool = True,
    stderr: IO[str] | None = None,
    on_listen: Callable[[int], None] | None = None,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
) -> str:
    """Collect keys through the two-step form and return the first key.

    Prefer :func:`prompt_for_stdio_connect` when the permission policy is needed.
    """

    secrets, _policy = prompt_for_stdio_connect(
        service_name=service_name,
        env_var=env_var,
        command=command,
        timeout=timeout,
        open_browser=open_browser,
        stderr=stderr,
        on_listen=on_listen,
        probe_timeout=probe_timeout,
    )
    env_vars = [env_var] if isinstance(env_var, str) else list(env_var)
    return secrets[env_vars[0]]


def prompt_for_stdio_connect(
    *,
    service_name: str,
    env_var: str | Sequence[str],
    command: Sequence[str],
    timeout: float = _DEFAULT_TIMEOUT,
    open_browser: bool = True,
    stderr: IO[str] | None = None,
    on_listen: Callable[[int], None] | None = None,
    existing_secrets: Mapping[str, str] | None = None,
    existing_policy: ToolPermissionPolicy | None = None,
    permissions_only: bool = False,
    allow_keep: bool = False,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
    probe: Callable[..., Any] | None = None,
    set_secret: Callable[[str, str, str], None] | None = None,
    notice: str | None = None,
    target_label: str = "Command",
    secret_label: str = "Environment variable",
    target_text: str | None = None,
    secret_text: str | None = None,
    restore_credentials: Callable[[Mapping[str, str], ToolPermissionPolicy | None], None] | None = None,
) -> tuple[dict[str, str], ToolPermissionPolicy]:
    """Bind ``127.0.0.1:0``, collect keys, list tools, save permissions, then shut down.

    ``allow_keep`` lets a blank password field reuse ``existing_secrets``.
    ``permissions_only`` skips the key form, probes with the stored keys, and
    opens on the permission checkboxes. Neither mode writes the keychain until
    Save, so a failed probe leaves the stored key in place.
    """

    session = begin_stdio_connect(
        service_name=service_name,
        env_var=env_var,
        command=command,
        open_browser=open_browser,
        stderr=stderr,
        on_listen=on_listen,
        existing_secrets=existing_secrets,
        existing_policy=existing_policy,
        permissions_only=permissions_only,
        allow_keep=allow_keep,
        probe_timeout=probe_timeout,
        probe=probe,
        set_secret=set_secret,
        notice=notice,
        target_label=target_label,
        secret_label=secret_label,
        target_text=target_text,
        secret_text=secret_text,
        restore_credentials=restore_credentials,
    )
    try:
        if not session.submitted.wait(timeout):
            raise StdioLaunchError(f"Timed out after {timeout:g} seconds waiting for the API key form")
        return session.credentials()
    finally:
        session.close()


class StdioConnectSession:
    """Loopback ``/connect`` server that can stay up while stdio JSON-RPC runs."""

    def __init__(
        self,
        *,
        url: str,
        submitted: threading.Event,
        result: dict[str, Any],
        server: ThreadingHTTPServer,
        thread: threading.Thread,
        open_browser: bool,
        config: dict[str, Any],
        stderr: IO[str] | None = None,
    ) -> None:
        self.url = url
        self.submitted = submitted
        self._result = result
        self._server = server
        self._thread = thread
        self._open_browser = open_browser
        self._config = config
        self._stderr = stderr
        self._closed = False
        self._reset_pending: Callable[[], None] | None = None
        self._lock = threading.Lock()
        self._update_done = threading.Event()
        self._update_error: str | None = None

    def bind_reset(self, reset_pending: Callable[[], None]) -> None:
        self._reset_pending = reset_pending

    def credentials(self) -> tuple[dict[str, str], ToolPermissionPolicy]:
        stored = self._result.get("secrets")
        policy = self._result.get("policy")
        if not isinstance(stored, dict) or not stored or not isinstance(policy, ToolPermissionPolicy):
            raise StdioLaunchError("The API key form closed without a key")
        return {str(name): str(value) for name, value in stored.items()}, policy

    def reopen(self) -> None:
        eprint(f"Opening {self.url} ...", self._stderr)
        if self._open_browser:
            webbrowser.open(self.url)

    def enter_update_mode(
        self,
        secrets: Mapping[str, str],
        policy: ToolPermissionPolicy | None,
    ) -> None:
        """Switch the live page to keep-or-replace after credentials are stored."""

        stored = {str(name): str(value) for name, value in secrets.items() if value}
        for value in stored.values():
            register_secret(value)
        with self._lock:
            self._config["allow_keep"] = True
            self._config["stored_secrets"] = stored
            self._config["existing_policy"] = policy
            self._config["live_update"] = True
            self._result.clear()
            if self._reset_pending is not None:
                self._reset_pending()

    def complete_update(self, error: str | None) -> None:
        """Unblock a live Save after the child restart succeeds or fails."""

        self._update_error = error
        self._update_done.set()

    def wait_for_update(self, timeout: float) -> str | None:
        if not self._update_done.wait(timeout):
            return UPDATE_RESTART_FAILED
        return self._update_error

    def prepare_retry(self) -> None:
        """Clear the last Save so ``/connect`` can accept another submission."""

        with self._lock:
            self.submitted.clear()
            self._result.clear()
            self._update_done.clear()
            self._update_error = None
            if self._reset_pending is not None:
                self._reset_pending()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._update_done.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def begin_stdio_connect(
    *,
    service_name: str,
    env_var: str | Sequence[str],
    command: Sequence[str],
    open_browser: bool = True,
    stderr: IO[str] | None = None,
    on_listen: Callable[[int], None] | None = None,
    existing_secrets: Mapping[str, str] | None = None,
    existing_policy: ToolPermissionPolicy | None = None,
    permissions_only: bool = False,
    allow_keep: bool = False,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
    announce: bool = True,
    live_update: bool = False,
    probe: Callable[..., Any] | None = None,
    set_secret: Callable[[str, str, str], None] | None = None,
    notice: str | None = None,
    target_label: str = "Command",
    secret_label: str = "Environment variable",
    target_text: str | None = None,
    secret_text: str | None = None,
    restore_credentials: Callable[[Mapping[str, str], ToolPermissionPolicy | None], None] | None = None,
) -> StdioConnectSession:
    """Start the loopback ``/connect`` server and return without waiting for Save."""

    if probe_timeout <= 0:
        raise StdioLaunchError("--probe-timeout must be greater than 0")
    env_vars = [env_var] if isinstance(env_var, str) else list(env_var)
    stored_secrets = {name: value for name, value in (existing_secrets or {}).items() if name in env_vars and value}
    for value in stored_secrets.values():
        register_secret(value)
    csrf_token = secrets.token_urlsafe(32)
    capability = secrets.token_urlsafe(32)
    connect_action = "/connect?" + urlencode({"txn": capability})
    submitted = threading.Event()
    result: dict[str, Any] = {}
    pending: dict[str, Any] = {}
    config: dict[str, Any] = {
        "allow_keep": allow_keep,
        "stored_secrets": stored_secrets,
        "existing_policy": existing_policy,
        "live_update": live_update,
        "permissions_only": permissions_only,
    }
    command_text = " ".join(command)
    probe_tools = probe if probe is not None else probe_stdio_tools
    store_secret = set_secret if set_secret is not None else set_api_key
    restore_saved = (
        restore_credentials
        if restore_credentials is not None
        else (lambda stored, saved: restore_stdio_credentials(service_name, stored, saved))
    )
    if permissions_only:
        missing = [name for name in env_vars if name not in stored_secrets]
        if missing:
            listed = ", ".join(f"{service_name} ({name})" for name in missing)
            raise StdioLaunchError(
                f"No API key stored for {listed}. Run key update without --permissions-only to enter one."
            )
        try:
            discovered = probe_tools(command, stored_secrets, timeout=probe_timeout, stderr=stderr)
        except StdioProbeTimeout as exc:
            raise StdioLaunchError(
                "The MCP server timed out starting up. Raise --probe-timeout and try again. "
                "The stored API key was not changed."
            ) from exc
        except StdioProbeError as exc:
            raise StdioLaunchError(
                "The MCP server could not be started or did not list tools. The stored API key was not changed."
            ) from exc
        pending["secrets"] = dict(stored_secrets)
        pending["discovered"] = discovered
        pending["tools"] = tools_to_payload(discovered)

    def form_html(nonce: str, error: str | None = None) -> str:
        stored = config.get("stored_secrets")
        stored_names = tuple(stored) if isinstance(stored, dict) else ()
        return stdio_connect_page(
            service_name=service_name,
            env_var=env_vars,
            command=command_text,
            csrf_token=csrf_token,
            nonce=nonce,
            error=error,
            allow_keep=bool(config.get("allow_keep")),
            stored_env_vars=stored_names,
            notice=notice,
            target_label=target_label,
            secret_label=secret_label,
            target_text=target_text,
            secret_text=secret_text,
            txn_id=capability,
            action=connect_action,
        )

    def permissions_html(nonce: str, error: str | None = None) -> str:
        tools = tools_from_payload(pending.get("tools"))
        saved_raw = config.get("existing_policy")
        saved = saved_raw if isinstance(saved_raw, ToolPermissionPolicy) else None
        return permissions_page(
            tools=tools,
            csrf_token=csrf_token,
            nonce=nonce,
            policy=display_policy(saved, tools),
            instructions=UPDATE_PERMISSIONS_INSTRUCTIONS if saved is not None else None,
            error=error,
            stdio=True,
            txn_id=capability,
            action=connect_action,
        )

    class ConnectHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            method = self.command if isinstance(self.command, str) and self.command else "-"
            raw_path = self.path if isinstance(self.path, str) else ""
            path = urlsplit(raw_path).path or "/"
            eprint(scrub(f"{method} {path}"), stderr)

        def do_GET(self) -> None:
            if not self._guard_host():
                return
            parsed = urlsplit(self.path)
            if parsed.path != "/connect":
                self._send(404, message_page("Not found"))
                return
            nonce = secrets.token_urlsafe(16)
            if not _capability_ok(_query_value(parsed, "txn"), capability):
                self._send(400, message_page(CONNECT_PAGE_DENIED))
                return
            if "api_key" in parse_qs(parsed.query, keep_blank_values=True):
                self._send(400, form_html(nonce, KEY_REJECTED), nonce=nonce)
                return
            if pending.get("secrets"):
                self._send(200, permissions_html(nonce), csrf=True, nonce=nonce)
                return
            self._send(200, form_html(nonce), csrf=True, nonce=nonce)

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            wants_json = wants_json_response(self.headers.get("Accept"))
            if not self._guard_host():
                return
            if parsed.path != "/connect":
                self._send(404, message_page("Not found"))
                return
            nonce = secrets.token_urlsafe(16)
            fields = self._read_form()
            presented = _query_value(parsed, "txn")
            if presented is None and fields is not None:
                presented = _first(fields.get("txn"))
            if not _capability_ok(presented, capability):
                self._deny_capability(wants_json=wants_json)
                return
            if "api_key" in parse_qs(parsed.query, keep_blank_values=True):
                self._reject_key(nonce, KEY_REJECTED, wants_json=wants_json)
                return
            if fields is None:
                self._reject_key(nonce, KEY_REJECTED, wants_json=wants_json)
                return
            form_csrf = _first(fields.get("csrf_token"))
            cookie_csrf = _cookie_value(self.headers.get("Cookie"), CSRF_COOKIE)
            if not _csrf_ok(form_csrf, cookie_csrf, csrf_token):
                self._reject_key(nonce, KEY_REJECTED, wants_json=wants_json)
                return
            step = _first(fields.get("step")) or "key"
            if step == "permissions":
                self._save_permissions(fields)
                return
            self._accept_keys(fields, nonce=nonce, wants_json=wants_json)

        def _guard_host(self) -> bool:
            address = self.server.server_address
            if not isinstance(address, tuple) or len(address) < 2:
                self._send(400, message_page(LOOPBACK_HOST_REQUIRED))
                return False
            port = int(address[1])
            if _loopback_host_ok(self.headers.get("Host"), port):
                return True
            self._send(400, message_page(LOOPBACK_HOST_REQUIRED))
            return False

        def _deny_capability(self, *, wants_json: bool) -> None:
            if wants_json:
                self._send_json(400, error_payload(CONNECT_PAGE_DENIED))
                return
            self._send(400, message_page(CONNECT_PAGE_DENIED))

        def _reject_key(self, nonce: str, message: str, *, wants_json: bool) -> None:
            if wants_json:
                self._send_json(400, error_payload(message), csrf=True, nonce=nonce)
                return
            self._send(400, form_html(nonce, message), csrf=True, nonce=nonce)

        def _accept_keys(self, fields: dict[str, list[str]], *, nonce: str, wants_json: bool) -> None:
            collected: dict[str, str] = {}
            allow_keep_now = bool(config.get("allow_keep"))
            stored_now = config.get("stored_secrets")
            stored_map = stored_now if isinstance(stored_now, dict) else {}
            for index, name in enumerate(env_vars):
                field_name = "api_key" if index == 0 else f"api_key__{name}"
                raw = _first(fields.get(field_name))
                value = raw.strip() if isinstance(raw, str) else ""
                if value:
                    register_secret(value)
                    collected[name] = value
                    continue
                stored_value = stored_map.get(name)
                if allow_keep_now and isinstance(stored_value, str) and stored_value:
                    collected[name] = stored_value
                    continue
                message = UPDATE_KEY_REQUIRED if allow_keep_now else EMPTY_API_KEY
                self._reject_key(nonce, message, wants_json=wants_json)
                return
            try:
                tools = probe_tools(command, collected, timeout=probe_timeout, stderr=stderr)
            except StdioProbeTimeout:
                eprint("stdio tool probe timed out", stderr)
                self._reject_key(nonce, PROBE_TIMEOUT, wants_json=wants_json)
                return
            except StdioProbeError:
                eprint("stdio tool probe failed", stderr)
                self._reject_key(nonce, PROBE_FAILED, wants_json=wants_json)
                return
            pending["secrets"] = collected
            pending["tools"] = tools_to_payload(tools)
            pending["discovered"] = tools
            if wants_json:
                saved_raw = config.get("existing_policy")
                saved = saved_raw if isinstance(saved_raw, ToolPermissionPolicy) else None
                payload = permissions_payload(
                    tools=tools,
                    csrf_token=csrf_token,
                    policy=display_policy(saved, tools),
                    instructions=UPDATE_PERMISSIONS_INSTRUCTIONS if saved is not None else None,
                    txn_id=capability,
                    action=connect_action,
                )
                self._send_json(200, payload, csrf=True, nonce=nonce)
                return
            self._send(200, permissions_html(nonce), csrf=True, nonce=nonce)

        def _save_permissions(self, fields: dict[str, list[str]]) -> None:
            stored = pending.get("secrets")
            tools = pending.get("discovered")
            nonce = secrets.token_urlsafe(16)
            if not isinstance(stored, dict) or not isinstance(tools, list):
                self._send(400, form_html(nonce, KEY_REJECTED), csrf=True, nonce=nonce)
                return
            discovered = [tool for tool in tools if isinstance(tool, ToolInfo)]
            selected = enabled_names_from_form(fields.get("tool"), discovered)
            policy = policy_from_selection(discovered, selected)
            previous_secrets = {
                str(name): str(value)
                for name, value in (config.get("stored_secrets") or {}).items()
                if isinstance(name, str) and isinstance(value, str) and value
            }
            previous_policy = config.get("existing_policy")
            live = bool(config.get("live_update"))
            try:
                for name, api_key in stored.items():
                    store_secret(service_name, str(name), str(api_key))
                set_tool_permissions(service_name, policy.to_json())
            except KeychainUnavailable as exc:
                eprint(str(exc), stderr)
                self._send(500, message_page("The OS keychain is unavailable."))
                return
            result["secrets"] = stored
            result["policy"] = policy
            if live:
                session_ref = config.get("session")
                if isinstance(session_ref, StdioConnectSession):
                    session_ref._update_done.clear()
                    session_ref._update_error = None
                submitted.set()
                wait_for = probe_timeout + 10
                error = (
                    session_ref.wait_for_update(wait_for)
                    if isinstance(session_ref, StdioConnectSession)
                    else UPDATE_RESTART_FAILED
                )
                if error:
                    restore_saved(
                        previous_secrets,
                        previous_policy if isinstance(previous_policy, ToolPermissionPolicy) else None,
                    )
                    pending.clear()
                    submitted.clear()
                    self._send(500, form_html(nonce, error), csrf=True, nonce=nonce)
                    return
                config["stored_secrets"] = {str(name): str(value) for name, value in stored.items()}
                config["existing_policy"] = policy
                pending.clear()
                submitted.clear()
                self._send(200, stdio_updated_page())
                return
            self._send(200, stdio_connected_page())
            submitted.set()

        def _read_form(self) -> dict[str, list[str]] | None:
            length_header = self.headers.get("Content-Length", "0")
            try:
                length = int(length_header)
            except ValueError:
                return None
            if length < 0 or length > _MAX_BODY:
                return None
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            return parse_qs(body, keep_blank_values=True)

        def _send(self, status: int, html: str, *, csrf: bool = False, nonce: str | None = None) -> None:
            payload = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            for key, value in security_headers(nonce=nonce).items():
                self.send_header(key, value)
            if csrf:
                self.send_header(
                    "Set-Cookie",
                    f"{CSRF_COOKIE}={csrf_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=600",
                )
            self.end_headers()
            self.wfile.write(payload)

        def _send_json(
            self,
            status: int,
            body: dict[str, Any],
            *,
            csrf: bool = False,
            nonce: str | None = None,
        ) -> None:
            payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            for key, value in security_headers(nonce=nonce).items():
                self.send_header(key, value)
            if csrf:
                self.send_header(
                    "Set-Cookie",
                    f"{CSRF_COOKIE}={csrf_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=600",
                )
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), ConnectHandler)
    server.daemon_threads = True
    host, port = server.server_address[:2]
    if host != "127.0.0.1":
        server.server_close()
        raise StdioLaunchError("stdio connect server must bind 127.0.0.1")
    thread = threading.Thread(target=server.serve_forever, name="stdio-connect", daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{int(port)}/connect?" + urlencode({"txn": capability})
    if announce:
        eprint(f"Opening {url} ...", stderr)
    if on_listen is not None:
        on_listen(int(port))
    if open_browser:
        webbrowser.open(url)
    session = StdioConnectSession(
        url=url,
        submitted=submitted,
        result=result,
        server=server,
        thread=thread,
        open_browser=open_browser,
        config=config,
        stderr=stderr,
    )
    config["session"] = session

    def reset_pending() -> None:
        pending.clear()

    session.bind_reset(reset_pending)
    return session


def normalize_env_vars(env_var: str | Sequence[str]) -> list[str]:
    """Return unique validated ``--env-var`` names, preserving order."""

    values = [env_var] if isinstance(env_var, str) else list(env_var)
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in values:
        name = validate_env_var(item)
        if name not in seen:
            seen.add(name)
            cleaned.append(name)
    if not cleaned:
        raise StdioLaunchError("--env-var must be a name such as FIRECRAWL_API_KEY")
    return cleaned


def run_child(
    command: Sequence[str],
    secrets: Mapping[str, str],
    environ: Mapping[str, str] | None = None,
) -> int:
    """Spawn ``command`` with the keys in the child environment. Inherit stdio."""

    if not command:
        raise StdioLaunchError("stdio requires a command after --")
    if not secrets:
        raise StdioLaunchError("stdio requires at least one --env-var")
    child_env = dict(os.environ if environ is None else environ)
    child_env.update(secrets)
    try:
        process = subprocess.Popen(
            list(command),
            stdin=sys.stdin,
            stdout=sys.stdout,
            stderr=sys.stderr,
            env=child_env,
        )
    except FileNotFoundError as exc:
        raise StdioLaunchError(f"Command not found: {command[0]}") from exc
    except OSError as exc:
        raise StdioLaunchError(f"Could not start {command[0]}: {exc}") from exc

    def _forward(signum: int, _frame: FrameType | None) -> None:
        if process.poll() is None:
            process.send_signal(signum)

    previous: dict[signal.Signals, Any] = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[signum] = signal.signal(signum, _forward)
        except (ValueError, OSError):
            continue
    try:
        returncode = process.wait()
    finally:
        for signum, handler in previous.items():
            try:
                signal.signal(signum, handler)
            except (ValueError, OSError):
                continue
    if returncode is None:
        return 1
    if returncode < 0:
        return 128 + abs(returncode)
    return returncode


def restore_stdio_credentials(
    service_name: str,
    secrets: Mapping[str, str],
    policy: ToolPermissionPolicy | None,
) -> None:
    """Write a previous key and policy back after a failed live update."""

    for name, api_key in secrets.items():
        register_secret(api_key)
        set_api_key(service_name, name, api_key)
    if policy is None:
        delete_tool_permissions(service_name)
        return
    set_tool_permissions(service_name, policy.to_json())


def update_stdio_credentials(
    *,
    env_var: str | Sequence[str],
    command: Sequence[str],
    service: str | None = None,
    permissions_only: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
    open_browser: bool = True,
    stderr: IO[str] | None = None,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
) -> int:
    """Open the loopback form, save the new key and permissions, then exit.

    The wrapped command is probed and is not left running as the MCP server.
    """

    env_vars = normalize_env_vars(env_var)
    wrapped = strip_remainder(command)
    if not wrapped:
        raise StdioLaunchError("key update requires a command after --")
    if timeout <= 0:
        raise StdioLaunchError("--timeout must be greater than 0")
    if probe_timeout <= 0:
        raise StdioLaunchError("--probe-timeout must be greater than 0")
    service_name = resolve_service_name(service, wrapped)
    existing: dict[str, str] = {}
    missing: list[str] = []
    for name in env_vars:
        stored = get_api_key(service_name, name)
        if stored is None:
            missing.append(name)
            continue
        register_secret(stored)
        existing[name] = stored
    if permissions_only and missing:
        listed = ", ".join(f"{service_name} ({name})" for name in missing)
        raise StdioLaunchError(
            f"No API key stored for {listed}. Run key update without --permissions-only to enter one."
        )
    policy = ToolPermissionPolicy.from_json(get_tool_permissions(service_name))
    prompt_for_stdio_connect(
        service_name=service_name,
        env_var=env_vars,
        command=wrapped,
        timeout=timeout,
        open_browser=open_browser,
        stderr=stderr,
        existing_secrets=existing,
        existing_policy=policy,
        permissions_only=permissions_only,
        allow_keep=not permissions_only,
        probe_timeout=probe_timeout,
    )
    eprint(f"Updated the stored API key and tool permissions for {service_name}.", stderr)
    return 0


def launch_stdio(
    *,
    env_var: str | Sequence[str],
    command: Sequence[str],
    service: str | None = None,
    reset: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
    open_browser: bool = True,
    stderr: IO[str] | None = None,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
) -> int:
    """Collect or load each key, then run the wrapped stdio server."""

    env_vars = normalize_env_vars(env_var)
    wrapped = strip_remainder(command)
    if not wrapped:
        raise StdioLaunchError("stdio requires a command after --")
    if timeout <= 0:
        raise StdioLaunchError("--timeout must be greater than 0")
    if probe_timeout <= 0:
        raise StdioLaunchError("--probe-timeout must be greater than 0")
    service_name = resolve_service_name(service, wrapped)
    secrets: dict[str, str] = {}
    missing = reset
    if not reset:
        for name in env_vars:
            stored = get_api_key(service_name, name)
            if stored is None:
                missing = True
                break
            register_secret(stored)
            secrets[name] = stored
    policy = ToolPermissionPolicy.from_json(get_tool_permissions(service_name))
    if not missing:
        session = begin_stdio_connect(
            service_name=service_name,
            env_var=env_vars,
            command=wrapped,
            open_browser=False,
            stderr=stderr,
            existing_secrets=secrets,
            existing_policy=policy,
            allow_keep=True,
            probe_timeout=probe_timeout,
            announce=False,
            live_update=True,
        )
        try:
            try:
                return run_stdio_runtime(
                    wrapped,
                    secrets=secrets,
                    policy=policy,
                    connect_url=session.url,
                    submitted=session.submitted,
                    load_credentials=session.credentials,
                    timeout=timeout,
                    open_browser=open_browser,
                    probe_timeout=probe_timeout,
                    reopen_connect=session.reopen,
                    reset_connect=session.prepare_retry,
                    enter_update_mode=session.enter_update_mode,
                    complete_update=session.complete_update,
                    restore_credentials=lambda stored, saved: restore_stdio_credentials(service_name, stored, saved),
                    setup_pending=False,
                )
            except StdioProbeError as exc:
                raise StdioLaunchError(str(exc)) from exc
        finally:
            session.close()

    session = begin_stdio_connect(
        service_name=service_name,
        env_var=env_vars,
        command=wrapped,
        open_browser=open_browser,
        stderr=stderr,
        existing_policy=policy,
        probe_timeout=probe_timeout,
    )
    try:
        try:
            return run_stdio_runtime(
                wrapped,
                secrets=None,
                policy=policy,
                connect_url=session.url,
                submitted=session.submitted,
                load_credentials=session.credentials,
                timeout=timeout,
                open_browser=open_browser,
                probe_timeout=probe_timeout,
                reopen_connect=session.reopen,
                reset_connect=session.prepare_retry,
                enter_update_mode=session.enter_update_mode,
                complete_update=session.complete_update,
                restore_credentials=lambda stored, saved: restore_stdio_credentials(service_name, stored, saved),
                setup_pending=True,
            )
        except StdioProbeError as exc:
            raise StdioLaunchError(str(exc)) from exc
    finally:
        session.close()


def _first(values: list[str] | None) -> str | None:
    if not values:
        return None
    return values[0]


def _query_value(parsed: Any, name: str) -> str | None:
    return _first(parse_qs(parsed.query, keep_blank_values=True).get(name))


def _capability_ok(presented: str | None, expected: str) -> bool:
    if not presented:
        return False
    try:
        return hmac.compare_digest(presented, expected)
    except (TypeError, ValueError):
        return False


def _loopback_host_ok(host_header: str | None, port: int) -> bool:
    if not host_header:
        return False
    host = host_header.strip().lower()
    return host in {f"127.0.0.1:{port}", f"localhost:{port}"}


def _cookie_value(header: str | None, name: str) -> str | None:
    if not header:
        return None
    cookie = SimpleCookie()
    try:
        cookie.load(header)
    except CookieError:
        return None
    morsel = cookie.get(name)
    if morsel is None:
        return None
    return morsel.value


def _csrf_ok(form_csrf: str | None, cookie_csrf: str | None, expected: str) -> bool:
    if not form_csrf or not cookie_csrf:
        return False
    try:
        return hmac.compare_digest(form_csrf, expected) and hmac.compare_digest(cookie_csrf, expected)
    except (TypeError, ValueError):
        return False
