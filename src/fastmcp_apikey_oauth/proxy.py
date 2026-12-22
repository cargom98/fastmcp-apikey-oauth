"""Local stdio proxy for a remote Streamable HTTP MCP server.

The MCP client launches this process over stdio. The API key stays in the OS
keychain and is added only as the configured request header. stdout is JSON-RPC.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from typing import IO, Any
from urllib.parse import urlparse

from fastmcp_apikey_oauth.form import PROXY_KEYCHAIN_NOTICE
from fastmcp_apikey_oauth.http_mcp import (
    ProxyUrlError,
    probe_http_tools,
    proxy_secret_name,
    resolve_header_prefix,
    spawn_http_mcp,
    validate_header_name,
    validate_remote_mcp_url,
)
from fastmcp_apikey_oauth.keychain import (
    delete_tool_permissions,
    get_proxy_api_key,
    get_tool_permissions,
    set_proxy_api_key,
    set_tool_permissions,
)
from fastmcp_apikey_oauth.permissions import ToolInfo, ToolPermissionPolicy
from fastmcp_apikey_oauth.redact import register_secret
from fastmcp_apikey_oauth.stdio import (
    StdioLaunchError,
    begin_stdio_connect,
    eprint,
    prompt_for_stdio_connect,
    resolve_service_name,
)
from fastmcp_apikey_oauth.stdio_rpc import StdioProbeError, run_stdio_runtime

_SLUG = re.compile(r"[^a-z0-9]+")
_DEFAULT_TIMEOUT = 300.0
_DEFAULT_PROBE_TIMEOUT = 30.0
_DEFAULT_HEADER = "Authorization"


def url_slug(url: str) -> str:
    """Deterministic keychain service slug derived from the remote URL."""

    parsed = urlparse(url)
    host = parsed.hostname or "remote"
    path = parsed.path.strip("/")
    raw = f"{host}-{path}" if path else host
    slug = _SLUG.sub("-", raw.lower()).strip("-")
    return slug or "proxy"


def resolve_proxy_service_name(service: str | None, url: str) -> str:
    """``--service`` wins. Otherwise slug the remote URL."""

    if service is not None:
        return resolve_service_name(service, None)
    return url_slug(url)


def launch_proxy(
    *,
    url: str,
    header: str = _DEFAULT_HEADER,
    header_prefix: str | None = None,
    raw_header: bool = False,
    service: str | None = None,
    reset: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
    open_browser: bool = True,
    stderr: IO[str] | None = None,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
) -> int:
    """Collect or load the API key, then proxy stdio JSON-RPC to the remote URL."""

    remote = _validated_url(url)
    header_name = _validated_header(header)
    prefix = _validated_prefix(header_name, header_prefix, raw_header=raw_header)
    if timeout <= 0:
        raise StdioLaunchError("--timeout must be greater than 0")
    if probe_timeout <= 0:
        raise StdioLaunchError("--probe-timeout must be greater than 0")
    service_name = resolve_proxy_service_name(service, remote)
    secret_name = proxy_secret_name(header_name)
    command = [remote]
    probe = _probe_fn(remote, header_name, prefix)
    spawn = _spawn_fn(remote, header_name, prefix, secret_name)
    stored = None if reset else get_proxy_api_key(service_name, header_name)
    policy = ToolPermissionPolicy.from_json(get_tool_permissions(service_name))
    if stored is not None:
        register_secret(stored)
        secrets = {secret_name: stored}
        session = begin_stdio_connect(
            service_name=service_name,
            env_var=[secret_name],
            command=command,
            open_browser=False,
            stderr=stderr,
            existing_secrets=secrets,
            existing_policy=policy,
            allow_keep=True,
            probe_timeout=probe_timeout,
            announce=False,
            live_update=True,
            probe=probe,
            set_secret=_store_secret(service_name, header_name, secret_name),
            restore_credentials=lambda saved_secrets, saved_policy: restore_proxy_credentials(
                service_name, header_name, secret_name, saved_secrets, saved_policy
            ),
            notice=_CONNECT_NOTICE,
            target_label=_CONNECT_TARGET_LABEL,
            secret_label=_CONNECT_SECRET_LABEL,
            target_text=remote,
            secret_text=header_name,
        )
        try:
            try:
                return run_stdio_runtime(
                    command,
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
                    restore_credentials=lambda saved_secrets, saved_policy: restore_proxy_credentials(
                        service_name, header_name, secret_name, saved_secrets, saved_policy
                    ),
                    setup_pending=False,
                    spawn_child=spawn,
                )
            except StdioProbeError as exc:
                raise StdioLaunchError(str(exc)) from exc
        finally:
            session.close()

    session = begin_stdio_connect(
        service_name=service_name,
        env_var=[secret_name],
        command=command,
        open_browser=open_browser,
        stderr=stderr,
        existing_policy=policy,
        probe_timeout=probe_timeout,
        probe=probe,
        set_secret=_store_secret(service_name, header_name, secret_name),
        restore_credentials=lambda saved_secrets, saved_policy: restore_proxy_credentials(
            service_name, header_name, secret_name, saved_secrets, saved_policy
        ),
        notice=_CONNECT_NOTICE,
        target_label=_CONNECT_TARGET_LABEL,
        secret_label=_CONNECT_SECRET_LABEL,
        target_text=remote,
        secret_text=header_name,
    )
    try:
        try:
            return run_stdio_runtime(
                command,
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
                restore_credentials=lambda saved_secrets, saved_policy: restore_proxy_credentials(
                    service_name, header_name, secret_name, saved_secrets, saved_policy
                ),
                setup_pending=True,
                spawn_child=spawn,
            )
        except StdioProbeError as exc:
            raise StdioLaunchError(str(exc)) from exc
    finally:
        session.close()


def update_proxy_credentials(
    *,
    url: str,
    header: str = _DEFAULT_HEADER,
    header_prefix: str | None = None,
    raw_header: bool = False,
    service: str | None = None,
    permissions_only: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
    open_browser: bool = True,
    stderr: IO[str] | None = None,
    probe_timeout: float = _DEFAULT_PROBE_TIMEOUT,
) -> int:
    """Open the loopback form for a proxy key, save, then exit."""

    remote = _validated_url(url)
    header_name = _validated_header(header)
    prefix = _validated_prefix(header_name, header_prefix, raw_header=raw_header)
    if timeout <= 0:
        raise StdioLaunchError("--timeout must be greater than 0")
    if probe_timeout <= 0:
        raise StdioLaunchError("--probe-timeout must be greater than 0")
    service_name = resolve_proxy_service_name(service, remote)
    secret_name = proxy_secret_name(header_name)
    existing: dict[str, str] = {}
    stored = get_proxy_api_key(service_name, header_name)
    if stored is None:
        if permissions_only:
            raise StdioLaunchError(
                f"No API key stored for {service_name} ({header_name}). "
                "Run key update without --permissions-only to enter one."
            )
    else:
        register_secret(stored)
        existing[secret_name] = stored
    policy = ToolPermissionPolicy.from_json(get_tool_permissions(service_name))
    prompt_for_stdio_connect(
        service_name=service_name,
        env_var=[secret_name],
        command=[remote],
        timeout=timeout,
        open_browser=open_browser,
        stderr=stderr,
        existing_secrets=existing,
        existing_policy=policy,
        permissions_only=permissions_only,
        allow_keep=not permissions_only,
        probe_timeout=probe_timeout,
        probe=_probe_fn(remote, header_name, prefix),
        set_secret=_store_secret(service_name, header_name, secret_name),
        restore_credentials=lambda saved_secrets, saved_policy: restore_proxy_credentials(
            service_name, header_name, secret_name, saved_secrets, saved_policy
        ),
        notice=_CONNECT_NOTICE,
        target_label=_CONNECT_TARGET_LABEL,
        secret_label=_CONNECT_SECRET_LABEL,
        target_text=remote,
        secret_text=header_name,
    )
    eprint(f"Updated the stored API key and tool permissions for {service_name}.", stderr)
    return 0


def restore_proxy_credentials(
    service_name: str,
    header: str,
    secret_name: str,
    secrets: Mapping[str, str],
    policy: ToolPermissionPolicy | None,
) -> None:
    """Write a previous proxy key and policy back after a failed live update."""

    api_key = secrets.get(secret_name)
    if isinstance(api_key, str) and api_key:
        register_secret(api_key)
        set_proxy_api_key(service_name, header, api_key)
    if policy is None:
        delete_tool_permissions(service_name)
        return
    set_tool_permissions(service_name, policy.to_json())


_CONNECT_NOTICE = PROXY_KEYCHAIN_NOTICE
_CONNECT_TARGET_LABEL = "Remote URL"
_CONNECT_SECRET_LABEL = "Header"


def _probe_fn(url: str, header: str, prefix: str) -> Callable[..., list[ToolInfo]]:
    def probe(
        command: Sequence[str],
        secrets: Mapping[str, str],
        *,
        timeout: float,
        stderr: IO[str] | None = None,
    ) -> list[ToolInfo]:
        del command, stderr
        api_key = _secret_value(secrets)
        return probe_http_tools(url, header=header, prefix=prefix, api_key=api_key, timeout=timeout)

    return probe


def _spawn_fn(url: str, header: str, prefix: str, secret_name: str) -> Callable[..., Any]:
    def spawn(command: Sequence[str], secrets: Mapping[str, str]) -> Any:
        del command
        api_key = secrets.get(secret_name) or _secret_value(secrets)
        return spawn_http_mcp(url, header=header, prefix=prefix, api_key=api_key)

    return spawn


def _store_secret(service_name: str, header: str, secret_name: str) -> Callable[[str, str, str], None]:
    def store(service: str, name: str, api_key: str) -> None:
        del service, name
        set_proxy_api_key(service_name, header, api_key)

    del secret_name
    return store


def _secret_value(secrets: Mapping[str, str]) -> str:
    for value in secrets.values():
        if value:
            return value
    raise StdioLaunchError("The API key form closed without a key")


def _validated_url(url: str) -> str:
    try:
        return validate_remote_mcp_url(url)
    except ProxyUrlError as exc:
        raise StdioLaunchError(str(exc)) from exc


def _validated_header(header: str) -> str:
    try:
        return validate_header_name(header)
    except ProxyUrlError as exc:
        raise StdioLaunchError(str(exc)) from exc


def _validated_prefix(header: str, prefix: str | None, *, raw_header: bool) -> str:
    try:
        return resolve_header_prefix(header, prefix, raw_header=raw_header)
    except ProxyUrlError as exc:
        raise StdioLaunchError(str(exc)) from exc
