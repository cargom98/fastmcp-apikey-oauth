"""Inspect an MCP client config and suggest removing plaintext API keys.

This module never returns, prints, or logs secret values read from the file.
Suggested configs drop those values. Diffs redact them first.
"""

from __future__ import annotations

import difflib
import json
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fastmcp_apikey_oauth.proxy import resolve_proxy_service_name
from fastmcp_apikey_oauth.stdio import resolve_service_name

REDACTED = "<redacted>"
CLEAN_MESSAGE = "No plaintext API keys were found."

_LAYOUT_KEYS = ("mcpServers", "servers")
_SAFE_ENV_NAMES = frozenset(
    {
        "NODE_ENV",
        "LOG_LEVEL",
        "PORT",
        "DEBUG",
        "HOST",
        "URL",
        "REGION",
        "HOME",
        "PATH",
        "USER",
        "LANG",
        "TZ",
        "PWD",
        "SHELL",
        "TERM",
        "CI",
    }
)
_SECRET_ENV_MARKERS = (
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "SECRET_KEY",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "TOKEN",
    "CREDENTIAL",
    "AUTH",
)
_PLACEHOLDER = re.compile(
    r"""
    ^\s*
    (?:
        \$\{env:[^}]+\}
      | \$\{input:[^}]+\}
      | \$\{[A-Za-z_][A-Za-z0-9_]*\}
      | \$[A-Za-z_][A-Za-z0-9_]*
    )
    \s*$
    """,
    re.VERBOSE,
)
_BEARER_PLACEHOLDER = re.compile(
    r"""
    ^\s*Bearer\s+
    (?:
        \$\{env:[^}]+\}
      | \$\{input:[^}]+\}
      | \$\{[A-Za-z_][A-Za-z0-9_]*\}
      | \$[A-Za-z_][A-Za-z0-9_]*
    )
    \s*$
    """,
    re.IGNORECASE | re.VERBOSE,
)
_WRAPPER_NAMES = frozenset({"fastmcp-apikey-oauth", "fastmcp_apikey_oauth"})

ServerKind = Literal["stdio", "http", "wrapped", "proxy", "unknown"]


class SuggestError(Exception):
    """The config file cannot be read or does not look like an MCP client config."""


@dataclass(frozen=True)
class ServerFinding:
    """One server that still has plaintext credentials, or is already wrapped."""

    layout: str
    name: str
    kind: ServerKind
    secret_names: tuple[str, ...]
    already_clean: bool
    notes: tuple[str, ...] = ()


@dataclass
class SuggestReport:
    """Read-only analysis of one mcp.json file. Secret values are not stored here."""

    path: str
    layouts: tuple[str, ...]
    findings: list[ServerFinding] = field(default_factory=list)
    suggested: dict[str, Any] = field(default_factory=dict)
    original_redacted: dict[str, Any] = field(default_factory=dict)
    secret_values: tuple[str, ...] = ()

    @property
    def has_plaintext_secrets(self) -> bool:
        return any(finding.secret_names for finding in self.findings)


def load_mcp_config(path: str | Path) -> dict[str, Any]:
    """Read ``path`` as a JSON object. Errors never include file contents."""

    file_path = Path(path)
    try:
        raw = file_path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise SuggestError(f"File not found: {file_path}") from exc
    except IsADirectoryError as exc:
        raise SuggestError(f"Not a file: {file_path}") from exc
    except OSError as exc:
        raise SuggestError(f"Could not read {file_path}: {exc.strerror or exc.__class__.__name__}") from exc
    except UnicodeDecodeError as exc:
        raise SuggestError(f"{file_path} is not valid UTF-8.") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SuggestError(f"{file_path} is not valid JSON (line {exc.lineno}, column {exc.colno}).") from exc
    if not isinstance(parsed, dict):
        raise SuggestError(f"{file_path} must contain a JSON object.")
    return parsed


def analyze_mcp_config(config: Mapping[str, Any], *, path: str = "mcp.json") -> SuggestReport:
    """Return findings and a suggested config with plaintext credentials removed."""

    layouts = _layouts(config, path)
    secret_values = _collect_secret_values(config, layouts)
    suggested = _copy_json(config)
    original_redacted = redact_config(config, secret_values)
    findings: list[ServerFinding] = []
    for layout, servers in layouts:
        suggested_servers = suggested[layout]
        if not isinstance(suggested_servers, dict):
            raise SuggestError(f"{path}: {layout} must be a JSON object.")
        for name, entry in servers.items():
            if not isinstance(name, str) or not name:
                raise SuggestError(f"{path}: {layout} keys must be non-empty server names.")
            if not isinstance(entry, dict):
                raise SuggestError(f"{path}: {layout}.{name} must be a JSON object.")
            finding, rewritten = _analyze_server(layout, name, entry)
            findings.append(finding)
            suggested_servers[name] = rewritten
    return SuggestReport(
        path=path,
        layouts=tuple(layout for layout, _servers in layouts),
        findings=findings,
        suggested=suggested,
        original_redacted=original_redacted,
        secret_values=tuple(sorted(secret_values, key=len, reverse=True)),
    )


def analyze_mcp_file(path: str | Path) -> SuggestReport:
    """Load ``path`` and analyze it. The file is not modified."""

    file_path = Path(path)
    return analyze_mcp_config(load_mcp_config(file_path), path=str(file_path))


def format_human(report: SuggestReport) -> str:
    """Human-readable summary, suggested config, and a redacted diff."""

    lines: list[str] = [f"Inspected {report.path} ({', '.join(report.layouts)})."]
    dirty = [finding for finding in report.findings if finding.secret_names]
    wrapped_clean = [finding for finding in report.findings if finding.already_clean and not finding.secret_names]
    if not dirty:
        lines.append(CLEAN_MESSAGE)
        if wrapped_clean:
            lines.append("Servers already wrapped with fastmcp-apikey-oauth stdio or proxy:")
            for finding in wrapped_clean:
                lines.append(f"- {finding.layout}.{finding.name}")
        return _scrub("\n".join(lines) + "\n", report.secret_values)

    lines.append(f"Found plaintext credentials in {len(dirty)} server(s). Secret values are not shown.")
    lines.append("")
    for finding in dirty:
        names = ", ".join(finding.secret_names)
        lines.append(f"- {finding.layout}.{finding.name} ({finding.kind}): {names}")
        for note in finding.notes:
            lines.append(f"  {note}")
    if wrapped_clean:
        lines.append("")
        lines.append("Servers already wrapped with fastmcp-apikey-oauth stdio or proxy:")
        for finding in wrapped_clean:
            lines.append(f"- {finding.layout}.{finding.name}")
    lines.append("")
    lines.append("Suggested mcp.json (secret values removed; this command does not write the file):")
    lines.append(_dump(report.suggested).rstrip())
    diff = redacted_diff(report)
    if diff:
        lines.append("")
        lines.append("Redacted diff:")
        lines.append(diff.rstrip())
    return _scrub("\n".join(lines) + "\n", report.secret_values)


def format_json(report: SuggestReport) -> str:
    """Pretty-printed suggested mcp.json. Secret values are absent."""

    return _scrub(_dump(report.suggested), report.secret_values)


def redacted_diff(report: SuggestReport) -> str:
    """Unified diff of the redacted original against the suggested config."""

    before = _dump(report.original_redacted).splitlines(keepends=True)
    after = _dump(report.suggested).splitlines(keepends=True)
    diff = difflib.unified_diff(
        before,
        after,
        fromfile=f"{report.path} (redacted)",
        tofile=f"{report.path} (suggested)",
    )
    return _scrub("".join(diff), report.secret_values)


def redact_config(config: Mapping[str, Any], secret_values: Collection[str] | None = None) -> dict[str, Any]:
    """Copy ``config`` and replace credential values with ``<redacted>``."""

    values = set(secret_values or ())
    redacted = _copy_json(config)
    for layout in _LAYOUT_KEYS:
        servers = redacted.get(layout)
        if not isinstance(servers, dict):
            continue
        for entry in servers.values():
            if not isinstance(entry, dict):
                continue
            env = entry.get("env")
            if isinstance(env, dict):
                entry["env"] = {
                    key: REDACTED if _env_holds_secret(str(key), value) else _redact_value(value, values)
                    for key, value in env.items()
                }
            headers = entry.get("headers")
            if isinstance(headers, dict):
                entry["headers"] = {
                    key: REDACTED if _header_holds_secret(str(key), value) else _redact_value(value, values)
                    for key, value in headers.items()
                }
    tree = _redact_tree(redacted, values)
    if not isinstance(tree, dict):
        raise SuggestError("Redacted config must remain a JSON object.")
    return tree


def is_placeholder(value: object) -> bool:
    """True when ``value`` is empty or an env/input reference, not a literal secret."""

    if value is None:
        return True
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if stripped == "":
        return True
    return bool(_PLACEHOLDER.fullmatch(stripped) or _BEARER_PLACEHOLDER.fullmatch(stripped))


def is_secret_env_name(name: str) -> bool:
    """True when an environment variable name looks like a credential."""

    if not isinstance(name, str) or not name:
        return False
    upper = name.upper()
    if upper in _SAFE_ENV_NAMES:
        return False
    compact = upper.replace("-", "_")
    return any(marker in compact for marker in _SECRET_ENV_MARKERS)


def is_secret_header_name(name: str) -> bool:
    """True when an HTTP header name typically carries a credential."""

    if not isinstance(name, str) or not name:
        return False
    lowered = name.lower().replace("_", "-")
    if lowered in {"authorization", "proxy-authorization", "x-api-key", "api-key", "apikey", "x-auth-token"}:
        return True
    if lowered.endswith(("-token", "-key", "-secret", "-password")):
        return True
    return "api-key" in lowered or "apikey" in lowered or "auth-token" in lowered


def is_wrapped_stdio(entry: Mapping[str, Any]) -> bool:
    """True when the stdio entry already launches ``fastmcp-apikey-oauth stdio``."""

    return _wrapped_command(entry, "stdio")


def is_wrapped_proxy(entry: Mapping[str, Any]) -> bool:
    """True when the entry already launches ``fastmcp-apikey-oauth proxy``."""

    return _wrapped_command(entry, "proxy")


def _wrapped_command(entry: Mapping[str, Any], command_name: str) -> bool:
    tokens = _command_tokens(entry)
    if not tokens:
        return False
    lowered = [_basename(token) for token in tokens]
    for index, token in enumerate(lowered):
        if token in _WRAPPER_NAMES or tokens[index].endswith("fastmcp_apikey_oauth"):
            rest = tokens[index + 1 :]
            return command_name in rest
        if token in {"python", "python3"} and index + 2 < len(tokens):
            if tokens[index + 1] == "-m" and _basename(tokens[index + 2]) in _WRAPPER_NAMES:
                return command_name in tokens[index + 3 :]
    return False


def _layouts(config: Mapping[str, Any], path: str) -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    for key in _LAYOUT_KEYS:
        if key not in config:
            continue
        servers = config[key]
        if not isinstance(servers, dict):
            raise SuggestError(f"{path}: {key} must be a JSON object.")
        found.append((key, servers))
    if not found:
        raise SuggestError(f"{path} must contain a top-level mcpServers or servers object.")
    return found


def _analyze_server(layout: str, name: str, entry: Mapping[str, Any]) -> tuple[ServerFinding, dict[str, Any]]:
    rewritten = _copy_json(entry)
    command = entry.get("command")
    url = _http_url(entry)
    if is_wrapped_proxy(entry):
        return _analyze_http(layout, name, entry, rewritten)
    if isinstance(command, str) and command:
        return _analyze_stdio(layout, name, entry, rewritten)
    if url is not None:
        return _analyze_http(layout, name, entry, rewritten)
    return (
        ServerFinding(layout=layout, name=name, kind="unknown", secret_names=(), already_clean=False),
        rewritten,
    )


def _analyze_stdio(
    layout: str,
    name: str,
    entry: Mapping[str, Any],
    rewritten: dict[str, Any],
) -> tuple[ServerFinding, dict[str, Any]]:
    secret_names = tuple(_secret_env_names(entry.get("env")))
    wrapped = is_wrapped_stdio(entry)
    if wrapped and not secret_names:
        return (
            ServerFinding(
                layout=layout,
                name=name,
                kind="wrapped",
                secret_names=(),
                already_clean=True,
                notes=("Already wrapped with fastmcp-apikey-oauth stdio.",),
            ),
            rewritten,
        )
    if not secret_names:
        return (
            ServerFinding(layout=layout, name=name, kind="stdio", secret_names=(), already_clean=False),
            rewritten,
        )

    rewritten = _strip_secret_env(rewritten, secret_names)
    notes: list[str] = []
    if wrapped:
        notes.append("This entry already launches fastmcp-apikey-oauth stdio. Remove the leftover secret env var(s).")
        kind: ServerKind = "wrapped"
    else:
        rewritten = _wrap_stdio(name, entry, rewritten, secret_names)
        command_preview = _wrap_preview(name, entry, secret_names)
        notes.append(f"Rewrite the entry to: {command_preview}")
        notes.append("Remove the secret env var(s) from env. Remaining non-secret env vars stay in place.")
        kind = "stdio"
        if len(secret_names) > 1:
            notes.append(
                "stdio accepts repeated --env-var flags. Each secret is stored in the OS keyring "
                "under this server's --service name."
            )
    return (
        ServerFinding(
            layout=layout,
            name=name,
            kind=kind,
            secret_names=secret_names,
            already_clean=False,
            notes=tuple(notes),
        ),
        rewritten,
    )


def _analyze_http(
    layout: str,
    name: str,
    entry: Mapping[str, Any],
    rewritten: dict[str, Any],
) -> tuple[ServerFinding, dict[str, Any]]:
    secret_names = tuple(_secret_header_names(entry.get("headers")))
    wrapped = is_wrapped_proxy(entry)
    if wrapped and not secret_names:
        return (
            ServerFinding(
                layout=layout,
                name=name,
                kind="proxy",
                secret_names=(),
                already_clean=True,
                notes=("Already wrapped with fastmcp-apikey-oauth proxy.",),
            ),
            rewritten,
        )
    if not secret_names:
        return (
            ServerFinding(layout=layout, name=name, kind="http", secret_names=(), already_clean=False),
            rewritten,
        )
    rewritten = _strip_secret_headers(rewritten, secret_names)
    url = _http_url(entry) or ""
    notes: list[str] = []
    if wrapped:
        notes.append("This entry already launches fastmcp-apikey-oauth proxy. Remove the leftover secret header(s).")
        kind: ServerKind = "proxy"
    else:
        rewritten = _wrap_http(name, entry, rewritten, secret_names)
        notes.append(f"Rewrite the entry to: {_wrap_http_preview(name, entry, secret_names)}")
        notes.append(
            "The local proxy stores the API key in the OS keyring and adds it only as the configured header. "
            "mcp.json keeps the launch command and no key."
        )
        notes.append(
            "If you own the Python HTTP MCP server, you can use ApiKeyOAuthProvider instead "
            "(OAuth 2.1 + PKCE + DCR) and keep only the server URL in mcp.json."
        )
        kind = "http"
        if len(secret_names) > 1:
            notes.append(
                "proxy accepts one --header. The suggested rewrite uses the first credential header. "
                "Remove any remaining secret headers."
            )
        if url and not _proxy_url_allowed(url):
            notes.append("The remote URL must use HTTPS, or HTTP on localhost, 127.0.0.1, or [::1].")
    return (
        ServerFinding(
            layout=layout,
            name=name,
            kind=kind,
            secret_names=secret_names,
            already_clean=False,
            notes=tuple(notes),
        ),
        rewritten,
    )


def _wrap_stdio(
    name: str,
    entry: Mapping[str, Any],
    rewritten: dict[str, Any],
    secret_names: Sequence[str],
) -> dict[str, Any]:
    original_command = str(entry["command"])
    original_args = _string_args(entry.get("args"))
    service = resolve_service_name(name, [original_command, *original_args])
    args: list[str] = ["fastmcp-apikey-oauth", "stdio"]
    for env_var in secret_names:
        args.extend(["--env-var", env_var])
    args.extend(["--service", service, "--", original_command, *original_args])
    rewritten["command"] = "uvx"
    rewritten["args"] = args
    return rewritten


def _wrap_http(
    name: str,
    entry: Mapping[str, Any],
    rewritten: dict[str, Any],
    secret_names: Sequence[str],
) -> dict[str, Any]:
    url = _http_url(entry) or ""
    header = secret_names[0]
    service = resolve_proxy_service_name(name, url or "https://proxy.invalid")
    args = ["fastmcp-apikey-oauth", "proxy", url, "--header", header, "--service", service]
    if _authorization_is_raw(header, entry.get("headers")):
        args.append("--raw-header")
    rewritten["command"] = "uvx"
    rewritten["args"] = args
    rewritten.pop("url", None)
    rewritten.pop("serverUrl", None)
    rewritten.pop("type", None)
    return rewritten


def _wrap_http_preview(name: str, entry: Mapping[str, Any], secret_names: Sequence[str]) -> str:
    url = _http_url(entry) or ""
    header = secret_names[0]
    service = resolve_proxy_service_name(name, url or "https://proxy.invalid")
    parts = ["uvx", "fastmcp-apikey-oauth", "proxy", url, "--header", header, "--service", service]
    if _authorization_is_raw(header, entry.get("headers")):
        parts.append("--raw-header")
    return " ".join(parts)


def _authorization_is_raw(header: str, headers: object) -> bool:
    if header.lower() != "authorization" or not isinstance(headers, dict):
        return False
    value = headers.get(header)
    if value is None:
        for key, item in headers.items():
            if isinstance(key, str) and key.lower() == "authorization":
                value = item
                break
    if not isinstance(value, str):
        return False
    return not value.strip().lower().startswith("bearer ")


def _proxy_url_allowed(url: str) -> bool:
    from fastmcp_apikey_oauth.http_mcp import ProxyUrlError, validate_remote_mcp_url

    try:
        validate_remote_mcp_url(url)
    except ProxyUrlError:
        return False
    return True


def _wrap_preview(name: str, entry: Mapping[str, Any], secret_names: Sequence[str]) -> str:
    original_command = str(entry["command"])
    original_args = _string_args(entry.get("args"))
    service = resolve_service_name(name, [original_command, *original_args])
    parts = ["uvx", "fastmcp-apikey-oauth", "stdio"]
    for env_var in secret_names:
        parts.extend(["--env-var", env_var])
    parts.extend(["--service", service, "--", original_command, *original_args])
    return " ".join(parts)


def _strip_secret_env(entry: dict[str, Any], secret_names: Sequence[str]) -> dict[str, Any]:
    env = entry.get("env")
    if not isinstance(env, dict):
        return entry
    remaining = {key: value for key, value in env.items() if key not in secret_names}
    if remaining:
        entry["env"] = remaining
    else:
        entry.pop("env", None)
    return entry


def _strip_secret_headers(entry: dict[str, Any], secret_names: Sequence[str]) -> dict[str, Any]:
    headers = entry.get("headers")
    if not isinstance(headers, dict):
        return entry
    remaining = {key: value for key, value in headers.items() if key not in secret_names}
    if remaining:
        entry["headers"] = remaining
    else:
        entry.pop("headers", None)
    return entry


def _secret_env_names(env: object) -> list[str]:
    if not isinstance(env, dict):
        return []
    names: list[str] = []
    for key, value in env.items():
        if isinstance(key, str) and _env_holds_secret(key, value):
            names.append(key)
    return names


def _secret_header_names(headers: object) -> list[str]:
    if not isinstance(headers, dict):
        return []
    names: list[str] = []
    for key, value in headers.items():
        if isinstance(key, str) and _header_holds_secret(key, value):
            names.append(key)
    return names


def _env_holds_secret(name: str, value: object) -> bool:
    return is_secret_env_name(name) and not is_placeholder(value)


def _header_holds_secret(name: str, value: object) -> bool:
    return is_secret_header_name(name) and not is_placeholder(value)


def _http_url(entry: Mapping[str, Any]) -> str | None:
    for key in ("url", "serverUrl"):
        value = entry.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _command_tokens(entry: Mapping[str, Any]) -> list[str]:
    tokens: list[str] = []
    command = entry.get("command")
    if isinstance(command, str) and command:
        tokens.append(command)
    tokens.extend(_string_args(entry.get("args")))
    return tokens


def _string_args(args: object) -> list[str]:
    if not isinstance(args, list):
        return []
    return [item for item in args if isinstance(item, str)]


def _basename(token: str) -> str:
    cleaned = token.replace("\\", "/").rstrip("/")
    return cleaned.rsplit("/", 1)[-1]


def _collect_secret_values(config: Mapping[str, Any], layouts: Sequence[tuple[str, dict[str, Any]]]) -> set[str]:
    values: set[str] = set()
    for _layout, servers in layouts:
        for entry in servers.values():
            if not isinstance(entry, dict):
                continue
            env = entry.get("env")
            if isinstance(env, dict):
                for key, value in env.items():
                    if isinstance(key, str) and _env_holds_secret(key, value) and isinstance(value, str) and value:
                        values.add(value)
            headers = entry.get("headers")
            if isinstance(headers, dict):
                for key, value in headers.items():
                    if isinstance(key, str) and _header_holds_secret(key, value) and isinstance(value, str) and value:
                        values.add(value)
                        stripped = value.strip()
                        if stripped.lower().startswith("bearer "):
                            token = stripped[7:].strip()
                            if token:
                                values.add(token)
    return {value for value in values if value}


def _copy_json(value: Any) -> Any:
    copied: Any = json.loads(json.dumps(value))
    return copied


def _dump(value: Mapping[str, Any]) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def _redact_value(value: object, secrets: Collection[str]) -> object:
    if isinstance(value, str):
        return _scrub(value, secrets)
    return value


def _redact_tree(value: Any, secrets: Collection[str]) -> Any:
    if isinstance(value, dict):
        return {key: _redact_tree(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_tree(item, secrets) for item in value]
    if isinstance(value, str):
        return _scrub(value, secrets)
    return value


def _scrub(text: str, secrets: Collection[str]) -> str:
    redacted = text
    for secret in secrets:
        if secret and secret in redacted:
            redacted = redacted.replace(secret, REDACTED)
    return redacted
