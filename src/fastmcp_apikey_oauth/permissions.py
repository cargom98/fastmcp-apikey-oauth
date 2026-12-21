"""Read/Write tool classification and saved permission policy evaluation.

MCP ``annotations`` win when they are set. Otherwise a name heuristic classifies
the tool. Unknown or mutating names are ``write`` so a missing hint fails closed.
A saved policy allows only tools the user enabled. Tools that appear later are
denied until the user saves again.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

ToolCategory = Literal["read", "write"]

READ_VERBS = frozenset(
    {
        "get",
        "list",
        "read",
        "search",
        "find",
        "fetch",
        "query",
        "describe",
        "show",
        "check",
        "status",
        "count",
        "inspect",
        "lookup",
        "view",
        "verify",
        "resolve",
    }
)

_TOKEN = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_POLICY_VERSION = 1


@dataclass(frozen=True)
class ToolInfo:
    """One discovered MCP tool, already classified."""

    name: str
    description: str
    category: ToolCategory


@dataclass(frozen=True)
class ToolPermissionPolicy:
    """Saved Read/Write choices for one sign-in or stdio service.

    ``tools`` holds an explicit allow/deny for every tool known at save time.
    A name that is absent from ``tools`` is denied.
    """

    allow_read: bool
    allow_write: bool
    tools: dict[str, bool]
    known: tuple[str, ...]

    def allows(self, name: str) -> bool:
        """Return whether ``name`` may be listed or called."""

        if not isinstance(name, str) or not name:
            return False
        if name in self.tools:
            return bool(self.tools[name])
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": _POLICY_VERSION,
            "allow_read": self.allow_read,
            "allow_write": self.allow_write,
            "tools": dict(self.tools),
            "known": list(self.known),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any] | None) -> ToolPermissionPolicy | None:
        if payload is None:
            return None
        if not isinstance(payload, Mapping):
            return None
        raw_tools = payload.get("tools")
        tools: dict[str, bool] = {}
        if isinstance(raw_tools, Mapping):
            for key, value in raw_tools.items():
                if isinstance(key, str) and key:
                    tools[key] = bool(value)
        known_raw = payload.get("known")
        known: list[str] = []
        if isinstance(known_raw, Sequence) and not isinstance(known_raw, str | bytes):
            known = [item for item in known_raw if isinstance(item, str) and item]
        elif tools:
            known = list(tools)
        return cls(
            allow_read=bool(payload.get("allow_read", True)),
            allow_write=bool(payload.get("allow_write", False)),
            tools=tools,
            known=tuple(known),
        )

    @classmethod
    def from_json(cls, raw: str | None) -> ToolPermissionPolicy | None:
        if not raw:
            return None
        try:
            loaded = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(loaded, dict):
            return None
        return cls.from_dict(loaded)


# Built-in HTTP tool that opens the in-place update page. Enforcement always
# allows it, even when a saved policy would deny a tool of this name.
MANAGE_TOOL_NAME = "update_api_key_and_permissions"


def default_policy(tools: Sequence[ToolInfo]) -> ToolPermissionPolicy:
    """Read tools enabled, Write tools disabled."""

    mapping = {tool.name: tool.category == "read" for tool in tools}
    return ToolPermissionPolicy(
        allow_read=True,
        allow_write=False,
        tools=mapping,
        known=tuple(tool.name for tool in tools),
    )


def display_policy(existing: ToolPermissionPolicy | None, tools: Sequence[ToolInfo]) -> ToolPermissionPolicy:
    """Checkbox state for Step 2.

    Saved allow and deny choices stay checked as the user left them. A tool
    that was not in the saved policy starts enabled when it is Read and
    disabled when it is Write. ``None`` is the first-run default.
    """

    if existing is None:
        return default_policy(tools)
    previously = set(existing.tools) | set(existing.known)
    mapping: dict[str, bool] = {}
    for tool in tools:
        if tool.name in previously:
            mapping[tool.name] = existing.allows(tool.name)
        else:
            mapping[tool.name] = tool.category == "read"
    read_names = [tool.name for tool in tools if tool.category == "read"]
    write_names = [tool.name for tool in tools if tool.category == "write"]
    allow_read = all(mapping[name] for name in read_names) if read_names else existing.allow_read
    allow_write = all(mapping[name] for name in write_names) if write_names else existing.allow_write
    return ToolPermissionPolicy(
        allow_read=allow_read,
        allow_write=allow_write,
        tools=mapping,
        known=tuple(tool.name for tool in tools),
    )


def format_permission_status(service_name: str, policy: ToolPermissionPolicy | None) -> str:
    """One line for ``key status``. Tool names only. Never a secret."""

    if policy is None:
        return f"No tool permission policy stored for {service_name}."
    ordered = list(policy.known)
    for name in policy.tools:
        if name not in ordered:
            ordered.append(name)
    allowed = [name for name in ordered if policy.allows(name)]
    total = len(ordered)
    if allowed:
        return f"Tool permissions for {service_name}: {len(allowed)} of {total} tools allowed ({', '.join(allowed)})."
    return f"Tool permissions for {service_name}: 0 of {total} tools allowed."


def policy_from_selection(
    tools: Sequence[ToolInfo],
    enabled_names: Iterable[str],
    *,
    allow_read: bool | None = None,
    allow_write: bool | None = None,
) -> ToolPermissionPolicy:
    """Build a policy from the tools discovered on Step 2 and the checked names."""

    enabled = {name for name in enabled_names if isinstance(name, str)}
    mapping = {tool.name: tool.name in enabled for tool in tools}
    read_tools = [tool.name for tool in tools if tool.category == "read"]
    write_tools = [tool.name for tool in tools if tool.category == "write"]
    resolved_read = all(mapping[name] for name in read_tools) if read_tools else True
    resolved_write = all(mapping[name] for name in write_tools) if write_tools else False
    if allow_read is not None and not read_tools:
        resolved_read = allow_read
    if allow_write is not None and not write_tools:
        resolved_write = allow_write
    return ToolPermissionPolicy(
        allow_read=resolved_read,
        allow_write=resolved_write,
        tools=mapping,
        known=tuple(tool.name for tool in tools),
    )


def classify_tool(name: str, annotations: object | None = None) -> ToolCategory:
    """Classify one tool as ``read`` or ``write``."""

    read_only, destructive = _annotation_hints(annotations)
    if read_only is True:
        return "read"
    if read_only is False or destructive is True:
        return "write"
    if _name_looks_readable(name):
        return "read"
    return "write"


def tool_info(tool: object) -> ToolInfo | None:
    """Normalize an MCP tool object, mapping, or ``ToolInfo``."""

    if isinstance(tool, ToolInfo):
        return tool
    name = _tool_name(tool)
    if not name:
        return None
    description = _tool_description(tool)
    annotations = _tool_annotations(tool)
    return ToolInfo(name=name, description=description, category=classify_tool(name, annotations))


def normalize_tools(tools: Iterable[object] | None) -> list[ToolInfo]:
    """Classify and de-duplicate discovered tools, preserving order."""

    if tools is None:
        return []
    seen: set[str] = set()
    normalized: list[ToolInfo] = []
    for item in tools:
        info = tool_info(item)
        if info is None or info.name in seen:
            continue
        seen.add(info.name)
        normalized.append(info)
    return normalized


def tools_to_payload(tools: Sequence[ToolInfo]) -> list[dict[str, str]]:
    return [{"name": tool.name, "description": tool.description, "category": tool.category} for tool in tools]


def tools_from_payload(payload: object) -> list[ToolInfo]:
    if not isinstance(payload, Sequence) or isinstance(payload, str | bytes):
        return []
    tools: list[ToolInfo] = []
    for item in payload:
        if isinstance(item, ToolInfo):
            tools.append(item)
            continue
        if not isinstance(item, Mapping):
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        description = item.get("description")
        category = item.get("category")
        if category not in {"read", "write"}:
            category = classify_tool(name, item.get("annotations"))
        tools.append(
            ToolInfo(
                name=name,
                description=description if isinstance(description, str) else "",
                category=category,
            )
        )
    return tools


def enabled_names_from_form(values: Sequence[str] | None, known: Sequence[ToolInfo]) -> list[str]:
    """Keep submitted tool names that were on the permissions page."""

    allowed = {tool.name for tool in known}
    selected: list[str] = []
    seen: set[str] = set()
    for value in values or ():
        if value in allowed and value not in seen:
            seen.add(value)
            selected.append(value)
    return selected


def filter_listed_tools(tools: Sequence[Any], policy: ToolPermissionPolicy | None) -> list[Any]:
    """Drop tools the policy does not allow. ``None`` leaves the list unchanged."""

    if policy is None:
        return list(tools)
    kept: list[Any] = []
    for tool in tools:
        name = _tool_name(tool)
        if name and policy.allows(name):
            kept.append(tool)
    return kept


def _name_looks_readable(name: str) -> bool:
    tokens = _tokens(name)
    if not tokens:
        return False
    if tokens[0] in READ_VERBS:
        return True
    lowered = name.lower()
    return lowered in READ_VERBS


def _tokens(name: str) -> list[str]:
    if not isinstance(name, str) or not name:
        return []
    parts = re.split(r"[^A-Za-z0-9]+", name)
    tokens: list[str] = []
    for part in parts:
        if not part:
            continue
        found = _TOKEN.findall(part)
        if found:
            tokens.extend(token.lower() for token in found)
        else:
            tokens.append(part.lower())
    return tokens


def _annotation_hints(annotations: object | None) -> tuple[bool | None, bool | None]:
    if annotations is None:
        return None, None
    payload = _annotation_mapping(annotations)
    if payload is None:
        return None, None
    read_only = _as_optional_bool(payload.get("readOnlyHint", payload.get("read_only_hint")))
    destructive = _as_optional_bool(payload.get("destructiveHint", payload.get("destructive_hint")))
    return read_only, destructive


def _annotation_mapping(annotations: object) -> Mapping[str, Any] | None:
    if isinstance(annotations, Mapping):
        return annotations
    dump = getattr(annotations, "model_dump", None)
    if callable(dump):
        try:
            dumped = dump(by_alias=True)
        except TypeError:
            dumped = dump()
        if isinstance(dumped, Mapping):
            return dumped
    return None


def _as_optional_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def _tool_name(tool: object) -> str | None:
    if isinstance(tool, Mapping):
        name = tool.get("name")
        return name if isinstance(name, str) and name else None
    name = getattr(tool, "name", None)
    return name if isinstance(name, str) and name else None


def _tool_description(tool: object) -> str:
    if isinstance(tool, Mapping):
        description = tool.get("description")
        return description.strip() if isinstance(description, str) else ""
    description = getattr(tool, "description", None)
    return description.strip() if isinstance(description, str) else ""


def _tool_annotations(tool: object) -> object | None:
    if isinstance(tool, Mapping):
        return tool.get("annotations")
    return getattr(tool, "annotations", None)
