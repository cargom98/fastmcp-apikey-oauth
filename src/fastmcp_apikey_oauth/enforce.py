"""Attach tool listing and runtime permission enforcement to an MCP server.

``attach_tool_permissions(server, provider)`` is the ergonomic HTTP hook. It
lists tools from the server during ``/connect`` Step 2 and filters
``tools/list`` / blocks ``tools/call`` from the token's saved policy.
"""

from __future__ import annotations

import inspect
from collections.abc import Sequence
from typing import Any

from fastmcp_apikey_oauth.context import current_tool_permissions
from fastmcp_apikey_oauth.permissions import MANAGE_TOOL_NAME, filter_listed_tools

_DENIED = "Tool is not permitted"
MANAGE_TOOL_DESCRIPTION = (
    "Create a one-time browser link so the user can update the API key and the saved "
    "Read/Write tool permissions for this connection. Show the returned URL to the user. "
    "The link expires in 10 minutes and works once. This tool stays available even when "
    "other tools are turned off."
)


def attach_tool_permissions(server: Any, provider: Any, *, register_manage_tool: bool = True) -> None:
    """Enable two-step ``/connect`` and enforce the saved policy on ``server``.

    ``register_manage_tool`` adds ``update_api_key_and_permissions``, which returns
    a one-time ``/manage`` URL. That tool stays callable after a saved policy would
    otherwise hide it. Pass ``False`` to skip the tool and call
    :func:`add_manage_auth_tool` later.
    """

    bind = getattr(provider, "bind_tool_source", None)
    if callable(bind):
        bind(server)
    else:
        core = getattr(getattr(provider, "_state", None), "core", None)
        setter = getattr(core, "set_list_tools", None)
        if callable(setter):
            setter(lambda: list_server_tools(server))
    _install_enforcement(server)
    if register_manage_tool:
        add_manage_auth_tool(server, provider)


def add_manage_auth_tool(server: Any, provider: Any) -> None:
    """Register the built-in tool that returns a one-time ``/manage`` URL."""

    if getattr(server, "_fastmcp_apikey_oauth_manage_tool", False):
        return

    async def update_api_key_and_permissions() -> str:
        """Return a one-time page that updates the API key and tool permissions."""

        creator = getattr(provider, "create_manage_url", None)
        if not callable(creator):
            raise RuntimeError("This server cannot open an update page")
        url = await creator()
        return (
            "Open this one-time page to update the saved API key and tool permissions. "
            "The link expires in 10 minutes, works once, and does not contain the API key.\n" + str(url)
        )

    update_api_key_and_permissions.__name__ = MANAGE_TOOL_NAME
    if not _register_tool(server, update_api_key_and_permissions):
        raise TypeError("add_manage_auth_tool() needs a FastMCP or mcp SDK server")
    server._fastmcp_apikey_oauth_manage_tool = True


async def list_server_tools(server: Any) -> Sequence[object]:
    """Return the tools ``server`` currently exposes, without permission filtering."""

    list_tools = getattr(server, "list_tools", None)
    if not callable(list_tools):
        raise RuntimeError("server does not expose list_tools()")
    kwargs: dict[str, Any] = {}
    try:
        signature = inspect.signature(list_tools)
    except (TypeError, ValueError):
        signature = None
    if signature is not None and "run_middleware" in signature.parameters:
        kwargs["run_middleware"] = False
    result = list_tools(**kwargs)
    if inspect.isawaitable(result):
        result = await result
    if result is None:
        return []
    return list(result)


def _install_enforcement(server: Any) -> None:
    if getattr(server, "_fastmcp_apikey_oauth_permissions", False):
        return
    if _install_fastmcp_middleware(server):
        server._fastmcp_apikey_oauth_permissions = True
        return
    if _install_mcp2_middleware(server):
        server._fastmcp_apikey_oauth_permissions = True
        return
    if _install_mcp1_handlers(server):
        server._fastmcp_apikey_oauth_permissions = True
        return
    raise TypeError("attach_tool_permissions() needs a FastMCP or mcp SDK server")


def _install_fastmcp_middleware(server: Any) -> bool:
    add_middleware = getattr(server, "add_middleware", None)
    if not callable(add_middleware):
        return False
    try:
        from fastmcp.server.middleware import Middleware
    except Exception:
        return False

    class ToolPermissionMiddleware(Middleware):
        async def on_list_tools(self, context: Any, call_next: Any) -> Any:
            tools = await call_next(context)
            return _filter_tools(list(tools), current_tool_permissions())

        async def on_call_tool(self, context: Any, call_next: Any) -> Any:
            policy = current_tool_permissions()
            name = getattr(getattr(context, "message", None), "name", None)
            if not _call_allowed(policy, name):
                from fastmcp.exceptions import ToolError

                raise ToolError(_DENIED)
            return await call_next(context)

    add_middleware(ToolPermissionMiddleware())
    return True


def _install_mcp2_middleware(server: Any) -> bool:
    middleware = getattr(server, "middleware", None)
    if not isinstance(middleware, list):
        lowlevel = getattr(server, "_lowlevel_server", None)
        middleware = getattr(lowlevel, "middleware", None)
    if not isinstance(middleware, list):
        return False
    try:
        from mcp.server._method_middleware import MethodMiddleware
        from mcp.shared.exceptions import MCPError
        from mcp_types.jsonrpc import INVALID_PARAMS
    except Exception:
        return False

    class ToolPermissionMiddleware(MethodMiddleware):
        async def on_list_tools(self, ctx: Any, params: Any, call_next: Any) -> Any:
            result = await call_next(ctx, params)
            policy = current_tool_permissions()
            if policy is None:
                return result
            tools = getattr(result, "tools", None)
            if tools is None:
                return result
            filtered = _filter_tools(list(tools), policy)
            copier = getattr(result, "model_copy", None)
            if callable(copier):
                return copier(update={"tools": filtered})
            result.tools = filtered
            return result

        async def on_call_tool(self, ctx: Any, params: Any, call_next: Any) -> Any:
            policy = current_tool_permissions()
            name = getattr(params, "name", None)
            if not _call_allowed(policy, name):
                raise MCPError(code=INVALID_PARAMS, message=_DENIED)
            return await call_next(ctx, params)

    middleware.append(ToolPermissionMiddleware())
    return True


def _install_mcp1_handlers(server: Any) -> bool:
    lowlevel = getattr(server, "_mcp_server", None)
    handlers = getattr(lowlevel, "request_handlers", None)
    if not isinstance(handlers, dict):
        return False
    try:
        from mcp import types
    except Exception:
        return False
    list_type = getattr(types, "ListToolsRequest", None)
    call_type = getattr(types, "CallToolRequest", None)
    if list_type is None or call_type is None:
        return False
    original_list = handlers.get(list_type)
    original_call = handlers.get(call_type)
    if original_list is None or original_call is None:
        return False

    async def list_handler(req: Any) -> Any:
        result = await original_list(req)
        policy = current_tool_permissions()
        if policy is None:
            return result
        listed = _mcp1_list_result(result)
        if listed is None:
            return result
        tools = getattr(listed, "tools", None)
        if tools is None:
            return result
        filtered = _filter_tools(list(tools), policy)
        listed.tools = filtered
        return result

    async def call_handler(req: Any) -> Any:
        policy = current_tool_permissions()
        name = getattr(getattr(req, "params", None), "name", None)
        if not _call_allowed(policy, name):
            maker = getattr(lowlevel, "_make_error_result", None)
            if callable(maker):
                return maker(_DENIED)
            raise RuntimeError(_DENIED)
        return await original_call(req)

    handlers[list_type] = list_handler
    handlers[call_type] = call_handler
    return True


def _call_allowed(policy: Any, name: object) -> bool:
    """The built-in manage tool stays callable. Every other tool follows the policy."""

    if not isinstance(name, str) or not name:
        return policy is None
    if name == MANAGE_TOOL_NAME:
        return True
    if policy is None:
        return True
    return bool(policy.allows(name))


def _filter_tools(tools: Sequence[object], policy: Any) -> list[object]:
    filtered = filter_listed_tools(tools, policy)
    if policy is None:
        return filtered
    names = {_tool_name(tool) for tool in filtered}
    for tool in tools:
        name = _tool_name(tool)
        if name == MANAGE_TOOL_NAME and name not in names:
            filtered.append(tool)
    return filtered


def _tool_name(tool: object) -> str | None:
    if isinstance(tool, dict):
        name = tool.get("name")
        return name if isinstance(name, str) and name else None
    name = getattr(tool, "name", None)
    return name if isinstance(name, str) and name else None


def _register_tool(server: Any, fn: Any) -> bool:
    """Register ``fn`` on FastMCP or the official SDK without importing either."""

    tool = getattr(server, "tool", None)
    if not callable(tool):
        return False
    keyword_sets: tuple[dict[str, Any], ...] = (
        {"name": MANAGE_TOOL_NAME, "description": MANAGE_TOOL_DESCRIPTION, "annotations": {"readOnlyHint": True}},
        {"name": MANAGE_TOOL_NAME, "description": MANAGE_TOOL_DESCRIPTION},
    )
    for kwargs in keyword_sets:
        try:
            decorator = tool(**kwargs)
        except TypeError:
            decorator = None
        except Exception:
            continue
        if callable(decorator):
            try:
                decorator(fn)
            except TypeError:
                pass
            except Exception:
                continue
            else:
                return True
        try:
            tool(fn, **kwargs)
        except TypeError:
            continue
        except Exception:
            continue
        return True
    try:
        decorated = tool(fn)
    except Exception:
        return False
    if callable(decorated):
        try:
            decorated(fn)
        except TypeError:
            return True
    return True


def _mcp1_list_result(result: Any) -> Any:
    root = getattr(result, "root", result)
    if getattr(root, "tools", None) is not None:
        return root
    inner = getattr(result, "result", None)
    if getattr(inner, "tools", None) is not None:
        return inner
    return None
