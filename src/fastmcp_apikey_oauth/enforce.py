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
from fastmcp_apikey_oauth.permissions import filter_listed_tools

_DENIED = "Tool is not permitted"


def attach_tool_permissions(server: Any, provider: Any) -> None:
    """Enable two-step ``/connect`` and enforce the saved policy on ``server``."""

    bind = getattr(provider, "bind_tool_source", None)
    if callable(bind):
        bind(server)
    else:
        core = getattr(getattr(provider, "_state", None), "core", None)
        setter = getattr(core, "set_list_tools", None)
        if callable(setter):
            setter(lambda: list_server_tools(server))
    _install_enforcement(server)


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
            return filter_listed_tools(list(tools), current_tool_permissions())

        async def on_call_tool(self, context: Any, call_next: Any) -> Any:
            policy = current_tool_permissions()
            name = getattr(getattr(context, "message", None), "name", None)
            if policy is not None and (not isinstance(name, str) or not policy.allows(name)):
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
            filtered = filter_listed_tools(list(tools), policy)
            copier = getattr(result, "model_copy", None)
            if callable(copier):
                return copier(update={"tools": filtered})
            result.tools = filtered
            return result

        async def on_call_tool(self, ctx: Any, params: Any, call_next: Any) -> Any:
            policy = current_tool_permissions()
            name = getattr(params, "name", None)
            if policy is not None and (not isinstance(name, str) or not policy.allows(name)):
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
        filtered = filter_listed_tools(list(tools), policy)
        listed.tools = filtered
        return result

    async def call_handler(req: Any) -> Any:
        policy = current_tool_permissions()
        name = getattr(getattr(req, "params", None), "name", None)
        if policy is not None and (not isinstance(name, str) or not policy.allows(name)):
            maker = getattr(lowlevel, "_make_error_result", None)
            if callable(maker):
                return maker(_DENIED)
            raise RuntimeError(_DENIED)
        return await original_call(req)

    handlers[list_type] = list_handler
    handlers[call_type] = call_handler
    return True


def _mcp1_list_result(result: Any) -> Any:
    root = getattr(result, "root", result)
    if getattr(root, "tools", None) is not None:
        return root
    inner = getattr(result, "result", None)
    if getattr(inner, "tools", None) is not None:
        return inner
    return None
