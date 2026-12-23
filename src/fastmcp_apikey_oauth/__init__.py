"""OAuth 2.1 API-key facade for Python MCP servers.

Import adapters from :mod:`fastmcp_apikey_oauth.mcp` or
:mod:`fastmcp_apikey_oauth.fastmcp`. Importing this package does not import
either host SDK.
"""

from fastmcp_apikey_oauth.config import ApiKeyOAuthConfig, FormOptions, RateLimit, RegistrationLimit
from fastmcp_apikey_oauth.context import (
    create_current_manage_url,
    current_api_key,
    current_tool_permissions,
    get_api_key,
)
from fastmcp_apikey_oauth.errors import ApiKeyOAuthError, InvalidApiKey
from fastmcp_apikey_oauth.permissions import ToolPermissionPolicy
from fastmcp_apikey_oauth.sqlite_store import SqliteTokenStore
from fastmcp_apikey_oauth.store import MemoryStore, TokenStore

__all__ = [
    "ApiKeyOAuthConfig",
    "ApiKeyOAuthError",
    "FormOptions",
    "InvalidApiKey",
    "MemoryStore",
    "RateLimit",
    "RegistrationLimit",
    "SqliteTokenStore",
    "TokenStore",
    "ToolPermissionPolicy",
    "create_current_manage_url",
    "current_api_key",
    "current_tool_permissions",
    "get_api_key",
]

__version__ = "0.13.0"
