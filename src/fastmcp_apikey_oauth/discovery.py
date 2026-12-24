"""Rewrite discovery documents the host SDK builds.

``mcp`` 2.3.0 copies ``ClientRegistrationOptions.valid_scopes`` into
authorization-server ``scopes_supported``, and ``mcp`` 1.x ``AuthSettings``
adds a trailing slash to a path-less issuer. Clients in this project compare
the issuer character for character and must not be pushed into requesting
``offline_access`` by metadata. These helpers rebuild the discovery routes
after the SDK has registered them.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from mcp.server.auth.handlers.metadata import MetadataHandler, ProtectedResourceMetadataHandler
from mcp.server.auth.routes import build_metadata, cors_middleware
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import ProtectedResourceMetadata
from pydantic import AnyHttpUrl, BaseModel, ConfigDict
from starlette.routing import BaseRoute, Route
from starlette.types import ASGIApp, Receive, Scope, Send

_DISCOVER = "server/discover"
_METHOD_NOT_FOUND = -32601


def preserved_url(value: str) -> AnyHttpUrl:
    """An ``AnyHttpUrl`` that keeps a path-less URL's trailing-slash spelling."""

    class _Url(BaseModel):
        model_config = ConfigDict(url_preserve_empty_path=True)
        url: AnyHttpUrl

    return _Url.model_validate({"url": value}).url


def registration_options(scopes: Iterable[str]) -> ClientRegistrationOptions:
    """DCR accepts every configured scope, including ``offline_access``.

    ``valid_scopes`` is what the SDK checks at registration. Advertised
    ``scopes_supported`` is computed separately and omits ``offline_access``.
    """

    ordered = sorted(scopes)
    return ClientRegistrationOptions(enabled=True, valid_scopes=ordered, default_scopes=ordered)


def revocation_options() -> RevocationOptions:
    """Serve and advertise ``/revoke``. The SDK leaves this off unless asked."""

    _allow_public_client_revocation()
    return RevocationOptions(enabled=True)


def _allow_public_client_revocation() -> None:
    """Let ``token_endpoint_auth_method=none`` clients omit ``client_secret`` on ``/revoke``.

    ``mcp`` 1.x marks ``RevocationRequest.client_secret`` required, so a public
    client that sends only ``token`` and ``client_id`` is rejected before the
    provider runs. ``mcp`` 2.x already defaults the field to ``None``. Client
    authentication still runs first and still requires a secret when the
    registered client has one.
    """

    try:
        from mcp.server.auth.handlers.revoke import RevocationRequest
    except ImportError:
        return
    field = RevocationRequest.model_fields.get("client_secret")
    if field is None or not field.is_required():
        return
    field.default = None
    RevocationRequest.model_rebuild(force=True)


def rewrite_discovery_routes(
    routes: Sequence[BaseRoute],
    *,
    issuer: str,
    resource: str,
    accepted_scopes: Iterable[str],
) -> list[BaseRoute]:
    """Return ``routes`` with issuer, PRM, and advertised scopes corrected."""

    metadata = build_metadata(
        preserved_url(issuer),
        None,
        registration_options(accepted_scopes),
        revocation_options(),
    )
    metadata.issuer = preserved_url(issuer)
    advertised = sorted(scope for scope in accepted_scopes if scope != "offline_access")
    metadata.scopes_supported = advertised or None
    methods = list(metadata.token_endpoint_auth_methods_supported or [])
    if "none" not in methods:
        methods.append("none")
    metadata.token_endpoint_auth_methods_supported = methods
    # mcp 1.x metadata has no RFC 9207 advertisement field. The redirect still sends iss.
    if "authorization_response_iss_parameter_supported" in type(metadata).model_fields:
        metadata.authorization_response_iss_parameter_supported = True

    prm = ProtectedResourceMetadata(
        resource=preserved_url(resource),
        authorization_servers=[preserved_url(issuer)],
        scopes_supported=None,
    )
    as_endpoint = cors_middleware(MetadataHandler(metadata).handle, ["GET", "OPTIONS"])
    prm_endpoint = cors_middleware(ProtectedResourceMetadataHandler(prm).handle, ["GET", "OPTIONS"])

    rewritten: list[BaseRoute] = []
    saw_authorization = False
    saw_openid = False
    saw_root_prm = False
    for route in routes:
        path = getattr(route, "path", "")
        if not isinstance(path, str):
            rewritten.append(route)
            continue
        if path == "/.well-known/oauth-authorization-server" or path.startswith(
            "/.well-known/oauth-authorization-server/"
        ):
            rewritten.append(_route(path, as_endpoint, route))
            saw_authorization = True
            continue
        if path == "/.well-known/openid-configuration" or path.startswith("/.well-known/openid-configuration/"):
            rewritten.append(_route(path, as_endpoint, route))
            saw_openid = True
            continue
        if "oauth-protected-resource" in path:
            rewritten.append(_route(path, prm_endpoint, route))
            if path.rstrip("/") == "/.well-known/oauth-protected-resource":
                saw_root_prm = True
            continue
        rewritten.append(route)

    if not saw_authorization:
        rewritten.append(_route("/.well-known/oauth-authorization-server", as_endpoint, None))
    if not saw_openid:
        rewritten.append(_route("/.well-known/openid-configuration", as_endpoint, None))
    if not saw_root_prm:
        rewritten.append(_route("/.well-known/oauth-protected-resource", prm_endpoint, None))
    return rewritten


def finalize_starlette_app(app: Any, *, issuer: str, resource: str, accepted_scopes: Iterable[str]) -> Any:
    """Replace discovery routes on an already built Starlette app."""

    app.router.routes = rewrite_discovery_routes(
        list(app.router.routes),
        issuer=issuer,
        resource=resource,
        accepted_scopes=accepted_scopes,
    )
    wrap_legacy_discover(app)
    return app


def sdk_answers_discover() -> bool:
    """``mcp`` 2.x answers ``server/discover``. ``mcp`` 1.x does not."""

    try:
        major = int(version("mcp").split(".", 1)[0])
    except (PackageNotFoundError, ValueError):
        return False
    return major >= 2


def wrap_legacy_discover(app: Any) -> None:
    """On ``mcp`` 1.x, reject ``server/discover`` before the SDK logs union errors.

    The guard sits inside the existing bearer check, so an unauthenticated
    probe still gets ``401``. The JSON-RPC Method not found reply lets a
    2.4.1 client fall back to ``initialize``.
    """

    if sdk_answers_discover():
        return
    routes = getattr(getattr(app, "router", None), "routes", None)
    if not isinstance(routes, list):
        return
    for route in routes:
        path = getattr(route, "path", "")
        if path not in {"/mcp", "/sse"}:
            continue
        endpoint = getattr(route, "app", None) or getattr(route, "endpoint", None)
        if endpoint is None:
            continue
        inner = getattr(endpoint, "app", None)
        if inner is None:
            continue
        endpoint.app = _LegacyDiscoverFallback(inner)


class _LegacyDiscoverFallback:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return
        body = await _read_body(receive)
        message = _jsonrpc_object(body)
        if isinstance(message, dict) and message.get("method") == _DISCOVER and message.get("id") is not None:
            payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "error": {"code": _METHOD_NOT_FOUND, "message": "Method not found"},
                },
                separators=(",", ":"),
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": payload})
            return
        await self.app(scope, _replay_body(body, receive), send)


async def _read_body(receive: Receive) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunk = message.get("body", b"")
        if isinstance(chunk, bytes):
            chunks.append(chunk)
        if not message.get("more_body"):
            break
    return b"".join(chunks)


def _replay_body(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Any:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


def _jsonrpc_object(body: bytes) -> dict[str, Any] | None:
    try:
        loaded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _route(path: str, endpoint: Any, previous: BaseRoute | None) -> Route:
    methods = ["GET", "OPTIONS"]
    if isinstance(previous, Route) and previous.methods:
        methods = sorted(previous.methods)
    return Route(path, endpoint=endpoint, methods=methods)
