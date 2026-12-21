"""Starlette handlers for ``GET /connect`` and ``POST /connect``.

The transaction id may be in the query string. The API key may not.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from fastmcp_apikey_oauth.core import OAuthCore, SubmitResult
from fastmcp_apikey_oauth.errors import CoreError
from fastmcp_apikey_oauth.form import (
    MANAGE_EXPIRED,
    RATE_LIMITED,
    SIGN_IN_EXPIRED,
    error_payload,
    message_page,
    security_headers,
    wants_json_response,
)

CSRF_COOKIE = "apikey_oauth_csrf"


def connect_handlers(
    core: OAuthCore,
) -> tuple[
    Callable[[Request], Awaitable[Response]],
    Callable[[Request], Awaitable[Response]],
]:
    """Return the GET and POST callables mounted at ``/connect``."""

    async def connect_get(request: Request) -> Response:
        txn = request.query_params.get("txn")
        try:
            rendered = await core.render_connect(txn)
        except CoreError:
            return _message(SIGN_IN_EXPIRED, 400)
        response = HTMLResponse(rendered.html, status_code=200, headers=security_headers(nonce=rendered.nonce))
        _set_csrf_cookie(response, request, rendered.csrf_token)
        return response

    async def connect_post(request: Request) -> Response:
        wants_json = wants_json_response(request.headers.get("accept"))
        if "api_key" in request.query_params:
            return _json_or_message(SIGN_IN_EXPIRED, 400, wants_json=wants_json)
        form = await request.form()
        txn = _form_str(form.get("txn"))
        api_key = _form_str(form.get("api_key"))
        form_csrf = _form_str(form.get("csrf_token"))
        step = _form_str(form.get("step"))
        if step == "permissions":
            enabled = [value for value in form.getlist("tool") if isinstance(value, str)]
            result = await core.submit_permissions(
                txn_id=txn,
                enabled_tools=enabled,
                form_csrf=form_csrf,
                cookie_csrf=request.cookies.get(CSRF_COOKIE),
                client_ip=_client_ip(request),
                api_key_in_query=False,
            )
        else:
            result = await core.submit_key(
                txn_id=txn,
                api_key=api_key,
                form_csrf=form_csrf,
                cookie_csrf=request.cookies.get(CSRF_COOKIE),
                client_ip=_client_ip(request),
                api_key_in_query=False,
                wants_json=wants_json,
            )
        return _connect_result(result, request, wants_json=wants_json)

    return connect_get, connect_post


def manage_handlers(
    core: OAuthCore,
) -> tuple[
    Callable[[Request], Awaitable[Response]],
    Callable[[Request], Awaitable[Response]],
]:
    """Return the GET and POST callables mounted at ``/manage``."""

    async def manage_get(request: Request) -> Response:
        txn = request.query_params.get("txn")
        try:
            rendered = await core.render_manage(txn)
        except CoreError:
            return _message(MANAGE_EXPIRED, 400, title="Update an API key")
        response = HTMLResponse(rendered.html, status_code=200, headers=security_headers(nonce=rendered.nonce))
        _set_csrf_cookie(response, request, rendered.csrf_token)
        return response

    async def manage_post(request: Request) -> Response:
        wants_json = wants_json_response(request.headers.get("accept"))
        if "api_key" in request.query_params:
            return _json_or_message(MANAGE_EXPIRED, 400, title="Update an API key", wants_json=wants_json)
        form = await request.form()
        txn = _form_str(form.get("txn"))
        api_key = _form_str(form.get("api_key"))
        form_csrf = _form_str(form.get("csrf_token"))
        step = _form_str(form.get("step"))
        keep_current = _form_str(form.get("keep_api_key")) == "yes"
        if step == "permissions":
            enabled = [value for value in form.getlist("tool") if isinstance(value, str)]
            result = await core.submit_manage_permissions(
                txn_id=txn,
                enabled_tools=enabled,
                form_csrf=form_csrf,
                cookie_csrf=request.cookies.get(CSRF_COOKIE),
                client_ip=_client_ip(request),
                api_key_in_query=False,
            )
        else:
            result = await core.submit_manage_key(
                txn_id=txn,
                api_key=api_key,
                keep_current=keep_current,
                form_csrf=form_csrf,
                cookie_csrf=request.cookies.get(CSRF_COOKIE),
                client_ip=_client_ip(request),
                api_key_in_query=False,
                wants_json=wants_json,
            )
        return _manage_result(result, request, wants_json=wants_json)

    return manage_get, manage_post


def _connect_result(result: SubmitResult, request: Request, *, wants_json: bool) -> Response:
    if result.kind == "json" and result.payload is not None:
        return _json_result(result, request)
    if result.kind == "redirect" and result.redirect_url:
        return RedirectResponse(result.redirect_url, status_code=302, headers=security_headers())
    if result.kind == "form" and result.html is not None:
        form_response = HTMLResponse(
            result.html,
            status_code=result.status_code,
            headers=security_headers(nonce=result.nonce),
        )
        if result.csrf_token:
            _set_csrf_cookie(form_response, request, result.csrf_token)
        return form_response
    if result.status_code == 429:
        if wants_json:
            return _json_result(
                SubmitResult(
                    kind="json",
                    status_code=429,
                    retry_after=result.retry_after,
                    payload=error_payload(RATE_LIMITED),
                ),
                request,
            )
        headers = security_headers()
        if result.retry_after is not None:
            headers["Retry-After"] = str(result.retry_after)
        return HTMLResponse(message_page(RATE_LIMITED), status_code=429, headers=headers)
    return _json_or_message(SIGN_IN_EXPIRED, 400, wants_json=wants_json)


def _manage_result(result: SubmitResult, request: Request, *, wants_json: bool) -> Response:
    if result.kind == "json" and result.payload is not None:
        return _json_result(result, request)
    if result.kind == "form" and result.html is not None:
        form_response = HTMLResponse(
            result.html,
            status_code=result.status_code,
            headers=security_headers(nonce=result.nonce),
        )
        if result.csrf_token:
            _set_csrf_cookie(form_response, request, result.csrf_token)
        return form_response
    if result.status_code == 429:
        if wants_json:
            return _json_result(
                SubmitResult(
                    kind="json",
                    status_code=429,
                    retry_after=result.retry_after,
                    payload=error_payload(RATE_LIMITED),
                ),
                request,
            )
        headers = security_headers()
        if result.retry_after is not None:
            headers["Retry-After"] = str(result.retry_after)
        return HTMLResponse(
            message_page(RATE_LIMITED, title="Update an API key"),
            status_code=429,
            headers=headers,
        )
    return _json_or_message(MANAGE_EXPIRED, 400, title="Update an API key", wants_json=wants_json)


def _json_result(result: SubmitResult, request: Request) -> JSONResponse:
    response = JSONResponse(
        result.payload or error_payload(SIGN_IN_EXPIRED),
        status_code=result.status_code,
        headers=security_headers(nonce=result.nonce),
    )
    if result.retry_after is not None:
        response.headers["Retry-After"] = str(result.retry_after)
    if result.csrf_token:
        _set_csrf_cookie(response, request, result.csrf_token)
    return response


def _json_or_message(
    text: str,
    status_code: int,
    *,
    title: str = "Connect an API key",
    wants_json: bool,
) -> Response:
    if wants_json:
        return JSONResponse(error_payload(text), status_code=status_code, headers=security_headers())
    return _message(text, status_code, title=title)


def _message(text: str, status_code: int, *, title: str = "Connect an API key") -> HTMLResponse:
    return HTMLResponse(message_page(text, title=title), status_code=status_code, headers=security_headers())


def _set_csrf_cookie(response: Response, request: Request, token: str) -> None:
    secure = request.url.scheme == "https"
    response.set_cookie(
        CSRF_COOKIE,
        token,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
        max_age=600,
    )


def _client_ip(request: Request) -> str:
    if request.client is None or not request.client.host:
        return "unknown"
    return request.client.host


def _form_str(value: object) -> str | None:
    if isinstance(value, str):
        return value
    return None
