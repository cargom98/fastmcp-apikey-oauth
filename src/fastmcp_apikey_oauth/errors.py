"""Errors raised by the OAuth core and by ``get_api_key()``."""


class ApiKeyOAuthError(Exception):
    """The current request has no upstream API key.

    Raised by :func:`fastmcp_apikey_oauth.get_api_key` outside an authenticated
    HTTP request. The message never includes a key, a token, or a transaction id.
    """


class InvalidApiKey(Exception):
    """``validate_key`` rejected the submitted API key.

    Raise this or :class:`ValueError` from ``validate_key``. The form renders a
    generic failure and does not include the exception text.
    """


class CoreError(Exception):
    """OAuth or form failure mapped onto an HTTP or OAuth error by an adapter."""

    def __init__(self, code: str, description: str) -> None:
        self.code = code
        self.description = description
        super().__init__(description)
