"""Public configuration for ``ApiKeyOAuthProvider``."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Literal

from fastmcp_apikey_oauth.client_ip import TrustedProxy, parse_trusted_proxies
from fastmcp_apikey_oauth.keychain import KeychainUnavailable, get_or_create_wrapping_key
from fastmcp_apikey_oauth.urls import (
    default_resource_url,
    issuer_is_loopback,
    normalize_allowed_redirects,
    validate_base_url,
    validate_resource_url,
)

if TYPE_CHECKING:
    from fastmcp_apikey_oauth.store import TokenStore

ValidateKey = Callable[[str], Awaitable[None] | None]

DEFAULT_ACCEPTED_SCOPES = frozenset({"openid", "email", "profile", "offline_access"})
_MAX_AUTH_CODE_TTL = timedelta(seconds=300)
_DEFAULT_TXN_TTL = timedelta(minutes=10)
_DEFAULT_MAX_REGISTERED_CLIENTS = 256
_DEFAULT_UNUSED_CLIENT_TTL = timedelta(days=30)


@dataclass(frozen=True)
class FormOptions:
    """Text shown on ``/connect``. Every value is HTML-escaped. There is no raw HTML slot."""

    title: str = "Connect an API key"
    instructions: str = "The key is stored by this server's token layer. It is not written into your MCP config."
    key_label: str = "API key"
    submit_label: str = "Connect"


@dataclass(frozen=True)
class RateLimit:
    """Per-IP limits. Sign-in counts failed ``validate_key`` calls.

    ``register_max`` and ``authorize_max`` count requests to ``/register`` and
    ``/authorize`` in the same window. Defaults stay high enough for local
    loopback clients that register once and open the browser a few times.
    """

    max_failures: int = 5
    window: timedelta = timedelta(minutes=10)
    register_max: int = 30
    authorize_max: int = 60


@dataclass(frozen=True)
class RegistrationLimit:
    """Cap and unused-client expiry for Dynamic Client Registration.

    ``max_clients`` bounds stored registrations. ``unused_ttl`` drops a client
    that has not been loaded for that long. Defaults do not affect a local
    process that registers a handful of desktop clients.
    """

    max_clients: int = _DEFAULT_MAX_REGISTERED_CLIENTS
    unused_ttl: timedelta = _DEFAULT_UNUSED_CLIENT_TTL


@dataclass(frozen=True)
class ApiKeyOAuthConfig:
    """Resolved provider settings. Adapters store this on the provider."""

    base_url: str
    validate_key: ValidateKey
    token_store: TokenStore | None
    fernet_keys: tuple[str, ...]
    resource_url: str
    access_token_ttl: timedelta
    refresh_token_ttl: timedelta
    auth_code_ttl: timedelta
    txn_ttl: timedelta
    refresh_token_rotation: Literal["rotate", "reuse"]
    refresh_reuse_grace: timedelta
    accepted_scopes: frozenset[str]
    form: FormOptions
    rate_limit: RateLimit
    allowed_redirects: tuple[str, ...] | None
    allow_open_registration: bool
    trusted_proxies: tuple[TrustedProxy, ...]
    registration_limit: RegistrationLimit

    @property
    def option_a(self) -> bool:
        """Opaque tokens in ``token_store``. Otherwise tokens are Fernet ciphertext."""

        return self.token_store is not None

    @property
    def advertised_scopes(self) -> list[str]:
        """Scopes listed in metadata. ``offline_access`` is accepted but not advertised."""

        return sorted(scope for scope in self.accepted_scopes if scope != "offline_access")


def parse_provider_args(
    *,
    base_url: str,
    validate_key: ValidateKey,
    token_store: TokenStore | None = None,
    fernet_keys: Sequence[str] | None = None,
    keyring_id: str | None = None,
    resource_url: str | None = None,
    access_token_ttl: timedelta = timedelta(hours=1),
    refresh_token_ttl: timedelta = timedelta(days=30),
    auth_code_ttl: timedelta = timedelta(seconds=60),
    refresh_token_rotation: Literal["rotate", "reuse"] = "rotate",
    refresh_reuse_grace: timedelta = timedelta(seconds=30),
    accepted_scopes: frozenset[str] | None = None,
    form: FormOptions | None = None,
    rate_limit: RateLimit | None = None,
    allowed_redirects: Sequence[str] | None = None,
    allow_open_registration: bool = False,
    trusted_proxies: Sequence[str] | None = None,
    registration_limit: RegistrationLimit | None = None,
) -> ApiKeyOAuthConfig:
    """Validate constructor arguments. The issuer string is not rewritten."""

    if not callable(validate_key):
        raise TypeError("validate_key must be a callable")
    issuer = validate_base_url(base_url)
    resource = validate_resource_url(resource_url or default_resource_url(issuer), issuer)
    keys = _resolve_fernet_keys(fernet_keys, issuer=issuer, keyring_id=keyring_id)
    if refresh_token_rotation not in {"rotate", "reuse"}:
        raise ValueError("refresh_token_rotation must be 'rotate' or 'reuse'")
    _require_positive("access_token_ttl", access_token_ttl)
    _require_positive("refresh_token_ttl", refresh_token_ttl)
    _require_positive("auth_code_ttl", auth_code_ttl)
    if auth_code_ttl > _MAX_AUTH_CODE_TTL:
        raise ValueError("auth_code_ttl must not exceed 300 seconds")
    if refresh_reuse_grace < timedelta(0):
        raise ValueError("refresh_reuse_grace must not be negative")
    limit = rate_limit or RateLimit()
    if limit.max_failures < 1:
        raise ValueError("rate_limit.max_failures must be at least 1")
    if limit.register_max < 1:
        raise ValueError("rate_limit.register_max must be at least 1")
    if limit.authorize_max < 1:
        raise ValueError("rate_limit.authorize_max must be at least 1")
    if limit.window <= timedelta(0):
        raise ValueError("rate_limit.window must be positive")
    registration = registration_limit or RegistrationLimit()
    if registration.max_clients < 1:
        raise ValueError("registration_limit.max_clients must be at least 1")
    if registration.unused_ttl <= timedelta(0):
        raise ValueError("registration_limit.unused_ttl must be positive")
    proxies = parse_trusted_proxies(trusted_proxies)
    scopes = DEFAULT_ACCEPTED_SCOPES if accepted_scopes is None else frozenset(accepted_scopes)
    if any(not scope or " " in scope for scope in scopes):
        raise ValueError("accepted_scopes entries must be non-empty and must not contain spaces")
    if not isinstance(allow_open_registration, bool):
        raise TypeError("allow_open_registration must be a bool")
    redirects = normalize_allowed_redirects(None if allowed_redirects is None else tuple(allowed_redirects))
    if not issuer_is_loopback(issuer) and redirects is None and not allow_open_registration:
        raise ValueError(
            "non-loopback base_url requires allowed_redirects, "
            "or allow_open_registration=True to keep open Dynamic Client Registration"
        )
    return ApiKeyOAuthConfig(
        base_url=issuer,
        validate_key=validate_key,
        token_store=token_store,
        fernet_keys=keys,
        resource_url=resource,
        access_token_ttl=access_token_ttl,
        refresh_token_ttl=refresh_token_ttl,
        auth_code_ttl=auth_code_ttl,
        txn_ttl=_DEFAULT_TXN_TTL,
        refresh_token_rotation=refresh_token_rotation,
        refresh_reuse_grace=refresh_reuse_grace,
        accepted_scopes=scopes,
        form=form or FormOptions(),
        rate_limit=limit,
        allowed_redirects=redirects,
        allow_open_registration=allow_open_registration,
        trusted_proxies=proxies,
        registration_limit=registration,
    )


def _resolve_fernet_keys(
    fernet_keys: Sequence[str] | None,
    *,
    issuer: str,
    keyring_id: str | None,
) -> tuple[str, ...]:
    """Use explicit Fernet keys, or load/create one wrapping key in the OS keyring."""

    if fernet_keys is not None:
        keys = tuple(fernet_keys)
        if not keys:
            raise ValueError(
                "fernet_keys must contain at least one Fernet key. "
                "Omit fernet_keys to load or create a wrapping key in the OS keyring."
            )
        if any(not isinstance(key, str) or not key for key in keys):
            raise ValueError("fernet_keys must be url-safe base64 Fernet keys")
        return keys
    if keyring_id is not None and (not isinstance(keyring_id, str) or not keyring_id):
        raise ValueError("keyring_id must be a non-empty string")
    try:
        return (get_or_create_wrapping_key(issuer, keyring_id=keyring_id),)
    except KeychainUnavailable as exc:
        raise ValueError(str(exc)) from exc


def _require_positive(name: str, value: timedelta) -> None:
    if not isinstance(value, timedelta) or value <= timedelta(0):
        raise ValueError(f"{name} must be a positive timedelta")
