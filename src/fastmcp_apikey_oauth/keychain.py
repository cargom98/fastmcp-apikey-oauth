"""OS keychain storage for stdio API keys and HTTP Fernet wrapping keys.

Stdio API keys use username ``{service_name}:{env_var}``. Proxy API keys use
username ``{service_name}:header:{header}``. HTTP wrapping keys use username
``fernet:{keyring_id or issuer}``. All live under service
``fastmcp-apikey-oauth``. A missing backend is an error. This module never
falls back to a plaintext file, and it never logs secret values.
"""

from __future__ import annotations

import keyring
from cryptography.fernet import Fernet
from keyring.errors import KeyringError, NoKeyringError, PasswordDeleteError

KEYRING_SERVICE = "fastmcp-apikey-oauth"
WRAPPING_KEY_PREFIX = "fernet:"

_UNAVAILABLE = (
    "OS keychain is unavailable ({detail}). "
    "Install and unlock a keyring backend for this user "
    "(macOS Keychain, Windows Credential Locker, or a Linux Secret Service "
    "such as GNOME Keyring or KWallet). "
    "fastmcp-apikey-oauth will not store API keys in a plaintext file."
)

_WRAPPING_UNAVAILABLE = (
    "OS keychain is unavailable ({detail}). "
    "Install and unlock a keyring backend for this user "
    "(macOS Keychain, Windows Credential Locker, or a Linux Secret Service "
    "such as GNOME Keyring or KWallet), or pass fernet_keys explicitly. "
    "fastmcp-apikey-oauth will not store the Fernet wrapping key in a plaintext file."
)


class KeychainUnavailable(Exception):
    """The process cannot read or write the OS keychain."""


def credential_username(service_name: str, env_var: str) -> str:
    """Keychain username for one wrapped service and environment variable."""

    return f"{service_name}:{env_var}"


def proxy_credential_username(service_name: str, header: str) -> str:
    """Keychain username for one remote proxy service and HTTP header.

    The ``header:`` prefix keeps these entries apart from stdio API-key
    usernames, which use an environment variable name after the service slug.
    """

    return f"{service_name}:header:{header.lower()}"


def wrapping_key_username(issuer: str, keyring_id: str | None = None) -> str:
    """Keychain username for one HTTP server's Fernet wrapping key.

    ``keyring_id`` overrides the issuer when two processes share a machine and
    need distinct entries. The ``fernet:`` prefix keeps these entries apart
    from stdio API-key usernames.
    """

    identifier = issuer if keyring_id is None else keyring_id
    if not isinstance(identifier, str) or not identifier:
        raise ValueError("keyring_id must be a non-empty string")
    return f"{WRAPPING_KEY_PREFIX}{identifier}"


def get_api_key(service_name: str, env_var: str) -> str | None:
    """Return the stored key, or ``None`` when this username has no entry."""

    return _get_password(credential_username(service_name, env_var), unavailable=_UNAVAILABLE)


def set_api_key(service_name: str, env_var: str, api_key: str) -> None:
    """Store ``api_key`` in the OS keychain. The value is not logged."""

    _set_password(credential_username(service_name, env_var), api_key, unavailable=_UNAVAILABLE)


def delete_api_key(service_name: str, env_var: str) -> bool:
    """Delete the stored key. Return ``True`` when an entry was removed."""

    return _delete_password(credential_username(service_name, env_var), unavailable=_UNAVAILABLE)


def get_proxy_api_key(service_name: str, header: str) -> str | None:
    """Return the stored proxy key, or ``None`` when this username has no entry."""

    return _get_password(proxy_credential_username(service_name, header), unavailable=_UNAVAILABLE)


def set_proxy_api_key(service_name: str, header: str, api_key: str) -> None:
    """Store a proxy API key in the OS keychain. The value is not logged."""

    _set_password(proxy_credential_username(service_name, header), api_key, unavailable=_UNAVAILABLE)


def delete_proxy_api_key(service_name: str, header: str) -> bool:
    """Delete the stored proxy key. Return ``True`` when an entry was removed."""

    return _delete_password(proxy_credential_username(service_name, header), unavailable=_UNAVAILABLE)


PERMISSIONS_USERNAME_SUFFIX = "__tool_permissions__"


def permissions_username(service_name: str) -> str:
    """Keychain username for one stdio service's saved tool permission policy."""

    return f"{service_name}:{PERMISSIONS_USERNAME_SUFFIX}"


def get_tool_permissions(service_name: str) -> str | None:
    """Return the stored permission-policy JSON, or ``None`` when none is stored."""

    return _get_password(permissions_username(service_name), unavailable=_UNAVAILABLE)


def set_tool_permissions(service_name: str, policy_json: str) -> None:
    """Store the permission-policy JSON in the OS keychain."""

    _set_password(permissions_username(service_name), policy_json, unavailable=_UNAVAILABLE)


def delete_tool_permissions(service_name: str) -> bool:
    """Delete the stored permission policy. Return ``True`` when an entry was removed."""

    return _delete_password(permissions_username(service_name), unavailable=_UNAVAILABLE)


def get_wrapping_key(issuer: str, *, keyring_id: str | None = None) -> str | None:
    """Return the stored Fernet wrapping key, or ``None`` when none is stored."""

    value = _get_password(wrapping_key_username(issuer, keyring_id), unavailable=_WRAPPING_UNAVAILABLE)
    if value is None:
        return None
    _require_fernet_key(value)
    return value


def set_wrapping_key(issuer: str, wrapping_key: str, *, keyring_id: str | None = None) -> None:
    """Store a Fernet wrapping key. The value is not logged."""

    _require_fernet_key(wrapping_key)
    _set_password(wrapping_key_username(issuer, keyring_id), wrapping_key, unavailable=_WRAPPING_UNAVAILABLE)


def delete_wrapping_key(issuer: str, *, keyring_id: str | None = None) -> bool:
    """Delete the stored wrapping key. Return ``True`` when an entry was removed."""

    return _delete_password(wrapping_key_username(issuer, keyring_id), unavailable=_WRAPPING_UNAVAILABLE)


def get_or_create_wrapping_key(issuer: str, *, keyring_id: str | None = None) -> str:
    """Load the wrapping key, or generate and persist one on first run.

    The generated key is written only to the OS keychain. If the write cannot
    be read back, construction fails instead of using an ephemeral key that
    would not survive a restart.
    """

    existing = get_wrapping_key(issuer, keyring_id=keyring_id)
    if existing is not None:
        return existing
    generated = Fernet.generate_key().decode("ascii")
    set_wrapping_key(issuer, generated, keyring_id=keyring_id)
    stored = get_wrapping_key(issuer, keyring_id=keyring_id)
    if stored is None:
        raise KeychainUnavailable(
            "OS keychain did not persist the Fernet wrapping key. "
            "Unlock a keyring backend, or pass fernet_keys explicitly. "
            "fastmcp-apikey-oauth will not store the Fernet wrapping key in a plaintext file."
        )
    return stored


def _require_fernet_key(value: str) -> None:
    try:
        Fernet(value.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "The OS keyring Fernet wrapping key is not a valid url-safe base64 Fernet key. "
            "Pass fernet_keys explicitly, or delete the keyring entry and restart."
        ) from exc


def _get_password(username: str, *, unavailable: str) -> str | None:
    try:
        value = keyring.get_password(KEYRING_SERVICE, username)
    except NoKeyringError as exc:
        raise KeychainUnavailable(unavailable.format(detail=exc)) from exc
    except KeyringError as exc:
        raise KeychainUnavailable(unavailable.format(detail=exc)) from exc
    if value is None or value == "":
        return None
    return value


def _set_password(username: str, password: str, *, unavailable: str) -> None:
    try:
        keyring.set_password(KEYRING_SERVICE, username, password)
    except NoKeyringError as exc:
        raise KeychainUnavailable(unavailable.format(detail=exc)) from exc
    except KeyringError as exc:
        raise KeychainUnavailable(unavailable.format(detail=exc)) from exc


def _delete_password(username: str, *, unavailable: str) -> bool:
    try:
        existing = keyring.get_password(KEYRING_SERVICE, username)
        if existing is None:
            return False
        keyring.delete_password(KEYRING_SERVICE, username)
    except PasswordDeleteError:
        return False
    except NoKeyringError as exc:
        raise KeychainUnavailable(unavailable.format(detail=exc)) from exc
    except KeyringError as exc:
        raise KeychainUnavailable(unavailable.format(detail=exc)) from exc
    return True
