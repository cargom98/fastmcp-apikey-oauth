"""OS keychain storage for stdio launcher API keys.

Keys are stored under service ``fastmcp-apikey-oauth`` and username
``{service_name}:{env_var}``. A missing backend is an error. This module never
falls back to a plaintext file.
"""

from __future__ import annotations

import keyring
from keyring.errors import KeyringError, NoKeyringError, PasswordDeleteError

KEYRING_SERVICE = "fastmcp-apikey-oauth"

_UNAVAILABLE = (
    "OS keychain is unavailable ({detail}). "
    "Install and unlock a keyring backend for this user "
    "(macOS Keychain, Windows Credential Locker, or a Linux Secret Service "
    "such as GNOME Keyring or KWallet). "
    "fastmcp-apikey-oauth will not store API keys in a plaintext file."
)


class KeychainUnavailable(Exception):
    """The process cannot read or write the OS keychain."""


def credential_username(service_name: str, env_var: str) -> str:
    """Keychain username for one wrapped service and environment variable."""

    return f"{service_name}:{env_var}"


def get_api_key(service_name: str, env_var: str) -> str | None:
    """Return the stored key, or ``None`` when this username has no entry."""

    try:
        value = keyring.get_password(KEYRING_SERVICE, credential_username(service_name, env_var))
    except NoKeyringError as exc:
        raise KeychainUnavailable(_UNAVAILABLE.format(detail=exc)) from exc
    except KeyringError as exc:
        raise KeychainUnavailable(_UNAVAILABLE.format(detail=exc)) from exc
    if value is None or value == "":
        return None
    return value


def set_api_key(service_name: str, env_var: str, api_key: str) -> None:
    """Store ``api_key`` in the OS keychain. The value is not logged."""

    try:
        keyring.set_password(KEYRING_SERVICE, credential_username(service_name, env_var), api_key)
    except NoKeyringError as exc:
        raise KeychainUnavailable(_UNAVAILABLE.format(detail=exc)) from exc
    except KeyringError as exc:
        raise KeychainUnavailable(_UNAVAILABLE.format(detail=exc)) from exc


def delete_api_key(service_name: str, env_var: str) -> bool:
    """Delete the stored key. Return ``True`` when an entry was removed."""

    username = credential_username(service_name, env_var)
    try:
        existing = keyring.get_password(KEYRING_SERVICE, username)
        if existing is None:
            return False
        keyring.delete_password(KEYRING_SERVICE, username)
    except PasswordDeleteError:
        return False
    except NoKeyringError as exc:
        raise KeychainUnavailable(_UNAVAILABLE.format(detail=exc)) from exc
    except KeyringError as exc:
        raise KeychainUnavailable(_UNAVAILABLE.format(detail=exc)) from exc
    return True
