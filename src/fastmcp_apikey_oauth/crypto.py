"""Fernet wrapping. The first key encrypts; every key can decrypt."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any, cast

from cryptography.fernet import Fernet, InvalidToken, MultiFernet


class FernetSecretBox:
    """Encrypts API keys at rest and, in Option B, the token the client stores."""

    def __init__(self, keys: Sequence[str]) -> None:
        if not keys:
            raise ValueError("at least one Fernet key is required")
        fernets = [Fernet(key.encode("ascii")) for key in keys]
        self._box: Fernet | MultiFernet = fernets[0] if len(fernets) == 1 else MultiFernet(fernets)

    def encrypt(self, plaintext: bytes) -> str:
        return self._box.encrypt(plaintext).decode("ascii")

    def decrypt(self, token: str) -> bytes | None:
        try:
            return self._box.decrypt(token.encode("ascii"))
        except (InvalidToken, ValueError, TypeError):
            return None

    def encrypt_json(self, payload: Mapping[str, Any]) -> str:
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self.encrypt(encoded)

    def decrypt_json(self, token: str) -> dict[str, Any] | None:
        raw = self.decrypt(token)
        if raw is None:
            return None
        try:
            loaded = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(loaded, dict):
            return None
        return cast(dict[str, Any], loaded)
