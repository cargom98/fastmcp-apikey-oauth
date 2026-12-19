"""File-backed keyring for stdio CLI subprocess tests.

The production launcher never writes keys to a file. This backend exists so a
child process can share a mocked store with pytest.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError


class FileKeyring(KeyringBackend):
    """Persist mocked credentials in ``FASTMCP_TEST_KEYRING_FILE``."""

    priority = 1  # type: ignore[assignment]

    def _path(self) -> Path:
        return Path(os.environ["FASTMCP_TEST_KEYRING_FILE"])

    def _load(self) -> dict[str, str]:
        path = self._path()
        if not path.exists():
            return {}
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return {}
        return {str(key): str(value) for key, value in loaded.items()}

    def _save(self, data: dict[str, str]) -> None:
        self._path().write_text(json.dumps(data), encoding="utf-8")

    def _entry(self, service: str, username: str) -> str:
        return f"{service}\0{username}"

    def get_password(self, service: str, username: str) -> str | None:
        return self._load().get(self._entry(service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        data = self._load()
        data[self._entry(service, username)] = password
        self._save(data)

    def delete_password(self, service: str, username: str) -> None:
        data = self._load()
        key = self._entry(service, username)
        if key not in data:
            raise PasswordDeleteError("not found")
        del data[key]
        self._save(data)
