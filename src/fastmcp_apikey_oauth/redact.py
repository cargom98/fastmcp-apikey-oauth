"""Keep API keys and Fernet tokens out of this package's log records."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping

logger = logging.getLogger("fastmcp_apikey_oauth")

# Fernet tokens start with this version byte in url-safe base64 ("gAAAA").
_FERNET_TOKEN = re.compile(r"gAAAA[A-Za-z0-9_\-]{20,}={0,2}")
_MIN_SECRET_LENGTH = 8

_secrets: set[str] = set()
_installed = False


def register_secret(value: str) -> None:
    """Remember a string that must not appear in log records.

    Short values are ignored so redaction cannot blank ordinary words.
    """

    if isinstance(value, str) and len(value) >= _MIN_SECRET_LENGTH:
        _secrets.add(value)


def install_redacting_filter() -> None:
    """Attach the redacting filter to the package logger once."""

    global _installed
    if _installed:
        return
    logger.addFilter(RedactingFilter())
    logger.propagate = True
    _installed = True


class RedactingFilter(logging.Filter):
    """Replace known secrets and Fernet tokens before a record is emitted."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = _scrub(record.msg)
        if isinstance(record.args, Mapping):
            record.args = {key: _scrub(value) for key, value in record.args.items()}
        elif isinstance(record.args, tuple):
            record.args = tuple(_scrub(value) for value in record.args)
        return True


def scrub(value: str) -> str:
    """Return ``value`` with known secrets and Fernet tokens removed."""

    scrubbed = _scrub(value)
    return scrubbed if isinstance(scrubbed, str) else value


def _scrub(value: object) -> object:
    if not isinstance(value, str):
        return value
    redacted = value
    for secret in _secrets:
        if secret in redacted:
            redacted = redacted.replace(secret, "[redacted]")
    return _FERNET_TOKEN.sub("[redacted-token]", redacted)
