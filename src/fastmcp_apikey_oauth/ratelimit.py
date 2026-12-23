"""Per-IP rate limits for sign-in, registration, and authorization.

The default limiter lives in process memory. When the provider uses
``SqliteTokenStore``, the same counters are stored in that database so
workers on one host share the limit. Keys are SHA-256 hashes of the client
IP, not the raw address.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Protocol


class RateLimitBackend(Protocol):
    async def retry_after(self, bucket: str, key: str, *, max_hits: int, window: float, now: float) -> int | None: ...

    async def hit(self, bucket: str, key: str, *, window: float, now: float) -> None: ...


class MemoryRateLimiter:
    """Single-process sliding window. A restart clears every counter."""

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], list[float]] = {}

    async def retry_after(self, bucket: str, key: str, *, max_hits: int, window: float, now: float) -> int | None:
        stamps = [stamp for stamp in self._hits.get((bucket, key), []) if now - stamp < window]
        self._hits[(bucket, key)] = stamps
        if len(stamps) < max_hits:
            return None
        return max(int(window - (now - stamps[0])) + 1, 1)

    async def hit(self, bucket: str, key: str, *, window: float, now: float) -> None:
        stamps = [stamp for stamp in self._hits.get((bucket, key), []) if now - stamp < window]
        stamps.append(now)
        self._hits[(bucket, key)] = stamps


def limiter_for(store: object) -> RateLimitBackend:
    """Share counters through SQLite when that store is configured."""

    factory = getattr(store, "rate_limiter", None)
    if callable(factory):
        limiter = factory()
        if limiter is not None:
            return limiter  # type: ignore[no-any-return]
    return MemoryRateLimiter()


def hash_rate_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


Clock = Callable[[], float]
