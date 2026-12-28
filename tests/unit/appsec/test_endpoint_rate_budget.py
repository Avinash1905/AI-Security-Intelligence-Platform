"""Unit tests for sliding-window endpoint rate budget invariants."""

from __future__ import annotations

from collections import deque
import importlib

import pytest


class SlidingWindowLimiter:
    """In-memory sliding-window counter for unit testing rate-budget policies."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("limit and window_seconds must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float) -> tuple[bool, int]:
        """Return (allowed, remaining_quota) for the given client key at timestamp now."""
        bucket = self._hits.setdefault(key, deque())
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.limit:
            return False, 0
        bucket.append(now)
        return True, self.limit - len(bucket)


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.ratelimit")
    except ImportError:
        pytest.skip("aisip.appsec.ratelimit not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_allows_up_to_limit_then_throttles() -> None:
    limiter = SlidingWindowLimiter(limit=3, window_seconds=10.0)
    assert limiter.allow("tenant-a", 0.0) == (True, 2)
    assert limiter.allow("tenant-a", 1.0) == (True, 1)
    assert limiter.allow("tenant-a", 2.0) == (True, 0)
    assert limiter.allow("tenant-a", 3.0) == (False, 0)


def test_window_expiration_replenishes_quota() -> None:
    limiter = SlidingWindowLimiter(limit=2, window_seconds=5.0)
    assert limiter.allow("tenant-a", 0.0)[0]
    assert limiter.allow("tenant-a", 1.0)[0]
    assert not limiter.allow("tenant-a", 4.9)[0]
    assert limiter.allow("tenant-a", 5.0) == (True, 0)


def test_keys_are_isolated() -> None:
    limiter = SlidingWindowLimiter(limit=1, window_seconds=10.0)
    assert limiter.allow("tenant-a", 0.0)[0]
    assert not limiter.allow("tenant-a", 1.0)[0]
    assert limiter.allow("tenant-b", 1.0)[0]


@pytest.mark.parametrize("limit,window", [(0, 10.0), (-1, 10.0), (5, 0.0), (5, -2.0)])
def test_invalid_configuration_raises(limit: int, window: float) -> None:
    with pytest.raises(ValueError):
        SlidingWindowLimiter(limit=limit, window_seconds=window)
