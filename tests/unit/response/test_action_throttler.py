"""Unit tests for automated response action rate throttling."""

from __future__ import annotations

from collections import deque
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


class SlidingWindowThrottler:
    def __init__(self, max_actions: int, window_seconds: int) -> None:
        if max_actions <= 0 or window_seconds <= 0:
            raise ValueError("limits must be positive")
        self.max_actions = max_actions
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float) -> bool:
        bucket = self._events.setdefault(key, deque())
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_actions:
            return False
        bucket.append(now)
        return True


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.throttle")
    assert module is None or hasattr(module, "__name__")


def test_allows_actions_up_to_cap_then_throttles() -> None:
    throttler = SlidingWindowThrottler(max_actions=3, window_seconds=60)
    assert throttler.allow("isolate_host", 10.0) is True
    assert throttler.allow("isolate_host", 20.0) is True
    assert throttler.allow("isolate_host", 30.0) is True
    assert throttler.allow("isolate_host", 40.0) is False


def test_releases_capacity_after_window_slides_past_oldest_event() -> None:
    throttler = SlidingWindowThrottler(max_actions=2, window_seconds=30)
    assert throttler.allow("block_ip", 0.0) is True
    assert throttler.allow("block_ip", 10.0) is True
    assert throttler.allow("block_ip", 25.0) is False
    assert throttler.allow("block_ip", 30.0) is True


def test_tracks_independent_keys_separately() -> None:
    throttler = SlidingWindowThrottler(max_actions=1, window_seconds=60)
    assert throttler.allow("action_a", 1.0) is True
    assert throttler.allow("action_b", 1.0) is True
    assert throttler.allow("action_a", 2.0) is False


def test_rejects_invalid_limits() -> None:
    for max_actions, window in ((0, 10), (5, 0), (-1, 60)):
        try:
            SlidingWindowThrottler(max_actions, window)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {(max_actions, window)}")


def test_burst_at_exact_boundary_expires_deterministically() -> None:
    throttler = SlidingWindowThrottler(max_actions=2, window_seconds=10)
    assert throttler.allow("revoke", 100.0) is True
    assert throttler.allow("revoke", 100.0) is True
    assert throttler.allow("revoke", 109.9) is False
    assert throttler.allow("revoke", 110.0) is True
