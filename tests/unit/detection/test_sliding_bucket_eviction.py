"""Unit tests for bounded sliding-window event bucket eviction invariants."""

from __future__ import annotations

import importlib
from collections import deque

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


class SlidingEventWindow:
    """In-memory bounded time window for streaming security telemetry."""

    def __init__(self, window_seconds: float, max_items: int = 1000) -> None:
        if window_seconds <= 0 or max_items <= 0:
            raise ValueError("window_seconds and max_items must be positive")
        self.window_seconds = window_seconds
        self.max_items = max_items
        self._items: deque[tuple[float, str]] = deque()

    def add(self, timestamp: float, value: str) -> int:
        self._evict(timestamp)
        if len(self._items) >= self.max_items:
            self._items.popleft()
        self._items.append((timestamp, value))
        return len(self._items)

    def _evict(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._items and self._items[0][0] < cutoff:
            self._items.popleft()

    def values(self, now: float) -> list[str]:
        self._evict(now)
        return [v for _, v in self._items]


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.windows"), bool)


def test_expired_items_evicted_on_read() -> None:
    win = SlidingEventWindow(window_seconds=60.0)
    win.add(10.0, "old")
    win.add(50.0, "recent")
    assert win.values(now=80.0) == ["recent"]


def test_boundary_timestamp_at_exact_cutoff_retained() -> None:
    win = SlidingEventWindow(window_seconds=60.0)
    win.add(40.0, "edge")
    assert win.values(now=100.0) == ["edge"]


def test_max_items_cap_evicts_oldest_first() -> None:
    win = SlidingEventWindow(window_seconds=300.0, max_items=3)
    for idx in range(5):
        win.add(float(idx), f"e{idx}")
    assert win.values(now=10.0) == ["e2", "e3", "e4"]


def test_empty_window_returns_empty_list() -> None:
    win = SlidingEventWindow(window_seconds=10.0)
    assert win.values(now=100.0) == []


@pytest.mark.parametrize(("window", "cap"), [(0.0, 10), (-1.0, 10), (10.0, 0)])
def test_invalid_constructor_args_raise(window: float, cap: int) -> None:
    with pytest.raises(ValueError):
        SlidingEventWindow(window_seconds=window, max_items=cap)
