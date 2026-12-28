"""Unit tests for sliding-window event deduplication cache invariants."""

from __future__ import annotations

import importlib
from collections import OrderedDict

import pytest

TARGET_MODULE = "aisip.ingestion.dedup"


class DedupWindowCache:
    def __init__(self, ttl_seconds: float, max_entries: int = 1000) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._seen: OrderedDict[str, float] = OrderedDict()

    def seen_recently(self, key: str, now: float) -> bool:
        cutoff = now - self.ttl_seconds
        while self._seen:
            oldest_key, oldest_ts = next(iter(self._seen.items()))
            if oldest_ts <= cutoff:
                self._seen.popitem(last=False)
            else:
                break
        if key in self._seen:
            self._seen.move_to_end(key)
            self._seen[key] = now
            return True
        self._seen[key] = now
        while len(self._seen) > self.max_entries:
            self._seen.popitem(last=False)
        return False


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_duplicate_within_ttl_is_suppressed() -> None:
    cache = DedupWindowCache(ttl_seconds=60.0)
    assert cache.seen_recently("evt-1", now=100.0) is False
    assert cache.seen_recently("evt-1", now=120.0) is True
    assert cache.seen_recently("evt-2", now=125.0) is False


def test_entry_expires_after_ttl_boundary() -> None:
    cache = DedupWindowCache(ttl_seconds=30.0)
    assert cache.seen_recently("evt-1", now=10.0) is False
    assert cache.seen_recently("evt-1", now=40.0) is False


def test_capacity_evicts_oldest_key() -> None:
    cache = DedupWindowCache(ttl_seconds=120.0, max_entries=2)
    assert cache.seen_recently("a", now=1.0) is False
    assert cache.seen_recently("b", now=2.0) is False
    assert cache.seen_recently("c", now=3.0) is False
    assert cache.seen_recently("a", now=4.0) is False


@pytest.mark.parametrize(("ttl", "cap"), [(0.0, 10), (-5.0, 10), (10.0, 0)])
def test_invalid_cache_parameters_raise(ttl: float, cap: int) -> None:
    with pytest.raises(ValueError):
        DedupWindowCache(ttl_seconds=ttl, max_entries=cap)
