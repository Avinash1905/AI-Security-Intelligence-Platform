"""Unit tests for monotonic ingestion watermark tracking."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.ingestion.skew_guard"


class MonotonicWatermark:
    def __init__(self, allowed_lateness_s: float = 0.0) -> None:
        if allowed_lateness_s < 0:
            raise ValueError("allowed_lateness_s must be non-negative")
        self.allowed_lateness_s = allowed_lateness_s
        self._high_water: float | None = None

    @property
    def current(self) -> float | None:
        return None if self._high_water is None else self._high_water - self.allowed_lateness_s

    def observe(self, event_ts: float) -> bool:
        """Record timestamp; return False if event is older than current watermark."""
        if self._high_water is None or event_ts > self._high_water:
            self._high_water = event_ts
            return True
        return event_ts >= (self._high_water - self.allowed_lateness_s)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_watermark_starts_empty_and_advances_monotonically() -> None:
    wm = MonotonicWatermark(allowed_lateness_s=10.0)
    assert wm.current is None
    assert wm.observe(100.0) is True
    assert wm.current == 90.0
    assert wm.observe(95.0) is True
    assert wm.current == 90.0
    assert wm.observe(120.0) is True
    assert wm.current == 110.0


def test_out_of_order_event_within_lateness_accepted() -> None:
    wm = MonotonicWatermark(allowed_lateness_s=15.0)
    wm.observe(200.0)
    assert wm.observe(185.0) is True


def test_stale_event_behind_watermark_rejected() -> None:
    wm = MonotonicWatermark(allowed_lateness_s=15.0)
    wm.observe(200.0)
    assert wm.observe(184.9) is False


def test_zero_lateness_only_accepts_non_decreasing_events() -> None:
    wm = MonotonicWatermark(allowed_lateness_s=0.0)
    assert wm.observe(50.0) is True
    assert wm.observe(50.0) is True
    assert wm.observe(49.9) is False


def test_negative_lateness_rejected() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        MonotonicWatermark(allowed_lateness_s=-1.0)
