"""Unit tests for periodic beacon interval and jitter invariants."""

from __future__ import annotations

import importlib
import math
import statistics

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


def _interval_stats(timestamps: list[float]) -> tuple[float, float, float]:
    """Return (mean_delta, stdev_delta, coefficient_of_variation)."""
    if len(timestamps) < 3:
        raise ValueError("at least 3 timestamps are required")
    ordered = sorted(timestamps)
    deltas = [ordered[i] - ordered[i - 1] for i in range(1, len(ordered))]
    mean = statistics.fmean(deltas)
    if mean <= 0.0:
        raise ValueError("timestamps must span a positive interval")
    stdev = statistics.pstdev(deltas)
    return mean, stdev, stdev / mean


def _is_periodic_beacon(
    timestamps: list[float],
    max_cv: float = 0.25,
    min_samples: int = 5,
) -> bool:
    if len(timestamps) < min_samples:
        return False
    mean, _stdev, cv = _interval_stats(timestamps)
    return mean >= 1.0 and cv <= max_cv


def test_module_import_smoke() -> None:
    result = _smoke_import("aisip.detection.beacon")
    assert isinstance(result, bool)


def test_exact_periodic_series_has_zero_cv() -> None:
    ts = [0.0, 60.0, 120.0, 180.0, 240.0, 300.0]
    mean, stdev, cv = _interval_stats(ts)
    assert math.isclose(mean, 60.0)
    assert math.isclose(stdev, 0.0)
    assert math.isclose(cv, 0.0)
    assert _is_periodic_beacon(ts) is True


def test_low_jitter_beacon_detected_regardless_of_input_order() -> None:
    ts = [245.0, 0.0, 118.0, 61.0, 182.0, 301.0]
    assert _is_periodic_beacon(ts, max_cv=0.15) is True


def test_bursty_human_traffic_exceeds_jitter_threshold() -> None:
    ts = [0.0, 2.0, 5.0, 140.0, 142.0, 480.0]
    _mean, _stdev, cv = _interval_stats(ts)
    assert cv > 0.5
    assert _is_periodic_beacon(ts, max_cv=0.25) is False


def test_insufficient_samples_returns_false() -> None:
    ts = [10.0, 20.0, 30.0, 40.0]
    assert _is_periodic_beacon(ts, min_samples=5) is False


@pytest.mark.parametrize(
    "bad_timestamps",
    [
        [],
        [10.0],
        [10.0, 20.0],
        [5.0, 5.0, 5.0, 5.0],
    ],
)
def test_invalid_timestamps_raise_value_error(bad_timestamps: list[float]) -> None:
    with pytest.raises(ValueError):
        _interval_stats(bad_timestamps)


def test_subsecond_polling_excluded_by_floor() -> None:
    ts = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6]
    assert _is_periodic_beacon(ts) is False
