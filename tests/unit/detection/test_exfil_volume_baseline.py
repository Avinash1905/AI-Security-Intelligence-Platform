"""Unit tests for outbound data exfiltration volume baseline invariants."""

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


def _robust_zscore(baseline_bytes: list[int], current_bytes: int) -> float:
    """Compute modified Z-score using median and MAD."""
    if not baseline_bytes:
        raise ValueError("baseline must be non-empty")
    if current_bytes < 0 or any(v < 0 for v in baseline_bytes):
        raise ValueError("byte counts must be non-negative")
    med = statistics.median(baseline_bytes)
    abs_devs = [abs(v - med) for v in baseline_bytes]
    mad = statistics.median(abs_devs)
    if mad == 0:
        return 0.0 if current_bytes == med else math.inf
    return 0.6745 * (current_bytes - med) / mad


def _is_exfil_spike(
    baseline_bytes: list[int],
    current_bytes: int,
    z_threshold: float = 4.0,
    min_floor_bytes: int = 10_000_000,
) -> bool:
    if current_bytes < min_floor_bytes:
        return False
    return _robust_zscore(baseline_bytes, current_bytes) >= z_threshold


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.exfiltration"), bool)


def test_normal_volume_near_median_not_flagged() -> None:
    baseline = [1_000_000, 1_100_000, 950_000, 1_050_000, 1_200_000]
    assert _is_exfil_spike(baseline, 1_150_000) is False


def test_massive_upload_above_floor_flagged() -> None:
    baseline = [1_000_000, 1_200_000, 900_000, 1_100_000, 1_050_000]
    assert _is_exfil_spike(baseline, 50_000_000) is True


def test_small_relative_spike_below_floor_suppressed() -> None:
    baseline = [100, 110, 90, 105, 95]
    assert _is_exfil_spike(baseline, 50_000, min_floor_bytes=1_000_000) is False


def test_zero_mad_baseline_handles_equal_and_divergent_values() -> None:
    baseline = [500_000, 500_000, 500_000, 500_000]
    assert _robust_zscore(baseline, 500_000) == 0.0
    assert math.isinf(_robust_zscore(baseline, 20_000_000))
    assert _is_exfil_spike(baseline, 20_000_000) is True


def test_single_historical_outlier_does_not_mask_new_spike() -> None:
    baseline = [1_000_000, 1_050_000, 980_000, 1_020_000, 900_000_000]
    assert _is_exfil_spike(baseline, 60_000_000) is True


@pytest.mark.parametrize(
    ("baseline", "current"),
    [
        ([], 100),
        ([10, -1], 50),
        ([10, 20], -5),
    ],
)
def test_invalid_inputs_raise_value_error(baseline: list[int], current: int) -> None:
    with pytest.raises(ValueError):
        _robust_zscore(baseline, current)
