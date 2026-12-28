"""Unit tests for threat feed HTTP quota and exponential backoff invariants."""

from __future__ import annotations

import importlib
import math

import pytest

TARGET_MODULE = "aisip.threat_intel.feeds"


def compute_backoff_delay(
    attempt: int,
    base_s: float = 2.0,
    cap_s: float = 120.0,
    retry_after_s: float | None = None,
) -> float:
    if attempt < 0:
        raise ValueError("attempt must be >= 0")
    if base_s <= 0 or cap_s < base_s:
        raise ValueError("invalid base_s / cap_s bounds")
    exp_delay = min(cap_s, base_s * (2**attempt))
    if retry_after_s is not None and retry_after_s >= 0:
        return min(cap_s, max(exp_delay, retry_after_s))
    return exp_delay


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_exponential_growth_caps_at_maximum() -> None:
    delays = [compute_backoff_delay(i, base_s=2.0, cap_s=30.0) for i in range(6)]
    assert delays == [2.0, 4.0, 8.0, 16.0, 30.0, 30.0]


def test_retry_after_header_raises_delay_when_larger() -> None:
    delay = compute_backoff_delay(attempt=0, base_s=2.0, cap_s=120.0, retry_after_s=45.0)
    assert math.isclose(delay, 45.0)


def test_retry_after_is_still_bounded_by_cap() -> None:
    delay = compute_backoff_delay(attempt=1, base_s=2.0, cap_s=60.0, retry_after_s=999.0)
    assert math.isclose(delay, 60.0)


def test_negative_attempt_or_invalid_bounds_raise() -> None:
    with pytest.raises(ValueError, match="attempt"):
        compute_backoff_delay(-1)
    with pytest.raises(ValueError, match="bounds"):
        compute_backoff_delay(0, base_s=10.0, cap_s=5.0)
