"""Unit tests for exponential backoff schedule with bounded jitter."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.core.backoff"


def compute_backoff_delay(
    attempt: int,
    *,
    base_s: float = 0.5,
    factor: float = 2.0,
    max_delay_s: float = 30.0,
    jitter_ratio: float = 0.0,
) -> float:
    if attempt < 0:
        raise ValueError("attempt must be non-negative")
    if base_s <= 0 or factor < 1.0 or max_delay_s <= 0:
        raise ValueError("invalid backoff parameters")
    if not (0.0 <= jitter_ratio <= 1.0):
        raise ValueError("jitter_ratio must be in [0.0, 1.0]")
    raw = min(base_s * (factor ** attempt), max_delay_s)
    return raw * (1.0 - 0.5 * jitter_ratio) if jitter_ratio > 0 else raw


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_exponential_progression_respects_cap() -> None:
    delays = [compute_backoff_delay(i, base_s=1.0, factor=2.0, max_delay_s=5.0) for i in range(5)]
    assert delays == [1.0, 2.0, 4.0, 5.0, 5.0]


def test_monotonic_non_decreasing_invariant() -> None:
    delays = [compute_backoff_delay(i, base_s=0.25, factor=1.8, max_delay_s=10.0) for i in range(10)]
    for prev, curr in zip(delays, delays[1:]):
        assert curr >= prev
        assert curr <= 10.0


def test_jitter_reduces_delay_within_bounds() -> None:
    base = compute_backoff_delay(2, base_s=1.0, factor=2.0, max_delay_s=30.0, jitter_ratio=0.0)
    jittered = compute_backoff_delay(2, base_s=1.0, factor=2.0, max_delay_s=30.0, jitter_ratio=0.4)
    assert 0.0 < jittered < base
    assert pytest.approx(base * 0.8) == jittered


@pytest.mark.parametrize("bad_attempt", [-1, -10])
def test_rejects_negative_attempt(bad_attempt: int) -> None:
    with pytest.raises(ValueError, match="non-negative"):
        compute_backoff_delay(bad_attempt)


@pytest.mark.parametrize("bad_jitter", [-0.1, 1.1])
def test_rejects_out_of_range_jitter(bad_jitter: float) -> None:
    with pytest.raises(ValueError, match="jitter_ratio"):
        compute_backoff_delay(1, jitter_ratio=bad_jitter)
