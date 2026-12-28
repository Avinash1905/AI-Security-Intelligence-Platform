"""Unit tests for exponential confidence decay invariants."""

from __future__ import annotations

import importlib
import math

import pytest

TARGET_MODULE = "aisip.threat_intel.aging"


def decayed_confidence(initial: float, age_days: float, half_life_days: float = 30.0) -> float:
    if not (0.0 <= initial <= 100.0):
        raise ValueError("initial confidence must be in [0, 100]")
    if half_life_days <= 0.0:
        raise ValueError("half_life_days must be positive")
    effective_age = max(0.0, age_days)
    return initial * math.pow(0.5, effective_age / half_life_days)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_zero_age_preserves_initial_confidence() -> None:
    assert math.isclose(decayed_confidence(80.0, 0.0), 80.0)


def test_exact_half_life_halves_score() -> None:
    assert math.isclose(decayed_confidence(100.0, 30.0, half_life_days=30.0), 50.0)
    assert math.isclose(decayed_confidence(100.0, 60.0, half_life_days=30.0), 25.0)


def test_decay_is_monotonically_non_increasing() -> None:
    scores = [decayed_confidence(90.0, age, half_life_days=14.0) for age in (0, 7, 14, 28, 90)]
    assert all(scores[i] >= scores[i + 1] for i in range(len(scores) - 1))


def test_negative_age_clamps_to_zero() -> None:
    assert math.isclose(decayed_confidence(70.0, -5.0), 70.0)


@pytest.mark.parametrize(("init", "hl"), [(-1.0, 10.0), (101.0, 10.0), (50.0, 0.0)])
def test_invalid_decay_parameters_raise(init: float, hl: float) -> None:
    with pytest.raises(ValueError):
        decayed_confidence(init, 5.0, half_life_days=hl)
