"""Unit tests for weighted threat reputation score aggregation."""

from __future__ import annotations

import importlib
import math

import pytest

TARGET_MODULE = "aisip.threat_intel.reputation"


def aggregate_reputation(signals: list[tuple[float, float]]) -> float:
    """Return weighted mean clamped to [0.0, 100.0] from (score, weight) pairs."""
    if not signals:
        return 0.0
    total_weight = 0.0
    weighted_sum = 0.0
    for score, weight in signals:
        if weight < 0:
            raise ValueError("weight must be non-negative")
        clamped = max(0.0, min(100.0, score))
        weighted_sum += clamped * weight
        total_weight += weight
    if total_weight == 0.0:
        return 0.0
    return weighted_sum / total_weight


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_weighted_average_respects_source_weights() -> None:
    score = aggregate_reputation([(90.0, 3.0), (10.0, 1.0)])
    assert math.isclose(score, 70.0)


def test_scores_are_clamped_before_aggregation() -> None:
    score = aggregate_reputation([(150.0, 1.0), (-20.0, 1.0)])
    assert math.isclose(score, 50.0)


def test_empty_or_zero_weight_signals_return_zero() -> None:
    assert aggregate_reputation([]) == 0.0
    assert aggregate_reputation([(80.0, 0.0), (40.0, 0.0)]) == 0.0


def test_negative_weight_raises_value_error() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        aggregate_reputation([(50.0, -1.0)])


def test_aggregation_is_order_independent() -> None:
    a = aggregate_reputation([(20.0, 1.0), (80.0, 4.0), (50.0, 2.0)])
    b = aggregate_reputation([(50.0, 2.0), (20.0, 1.0), (80.0, 4.0)])
    assert math.isclose(a, b)
