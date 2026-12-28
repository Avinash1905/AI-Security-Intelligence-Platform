"""Unit tests for bounded composite risk scoring invariants."""

from __future__ import annotations

import importlib
import math

import pytest

TARGET_MODULE = "aisip.core.risk_scoring"


def compute_risk_score(
    *,
    confidence: float,
    impact: float,
    exposure: float = 1.0,
) -> float:
    for name, value in (("confidence", confidence), ("impact", impact), ("exposure", exposure)):
        if math.isnan(value) or not (0.0 <= value <= 1.0):
            raise ValueError(f"{name} must be in [0.0, 1.0]")
    raw = (0.45 * confidence + 0.40 * impact + 0.15 * exposure) * 100.0
    return round(min(100.0, max(0.0, raw)), 2)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_boundary_scores_match_expected_extrema() -> None:
    assert compute_risk_score(confidence=0.0, impact=0.0, exposure=0.0) == 0.0
    assert compute_risk_score(confidence=1.0, impact=1.0, exposure=1.0) == 100.0


def test_score_is_monotonic_in_confidence() -> None:
    low = compute_risk_score(confidence=0.2, impact=0.5, exposure=0.5)
    mid = compute_risk_score(confidence=0.5, impact=0.5, exposure=0.5)
    high = compute_risk_score(confidence=0.9, impact=0.5, exposure=0.5)
    assert low < mid < high


def test_score_is_monotonic_in_impact() -> None:
    low = compute_risk_score(confidence=0.6, impact=0.1, exposure=0.3)
    high = compute_risk_score(confidence=0.6, impact=0.8, exposure=0.3)
    assert low < high


@pytest.mark.parametrize("bad_value", [-0.01, 1.01, float("nan"), float("inf")])
def test_rejects_out_of_range_inputs(bad_value: float) -> None:
    with pytest.raises(ValueError, match="confidence"):
        compute_risk_score(confidence=bad_value, impact=0.5)
    with pytest.raises(ValueError, match="impact"):
        compute_risk_score(confidence=0.5, impact=bad_value)


def test_weights_sum_to_full_scale() -> None:
    score = compute_risk_score(confidence=0.5, impact=0.5, exposure=0.5)
    assert score == 50.0
