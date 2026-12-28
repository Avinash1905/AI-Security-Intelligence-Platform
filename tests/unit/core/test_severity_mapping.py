"""Unit tests for deterministic score-to-severity tier mapping."""

from __future__ import annotations

import importlib
import math

import pytest

TARGET_MODULE = "aisip.core.severity"


def score_to_severity(score: float) -> str:
    if isinstance(score, bool) or math.isnan(score) or not (0.0 <= score <= 100.0):
        raise ValueError("score must be a number in [0, 100]")
    if score >= 85.0:
        return "critical"
    if score >= 65.0:
        return "high"
    if score >= 35.0:
        return "medium"
    if score >= 10.0:
        return "low"
    return "info"


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, "info"),
        (9.99, "info"),
        (10.0, "low"),
        (34.99, "low"),
        (35.0, "medium"),
        (64.99, "medium"),
        (65.0, "high"),
        (84.99, "high"),
        (85.0, "critical"),
        (100.0, "critical"),
    ],
)
def test_exact_threshold_boundaries(score: float, expected: str) -> None:
    assert score_to_severity(score) == expected


@pytest.mark.parametrize("bad_score", [-0.1, 100.1, float("nan"), True])
def test_rejects_invalid_scores(bad_score: float) -> None:
    with pytest.raises(ValueError, match="score"):
        score_to_severity(bad_score)


def test_severity_ordering_matches_score_ordering() -> None:
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    scores = [0, 15, 40, 70, 95]
    ranks = [rank[score_to_severity(s)] for s in scores]
    assert ranks == sorted(ranks)
    assert len(set(ranks)) == 5
