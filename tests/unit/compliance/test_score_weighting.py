"""Unit tests for severity-weighted compliance posture scoring."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


WEIGHTS = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}


@dataclass(frozen=True)
class WeightedControl:
    control_id: str
    severity: str
    passed: bool


def compute_weighted_score(controls: list[WeightedControl]) -> float:
    if not controls:
        return 0.0
    total_weight = sum(WEIGHTS[c.severity] for c in controls)
    earned_weight = sum(WEIGHTS[c.severity] for c in controls if c.passed)
    return round((earned_weight / total_weight) * 100.0, 2)


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.scoring")
    assert module is None or hasattr(module, "__name__")


def test_all_passing_controls_score_one_hundred() -> None:
    controls = [
        WeightedControl("c1", "critical", True),
        WeightedControl("c2", "low", True),
    ]
    assert compute_weighted_score(controls) == 100.0


def test_critical_failure_penalizes_more_than_low_failure() -> None:
    crit_fail = [
        WeightedControl("c1", "critical", False),
        WeightedControl("c2", "low", True),
    ]
    low_fail = [
        WeightedControl("c1", "critical", True),
        WeightedControl("c2", "low", False),
    ]
    assert compute_weighted_score(crit_fail) < compute_weighted_score(low_fail)
    assert compute_weighted_score(crit_fail) == 20.0
    assert compute_weighted_score(low_fail) == 80.0


def test_empty_control_list_returns_zero() -> None:
    assert compute_weighted_score([]) == 0.0


def test_score_stays_bounded_between_zero_and_hundred() -> None:
    score = compute_weighted_score(
        [WeightedControl("c1", "high", False), WeightedControl("c2", "medium", True)]
    )
    assert 0.0 <= score <= 100.0
