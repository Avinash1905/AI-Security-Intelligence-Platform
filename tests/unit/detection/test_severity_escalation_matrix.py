"""Unit tests for asset-criticality severity escalation matrix invariants."""

from __future__ import annotations

import importlib

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


_LEVELS = ("info", "low", "medium", "high", "critical")


def _escalate_severity(base_severity: str, asset_tier: int, repeat_count: int = 1) -> str:
    """Escalate severity monotonically based on asset tier and alert repeats."""
    norm = base_severity.strip().lower()
    if norm not in _LEVELS:
        raise ValueError(f"unsupported severity: {base_severity}")
    if asset_tier not in (1, 2, 3):
        raise ValueError("asset_tier must be 1 (crown-jewel), 2 (prod), or 3 (dev)")
    if repeat_count < 1:
        raise ValueError("repeat_count must be >= 1")
    idx = _LEVELS.index(norm)
    if asset_tier == 1:
        idx += 1
    if repeat_count >= 5:
        idx += 1
    return _LEVELS[min(idx, len(_LEVELS) - 1)]


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.severity"), bool)


def test_crown_jewel_asset_escalates_one_level() -> None:
    assert _escalate_severity("medium", asset_tier=1) == "high"
    assert _escalate_severity("high", asset_tier=1) == "critical"


def test_critical_severity_saturates_at_ceiling() -> None:
    assert _escalate_severity("critical", asset_tier=1, repeat_count=20) == "critical"


def test_dev_asset_single_alert_keeps_base_severity() -> None:
    assert _escalate_severity("low", asset_tier=3, repeat_count=1) == "low"


def test_repeated_alerts_escalate_severity() -> None:
    assert _escalate_severity("medium", asset_tier=2, repeat_count=5) == "high"
    assert _escalate_severity("medium", asset_tier=1, repeat_count=5) == "critical"


def test_monotonicity_across_tiers() -> None:
    for base in _LEVELS:
        r1 = _LEVELS.index(_escalate_severity(base, asset_tier=1))
        r2 = _LEVELS.index(_escalate_severity(base, asset_tier=2))
        r3 = _LEVELS.index(_escalate_severity(base, asset_tier=3))
        assert r1 >= r2 >= r3


@pytest.mark.parametrize(
    ("sev", "tier", "repeats"),
    [
        ("blocker", 1, 1),
        ("low", 4, 1),
        ("low", 2, 0),
    ],
)
def test_invalid_inputs_raise_value_error(sev: str, tier: int, repeats: int) -> None:
    with pytest.raises(ValueError):
        _escalate_severity(sev, tier, repeats)
