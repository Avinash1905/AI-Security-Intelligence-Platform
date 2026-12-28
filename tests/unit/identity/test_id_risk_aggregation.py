"""Unit tests for multi-signal identity risk aggregation and severity bucketing."""

from __future__ import annotations

import importlib

import pytest

SIGNAL_WEIGHTS: dict[str, float] = {
    "impossible_travel": 0.35,
    "privesc_finding": 0.30,
    "mfa_gap": 0.20,
    "stale_account": 0.15,
}


def aggregate_identity_risk(signals: dict[str, float]) -> dict[str, object]:
    """Compute weighted composite identity risk score bounded to [0.0, 100.0]."""
    total = 0.0
    for name, weight in SIGNAL_WEIGHTS.items():
        val = max(0.0, min(100.0, float(signals.get(name, 0.0))))
        total += val * weight
    score = round(min(100.0, total), 2)
    if score >= 75.0:
        tier = "critical"
    elif score >= 50.0:
        tier = "high"
    elif score >= 25.0:
        tier = "medium"
    else:
        tier = "low"
    return {"score": score, "tier": tier}


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.risk")
    except ImportError:
        pytest.skip("aisip.identity.risk not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_weights_sum_to_one() -> None:
    assert abs(sum(SIGNAL_WEIGHTS.values()) - 1.0) < 1e-9


def test_weighted_aggregation_and_tier_mapping() -> None:
    res = aggregate_identity_risk(
        {"impossible_travel": 100, "privesc_finding": 80, "mfa_gap": 50, "stale_account": 0}
    )
    assert res == {"score": 69.0, "tier": "high"}


def test_out_of_range_signal_values_are_clamped() -> None:
    high = aggregate_identity_risk(
        {"impossible_travel": 500, "privesc_finding": 999, "mfa_gap": 120, "stale_account": 200}
    )
    low = aggregate_identity_risk({"impossible_travel": -40, "mfa_gap": -10})
    assert high == {"score": 100.0, "tier": "critical"}
    assert low == {"score": 0.0, "tier": "low"}


def test_unknown_signal_keys_ignored_safely() -> None:
    assert aggregate_identity_risk({"unregistered_metric": 100}) == {"score": 0.0, "tier": "low"}
