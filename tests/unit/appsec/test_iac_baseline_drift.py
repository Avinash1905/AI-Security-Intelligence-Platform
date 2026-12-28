"""Unit tests for Infrastructure-as-Code baseline security drift detection."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

BASELINE_FIELDS = ("encryption_enabled", "public_access_blocked", "versioning_enabled")


def detect_security_drift(
    baseline: dict[str, dict[str, Any]],
    observed: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Report resources where security-critical attributes regressed from baseline."""
    drifts: list[dict[str, Any]] = []
    for res_id, expected in sorted(baseline.items()):
        actual = observed.get(res_id)
        if actual is None:
            drifts.append({"resource": res_id, "field": "*", "kind": "missing_resource"})
            continue
        for field in BASELINE_FIELDS:
            if field in expected and actual.get(field) != expected[field]:
                drifts.append(
                    {
                        "resource": res_id,
                        "field": field,
                        "kind": "regression",
                        "expected": expected[field],
                        "actual": actual.get(field),
                    }
                )
    return drifts


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.iac")
    except ImportError:
        pytest.skip("aisip.appsec.iac not installed in isolated run")
    assert mod is not None


def test_matching_state_reports_no_drift() -> None:
    state = {
        "bucket-logs": {
            "encryption_enabled": True,
            "public_access_blocked": True,
            "versioning_enabled": True,
        }
    }
    assert detect_security_drift(state, state) == []


def test_regression_in_single_control_detected() -> None:
    baseline = {"bucket-a": {"encryption_enabled": True, "public_access_blocked": True}}
    observed = {"bucket-a": {"encryption_enabled": True, "public_access_blocked": False}}
    drifts = detect_security_drift(baseline, observed)
    assert len(drifts) == 1
    assert drifts[0]["field"] == "public_access_blocked"
    assert drifts[0]["kind"] == "regression"


def test_missing_resource_reported() -> None:
    baseline = {"db-audit": {"encryption_enabled": True}}
    drifts = detect_security_drift(baseline, {})
    assert drifts == [{"resource": "db-audit", "field": "*", "kind": "missing_resource"}]


def test_extra_untracked_resource_ignored_by_baseline_check() -> None:
    baseline = {"bucket-a": {"versioning_enabled": True}}
    observed = {
        "bucket-a": {"versioning_enabled": True},
        "bucket-scratch": {"versioning_enabled": False},
    }
    assert detect_security_drift(baseline, observed) == []
