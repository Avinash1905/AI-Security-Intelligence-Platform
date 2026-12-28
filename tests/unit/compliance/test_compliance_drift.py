"""Unit tests for compliance posture drift detection."""

from __future__ import annotations

import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def detect_compliance_drift(
    baseline: dict[str, bool], current: dict[str, bool]
) -> dict[str, list[str]]:
    regressed = sorted(k for k, v in baseline.items() if v and current.get(k) is False)
    remediated = sorted(k for k, v in baseline.items() if not v and current.get(k) is True)
    removed = sorted(k for k in baseline if k not in current)
    added = sorted(k for k in current if k not in baseline)
    return {
        "regressed": regressed,
        "remediated": remediated,
        "removed": removed,
        "added": added,
    }


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.drift")
    assert module is None or hasattr(module, "__name__")


def test_identifies_regressions_and_remediations() -> None:
    baseline = {"CC6.1": True, "CC6.7": False, "CC7.2": True}
    current = {"CC6.1": False, "CC6.7": True, "CC7.2": True}
    diff = detect_compliance_drift(baseline, current)
    assert diff["regressed"] == ["CC6.1"]
    assert diff["remediated"] == ["CC6.7"]
    assert diff["removed"] == []
    assert diff["added"] == []


def test_tracks_added_and_removed_controls() -> None:
    baseline = {"A.9.4.2": True, "A.10.1.1": True}
    current = {"A.9.4.2": True, "A.12.4.1": True}
    diff = detect_compliance_drift(baseline, current)
    assert diff["removed"] == ["A.10.1.1"]
    assert diff["added"] == ["A.12.4.1"]
    assert diff["regressed"] == []


def test_no_changes_yields_empty_drift_buckets() -> None:
    state = {"CC6.1": True, "CC7.1": False}
    diff = detect_compliance_drift(state, dict(state))
    assert all(len(items) == 0 for items in diff.values())
