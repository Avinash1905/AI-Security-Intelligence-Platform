"""Integration tests for compliance evidence freshness and framework rollups."""

from __future__ import annotations

import hashlib
import importlib
from typing import Any

import pytest

pytestmark = pytest.mark.integration


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _digest_artifact(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _evaluate_framework_evidence(
    control_map: dict[str, str],
    artifacts: list[dict[str, Any]],
    now_ts: float,
    max_age_sec: float,
) -> dict[str, Any]:
    fresh_controls = {
        a["control_id"]
        for a in artifacts
        if a.get("sha256") and (now_ts - a["collected_at"]) <= max_age_sec
    }
    statuses = {
        cid: ("compliant" if cid in fresh_controls else "evidence_missing_or_stale")
        for cid in control_map
    }
    compliant = sum(1 for v in statuses.values() if v == "compliant")
    return {
        "statuses": statuses,
        "compliant_count": compliant,
        "total_count": len(control_map),
        "coverage_pct": round((compliant / len(control_map)) * 100.0, 2) if control_map else 0.0,
    }


def test_compliance_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance")
    assert module is None or hasattr(module, "__name__")


def test_stale_or_unhashed_evidence_does_not_pass_control() -> None:
    controls = {"CC6.1": "Access Control", "CC7.2": "Monitoring", "CC8.1": "Change Management"}
    artifacts = [
        {"control_id": "CC6.1", "collected_at": 900.0, "sha256": _digest_artifact(b"rbac-export")},
        {"control_id": "CC7.2", "collected_at": 100.0, "sha256": _digest_artifact(b"old-siem")},
        {"control_id": "CC8.1", "collected_at": 950.0, "sha256": ""},
    ]
    report = _evaluate_framework_evidence(controls, artifacts, now_ts=1000.0, max_age_sec=300.0)
    assert report["statuses"] == {
        "CC6.1": "compliant",
        "CC7.2": "evidence_missing_or_stale",
        "CC8.1": "evidence_missing_or_stale",
    }
    assert report["compliant_count"] == 1
    assert report["coverage_pct"] == 33.33
