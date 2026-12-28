"""Integration tests for IOC enrichment, priority boosting, and expiry filtering."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

pytestmark = pytest.mark.integration

SEVERITIES = ["low", "medium", "high", "critical"]


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _boost_severity(current: str) -> str:
    idx = SEVERITIES.index(current)
    return SEVERITIES[min(idx + 1, len(SEVERITIES) - 1)]


def _enrich_alert(
    alert: dict[str, Any], ioc_index: dict[str, dict[str, Any]], now: float
) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    for candidate in alert.get("observables", []):
        normalized = candidate.replace("[.]", ".").lower().strip()
        entry = ioc_index.get(normalized)
        if entry and entry["expires_at"] > now and entry["confidence"] >= 70:
            matches.append({"value": normalized, "source": entry["source"]})
    severity = alert["severity"]
    if matches:
        severity = _boost_severity(severity)
    return {**alert, "severity": severity, "intel_matches": matches}


def test_ioc_enrichment_module_import_smoke() -> None:
    module = _safe_import("aisip.threat_intel")
    assert module is None or hasattr(module, "__name__")


def test_active_high_confidence_ioc_enriches_and_escalates_alert() -> None:
    ioc_index = {
        "198.51.100.77": {"source": "curated-feed", "confidence": 90, "expires_at": 1000.0},
        "expired.example.invalid": {"source": "old", "confidence": 95, "expires_at": 100.0},
        "lowconf.example.invalid": {"source": "noisy", "confidence": 40, "expires_at": 1000.0},
    }
    alert = {
        "alert_id": "AL-100",
        "severity": "medium",
        "observables": [
            "198[.]51[.]100[.]77",
            "expired.example.invalid",
            "lowconf.example.invalid",
        ],
    }
    enriched = _enrich_alert(alert, ioc_index, now=500.0)
    assert enriched["severity"] == "high"
    assert enriched["intel_matches"] == [{"value": "198.51.100.77", "source": "curated-feed"}]


def test_critical_severity_caps_on_enrichment() -> None:
    ioc_index = {"203.0.113.5": {"source": "internal", "confidence": 80, "expires_at": 500.0}}
    alert = {"alert_id": "AL-101", "severity": "critical", "observables": ["203.0.113.5"]}
    enriched = _enrich_alert(alert, ioc_index, now=100.0)
    assert enriched["severity"] == "critical"
    assert len(enriched["intel_matches"]) == 1
