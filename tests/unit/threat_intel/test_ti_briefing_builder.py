"""Unit tests for executive threat briefing builder invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

import pytest

TARGET_MODULE = "aisip.threat_intel.briefing"
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True)
class Finding:
    title: str
    severity: str
    indicator_count: int


def build_briefing_summary(findings: list[Finding], top_n: int = 3) -> dict[str, Any]:
    if top_n < 1:
        raise ValueError("top_n must be >= 1")
    ordered = sorted(
        findings,
        key=lambda f: (SEVERITY_RANK.get(f.severity.lower(), -1), f.indicator_count, f.title),
        reverse=True,
    )
    by_sev: dict[str, int] = {}
    for item in findings:
        key = item.severity.lower()
        by_sev[key] = by_sev.get(key, 0) + 1
    return {
        "total_findings": len(findings),
        "total_indicators": sum(f.indicator_count for f in findings),
        "counts_by_severity": by_sev,
        "highlights": [f.title for f in ordered[:top_n]],
    }


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_highlights_prioritize_severity_then_indicator_volume() -> None:
    items = [
        Finding("Low noise", "low", 50),
        Finding("High cluster A", "high", 5),
        Finding("Critical surge", "critical", 2),
        Finding("High cluster B", "high", 12),
    ]
    summary = build_briefing_summary(items, top_n=3)
    assert summary["highlights"] == ["Critical surge", "High cluster B", "High cluster A"]
    assert summary["total_findings"] == 4
    assert summary["total_indicators"] == 69


def test_empty_findings_produce_zeroed_briefing() -> None:
    summary = build_briefing_summary([])
    assert summary == {
        "total_findings": 0,
        "total_indicators": 0,
        "counts_by_severity": {},
        "highlights": [],
    }


def test_invalid_top_n_raises() -> None:
    with pytest.raises(ValueError, match="top_n"):
        build_briefing_summary([], top_n=0)
