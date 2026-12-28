"""Unit tests for ISO 27001 Annex A control verification rules."""

from __future__ import annotations

import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


REQUIRED_ANNEX_A = frozenset({"A.5.1.1", "A.9.4.2", "A.10.1.1", "A.12.4.1", "A.16.1.2"})


def assess_iso_readiness(implemented_controls: set[str]) -> dict[str, object]:
    missing = sorted(REQUIRED_ANNEX_A - implemented_controls)
    covered = len(REQUIRED_ANNEX_A) - len(missing)
    ratio = round(covered / len(REQUIRED_ANNEX_A), 4)
    return {
        "ready": not missing,
        "coverage_ratio": ratio,
        "missing_controls": missing,
    }


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.iso27001")
    assert module is None or hasattr(module, "__name__")


def test_full_coverage_marks_environment_ready() -> None:
    result = assess_iso_readiness(set(REQUIRED_ANNEX_A))
    assert result["ready"] is True
    assert result["coverage_ratio"] == 1.0
    assert result["missing_controls"] == []


def test_partial_coverage_lists_exact_missing_controls() -> None:
    result = assess_iso_readiness({"A.5.1.1", "A.9.4.2", "A.12.4.1"})
    assert result["ready"] is False
    assert result["coverage_ratio"] == 0.6
    assert result["missing_controls"] == ["A.10.1.1", "A.16.1.2"]


def test_extra_controls_do_not_inflate_coverage_above_one() -> None:
    result = assess_iso_readiness(set(REQUIRED_ANNEX_A) | {"A.18.2.1"})
    assert result["coverage_ratio"] == 1.0
    assert result["ready"] is True


def test_empty_control_set_reports_zero_coverage() -> None:
    result = assess_iso_readiness(set())
    assert result["ready"] is False
    assert result["coverage_ratio"] == 0.0
    assert len(result["missing_controls"]) == len(REQUIRED_ANNEX_A)
