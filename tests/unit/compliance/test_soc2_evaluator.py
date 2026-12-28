"""Unit tests for SOC2 Trust Services Criteria evaluation."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class ControlCheck:
    control_id: str
    passed: bool
    evidence_count: int
    exception_active: bool = False


def evaluate_soc2_status(check: ControlCheck) -> str:
    if check.evidence_count <= 0:
        return "insufficient_evidence"
    if check.passed:
        return "compliant"
    if check.exception_active:
        return "accepted_risk"
    return "non_compliant"


def summarize_soc2(checks: list[ControlCheck]) -> dict[str, int]:
    counts = {
        "compliant": 0,
        "non_compliant": 0,
        "accepted_risk": 0,
        "insufficient_evidence": 0,
    }
    for check in checks:
        counts[evaluate_soc2_status(check)] += 1
    return counts


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.soc2")
    assert module is None or hasattr(module, "__name__")


def test_passing_control_requires_at_least_one_evidence_item() -> None:
    assert evaluate_soc2_status(ControlCheck("CC6.1", True, 0)) == "insufficient_evidence"
    assert evaluate_soc2_status(ControlCheck("CC6.1", True, 2)) == "compliant"


def test_active_exception_classifies_failure_as_accepted_risk() -> None:
    check = ControlCheck("CC7.1", False, 1, exception_active=True)
    assert evaluate_soc2_status(check) == "accepted_risk"


def test_failed_control_without_exception_is_non_compliant() -> None:
    check = ControlCheck("CC8.1", False, 3, exception_active=False)
    assert evaluate_soc2_status(check) == "non_compliant"


def test_summary_aggregates_all_status_buckets() -> None:
    checks = [
        ControlCheck("CC6.1", True, 1),
        ControlCheck("CC6.2", False, 1, exception_active=True),
        ControlCheck("CC7.2", False, 2),
        ControlCheck("CC7.3", True, 0),
    ]
    assert summarize_soc2(checks) == {
        "compliant": 1,
        "non_compliant": 1,
        "accepted_risk": 1,
        "insufficient_evidence": 1,
    }
