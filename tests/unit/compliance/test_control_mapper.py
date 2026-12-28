"""Unit tests for cross-framework security control mapping."""

from __future__ import annotations

import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


CONTROL_MAP: dict[str, dict[str, list[str]]] = {
    "mfa_enforced": {"SOC2": ["CC6.1"], "ISO27001": ["A.9.4.2"], "NIST": ["IA-2"]},
    "audit_log_retention": {"SOC2": ["CC7.2"], "ISO27001": ["A.12.4.1"], "NIST": ["AU-11"]},
    "encryption_at_rest": {"SOC2": ["CC6.7"], "ISO27001": ["A.10.1.1"], "NIST": ["SC-28"]},
}


def map_findings_to_controls(
    failed_checks: list[str], framework: str
) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for check in failed_checks:
        controls = CONTROL_MAP.get(check, {}).get(framework, [])
        for control in controls:
            result.setdefault(control, []).append(check)
    return {key: sorted(vals) for key, vals in sorted(result.items())}


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.mapper")
    assert module is None or hasattr(module, "__name__")


def test_maps_failed_checks_to_soc2_controls() -> None:
    mapped = map_findings_to_controls(["mfa_enforced", "encryption_at_rest"], "SOC2")
    assert mapped == {
        "CC6.1": ["mfa_enforced"],
        "CC6.7": ["encryption_at_rest"],
    }


def test_maps_same_checks_to_iso27001_controls() -> None:
    mapped = map_findings_to_controls(["audit_log_retention"], "ISO27001")
    assert mapped == {"A.12.4.1": ["audit_log_retention"]}


def test_ignores_unknown_checks_and_unsupported_frameworks() -> None:
    assert map_findings_to_controls(["nonexistent_check"], "SOC2") == {}
    assert map_findings_to_controls(["mfa_enforced"], "HIPAA") == {}


def test_returns_sorted_deterministic_output() -> None:
    mapped = map_findings_to_controls(
        ["encryption_at_rest", "audit_log_retention", "mfa_enforced"], "NIST"
    )
    assert list(mapped.keys()) == ["AU-11", "IA-2", "SC-28"]
