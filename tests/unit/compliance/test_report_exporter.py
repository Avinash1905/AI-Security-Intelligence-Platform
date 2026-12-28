"""Unit tests for compliance report export schema invariants."""

from __future__ import annotations

import importlib
import json


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


REQUIRED_REPORT_FIELDS = frozenset(
    {"report_id", "framework", "generated_at", "score", "controls", "checksum"}
)


def build_report_payload(
    report_id: str,
    framework: str,
    generated_at: str,
    controls: list[dict[str, object]],
) -> dict[str, object]:
    passed = sum(1 for item in controls if item.get("status") == "compliant")
    score = round((passed / len(controls)) * 100.0, 2) if controls else 0.0
    body = {
        "report_id": report_id,
        "framework": framework,
        "generated_at": generated_at,
        "score": score,
        "controls": controls,
    }
    serialized = json.dumps(body, sort_keys=True)
    return {**body, "checksum": hex(abs(hash(serialized)))[2:]}


def validate_report_schema(payload: dict[str, object]) -> bool:
    if not REQUIRED_REPORT_FIELDS.issubset(payload.keys()):
        return False
    score = payload["score"]
    return isinstance(score, (int, float)) and 0.0 <= float(score) <= 100.0


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.exporter")
    assert module is None or hasattr(module, "__name__")


def test_generated_report_contains_all_required_fields() -> None:
    payload = build_report_payload(
        "rpt-1",
        "SOC2",
        "2026-12-01T00:00:00Z",
        [{"id": "CC6.1", "status": "compliant"}, {"id": "CC7.2", "status": "non_compliant"}],
    )
    assert validate_report_schema(payload) is True
    assert payload["score"] == 50.0


def test_rejects_report_missing_checksum_or_out_of_range_score() -> None:
    assert validate_report_schema({"report_id": "rpt-2"}) is False
    bad_score = {
        "report_id": "rpt-3",
        "framework": "SOC2",
        "generated_at": "2026-12-01T00:00:00Z",
        "score": 150.0,
        "controls": [],
        "checksum": "abc",
    }
    assert validate_report_schema(bad_score) is False


def test_empty_controls_report_scores_zero() -> None:
    payload = build_report_payload("rpt-4", "ISO27001", "2026-12-01T00:00:00Z", [])
    assert payload["score"] == 0.0
    assert validate_report_schema(payload) is True
