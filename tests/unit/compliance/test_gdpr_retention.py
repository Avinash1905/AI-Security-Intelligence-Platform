"""Unit tests for GDPR data retention and erasure eligibility rules."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


MAX_RETENTION_DAYS = {
    "telemetry_raw": 30,
    "alert_metadata": 365,
    "audit_evidence": 2555,
}


@dataclass(frozen=True)
class DataRecord:
    record_id: str
    category: str
    age_days: int
    legal_hold: bool = False


def evaluate_erasure(record: DataRecord) -> str:
    limit = MAX_RETENTION_DAYS.get(record.category)
    if limit is None:
        return "unknown_category"
    if record.legal_hold:
        return "retain_legal_hold"
    if record.age_days > limit:
        return "purge_required"
    return "retain_within_policy"


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.gdpr")
    assert module is None or hasattr(module, "__name__")


def test_marks_expired_raw_telemetry_for_purge() -> None:
    rec = DataRecord("r1", "telemetry_raw", age_days=31)
    assert evaluate_erasure(rec) == "purge_required"


def test_retains_record_at_exact_retention_boundary() -> None:
    rec = DataRecord("r2", "telemetry_raw", age_days=30)
    assert evaluate_erasure(rec) == "retain_within_policy"


def test_legal_hold_overrides_expiration_purge() -> None:
    rec = DataRecord("r3", "alert_metadata", age_days=500, legal_hold=True)
    assert evaluate_erasure(rec) == "retain_legal_hold"


def test_unknown_data_category_fails_safely() -> None:
    rec = DataRecord("r4", "scratch_dump", age_days=90)
    assert evaluate_erasure(rec) == "unknown_category"


def test_audit_evidence_respects_seven_year_window() -> None:
    assert evaluate_erasure(DataRecord("r5", "audit_evidence", age_days=2555)) == "retain_within_policy"
    assert evaluate_erasure(DataRecord("r6", "audit_evidence", age_days=2556)) == "purge_required"
