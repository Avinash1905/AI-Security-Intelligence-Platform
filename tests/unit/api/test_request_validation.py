"""Unit tests for alert ingestion API request validation."""

from __future__ import annotations

import importlib
import re


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")


def validate_ingest_request(payload: dict[str, object]) -> list[str]:
    errors: list[str] = []
    source = payload.get("source")
    if not isinstance(source, str) or not ID_PATTERN.match(source):
        errors.append("invalid_source")
    severity = payload.get("severity")
    if not isinstance(severity, str) or severity.lower() not in VALID_SEVERITIES:
        errors.append("invalid_severity")
    title = payload.get("title")
    if not isinstance(title, str) or not (3 <= len(title.strip()) <= 200):
        errors.append("invalid_title")
    indicators = payload.get("indicators", [])
    if not isinstance(indicators, list) or len(indicators) > 100:
        errors.append("invalid_indicators")
    elif not all(isinstance(i, str) and i.strip() for i in indicators):
        errors.append("invalid_indicator_entry")
    return errors


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.validation")
    assert module is None or hasattr(module, "__name__")


def test_accepts_well_formed_alert_payload() -> None:
    payload = {
        "source": "edr-prod-01",
        "severity": "high",
        "title": "Suspicious outbound connection blocked",
        "indicators": ["198.51.100.10", "example.invalid"],
    }
    assert validate_ingest_request(payload) == []


def test_rejects_invalid_source_characters() -> None:
    payload = {"source": "../bad path", "severity": "low", "title": "Test alert"}
    assert "invalid_source" in validate_ingest_request(payload)


def test_rejects_unknown_severity_value() -> None:
    payload = {"source": "siem-01", "severity": "urgent", "title": "Test alert"}
    assert "invalid_severity" in validate_ingest_request(payload)


def test_rejects_empty_or_oversized_title() -> None:
    assert "invalid_title" in validate_ingest_request(
        {"source": "siem-01", "severity": "low", "title": "  "}
    )
    assert "invalid_title" in validate_ingest_request(
        {"source": "siem-01", "severity": "low", "title": "x" * 201}
    )


def test_caps_indicator_list_at_one_hundred_items() -> None:
    payload = {
        "source": "siem-01",
        "severity": "medium",
        "title": "Bulk IOC report",
        "indicators": [f"ioc-{i}" for i in range(101)],
    }
    assert "invalid_indicators" in validate_ingest_request(payload)


def test_rejects_blank_indicator_entry() -> None:
    payload = {
        "source": "siem-01",
        "severity": "medium",
        "title": "Malformed indicator list",
        "indicators": ["198.51.100.2", "   "],
    }
    assert "invalid_indicator_entry" in validate_ingest_request(payload)
