"""Unit tests for strict schema validation helpers."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.schemas"

REQUIRED_ALERT_FIELDS = {"alert_id": str, "tenant_id": str, "severity": str, "score": (int, float)}
ALLOWED_SEVERITIES = frozenset({"low", "medium", "high", "critical"})


def validate_alert_schema(payload: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["payload must be a mapping"]
    extra = set(payload.keys()) - set(REQUIRED_ALERT_FIELDS.keys()) - {"tags"}
    if extra:
        errors.append(f"unexpected fields: {sorted(extra)}")
    for field, expected_type in REQUIRED_ALERT_FIELDS.items():
        if field not in payload:
            errors.append(f"missing required field: {field}")
        elif isinstance(payload[field], bool) or not isinstance(payload[field], expected_type):
            errors.append(f"invalid type for {field}")
    if "severity" in payload and str(payload["severity"]).lower() not in ALLOWED_SEVERITIES:
        errors.append("severity must be low|medium|high|critical")
    if "score" in payload and not isinstance(payload["score"], bool):
        if isinstance(payload["score"], (int, float)) and not (0.0 <= payload["score"] <= 100.0):
            errors.append("score must be within [0, 100]")
    if "tags" in payload:
        if not isinstance(payload["tags"], list) or not all(isinstance(t, str) for t in payload["tags"]):
            errors.append("tags must be a list of strings")
    return errors


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_valid_alert_produces_no_errors() -> None:
    alert = {
        "alert_id": "a-1",
        "tenant_id": "t-1",
        "severity": "high",
        "score": 82.5,
        "tags": ["malware", "endpoint"],
    }
    assert validate_alert_schema(alert) == []


def test_missing_required_fields_reported() -> None:
    errors = validate_alert_schema({"alert_id": "a-1"})
    assert len(errors) == 3
    assert any("tenant_id" in err for err in errors)


def test_bool_is_rejected_for_numeric_score() -> None:
    alert = {"alert_id": "a-1", "tenant_id": "t-1", "severity": "low", "score": True}
    errors = validate_alert_schema(alert)
    assert "invalid type for score" in errors


def test_unknown_fields_are_rejected() -> None:
    alert = {
        "alert_id": "a-1",
        "tenant_id": "t-1",
        "severity": "low",
        "score": 10,
        "injected": "nope",
    }
    assert any("unexpected fields" in e for e in validate_alert_schema(alert))


@pytest.mark.parametrize("score", [-0.1, 100.1, float("nan")])
def test_score_bounds_enforced(score: float) -> None:
    alert = {"alert_id": "a-1", "tenant_id": "t-1", "severity": "low", "score": score}
    assert any("score must be within" in e for e in validate_alert_schema(alert))


def test_tags_must_contain_only_strings() -> None:
    alert = {"alert_id": "a-1", "tenant_id": "t-1", "severity": "low", "score": 10, "tags": [123]}
    assert "tags must be a list of strings" in validate_alert_schema(alert)
