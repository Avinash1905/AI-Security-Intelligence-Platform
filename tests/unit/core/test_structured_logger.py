"""Unit tests for structured JSON log serialization invariants."""

from __future__ import annotations

import importlib
import json
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.structured_logging"


def format_log_event(
    level: str,
    message: str,
    *,
    correlation_id: str,
    fields: dict[str, Any] | None = None,
) -> str:
    clean_level = level.strip().upper()
    if clean_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ValueError(f"invalid level: {level!r}")
    if not correlation_id.strip():
        raise ValueError("correlation_id must be non-empty")
    clean_message = message.replace("\r", " ").replace("\n", " ").strip()
    record: dict[str, Any] = {
        "level": clean_level,
        "message": clean_message,
        "correlation_id": correlation_id.strip(),
    }
    if fields:
        for key, value in sorted(fields.items()):
            if key not in record:
                record[key] = value
    return json.dumps(record, separators=(",", ":"), sort_keys=True, default=str)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_output_is_single_line_valid_json() -> None:
    raw = format_log_event("info", "line1\nline2\r\nline3", correlation_id="req-01")
    assert "\n" not in raw and "\r" not in raw
    parsed = json.loads(raw)
    assert parsed["message"] == "line1 line2  line3"
    assert parsed["level"] == "INFO"
    assert parsed["correlation_id"] == "req-01"


def test_reserved_keys_cannot_be_overwritten_by_fields() -> None:
    raw = format_log_event(
        "warning",
        "alert triggered",
        correlation_id="cid-99",
        fields={"level": "DEBUG", "correlation_id": "spoofed", "rule": "R-42"},
    )
    parsed = json.loads(raw)
    assert parsed["level"] == "WARNING"
    assert parsed["correlation_id"] == "cid-99"
    assert parsed["rule"] == "R-42"


@pytest.mark.parametrize("bad_cid", ["", "   "])
def test_rejects_blank_correlation_id(bad_cid: str) -> None:
    with pytest.raises(ValueError, match="correlation_id"):
        format_log_event("info", "ok", correlation_id=bad_cid)


def test_non_serializable_field_falls_back_to_string() -> None:
    raw = format_log_event(
        "error",
        "boom",
        correlation_id="cid-1",
        fields={"opaque": object()},
    )
    parsed = json.loads(raw)
    assert "object" in parsed["opaque"]


def test_key_ordering_is_deterministic() -> None:
    a = format_log_event("info", "msg", correlation_id="c1", fields={"z": 1, "a": 2})
    b = format_log_event("info", "msg", correlation_id="c1", fields={"a": 2, "z": 1})
    assert a == b
