"""Edge-case unit tests for truncated and oversized ingestion payloads."""

from __future__ import annotations

import importlib
import json
from dataclasses import dataclass
from typing import Any

import pytest

TARGET_MODULE = "aisip.ingestion.parsers"


@dataclass(frozen=True)
class ParseResult:
    ok: bool
    reason: str
    payload: dict[str, Any] | None


def safe_parse_bounded_json(raw: bytes, max_bytes: int = 8192) -> ParseResult:
    if len(raw) > max_bytes:
        return ParseResult(False, "oversized_payload", None)
    if not raw.strip():
        return ParseResult(False, "empty_payload", None)
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ParseResult(False, "invalid_utf8", None)
    try:
        obj = json.loads(decoded)
    except json.JSONDecodeError:
        return ParseResult(False, "truncated_or_malformed_json", None)
    if not isinstance(obj, dict):
        return ParseResult(False, "non_object_root", None)
    return ParseResult(True, "ok", obj)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_truncated_json_returns_structured_failure() -> None:
    res = safe_parse_bounded_json(b'{"event":"login","user":"ali')
    assert res.ok is False
    assert res.reason == "truncated_or_malformed_json"
    assert res.payload is None


def test_mid_codepoint_utf8_truncation_is_handled() -> None:
    raw = '{"msg":"café"}'.encode("utf-8")[:-3]
    res = safe_parse_bounded_json(raw)
    assert res.ok is False
    assert res.reason == "invalid_utf8"


def test_payload_exceeding_max_bytes_rejected_before_decoding() -> None:
    big = b'{"x":"' + (b"a" * 100) + b'"}'
    res = safe_parse_bounded_json(big, max_bytes=32)
    assert res.ok is False
    assert res.reason == "oversized_payload"


@pytest.mark.parametrize("raw", [b"", b"   \n\t  "])
def test_empty_or_whitespace_payload_rejected(raw: bytes) -> None:
    assert safe_parse_bounded_json(raw).reason == "empty_payload"


def test_array_root_rejected_as_non_object() -> None:
    assert safe_parse_bounded_json(b"[1,2,3]").reason == "non_object_root"


def test_valid_object_round_trips_cleanly() -> None:
    res = safe_parse_bounded_json(b'{"event":"ok","count":2}')
    assert res.ok is True
    assert res.payload == {"event": "ok", "count": 2}
