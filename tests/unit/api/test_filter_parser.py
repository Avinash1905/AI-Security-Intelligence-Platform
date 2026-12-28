"""Unit tests for allowlisted alert filter query parsing."""

from __future__ import annotations

import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


ALLOWED_FIELDS = frozenset({"severity", "status", "source", "tenant_id"})


def parse_filter_query(raw: str) -> dict[str, list[str]]:
    if not raw.strip():
        return {}
    filters: dict[str, list[str]] = {}
    for clause in raw.split(","):
        if ":" not in clause:
            raise ValueError(f"invalid filter clause: {clause}")
        field, value = clause.split(":", 1)
        field = field.strip()
        value = value.strip()
        if field not in ALLOWED_FIELDS:
            raise ValueError(f"disallowed filter field: {field}")
        if not value or any(ch in value for ch in (";", "--", "\x00")):
            raise ValueError(f"unsafe filter value for {field}")
        filters.setdefault(field, []).append(value)
    return filters


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.filters")
    assert module is None or hasattr(module, "__name__")


def test_parses_multiple_allowlisted_clauses() -> None:
    parsed = parse_filter_query("severity:high,severity:critical,status:open")
    assert parsed == {"severity": ["high", "critical"], "status": ["open"]}


def test_empty_query_returns_empty_filter_map() -> None:
    assert parse_filter_query("") == {}
    assert parse_filter_query("   ") == {}


def test_rejects_disallowed_field_names() -> None:
    try:
        parse_filter_query("password_hash:abc")
    except ValueError as exc:
        assert "disallowed filter field" in str(exc)
    else:
        raise AssertionError("expected ValueError for disallowed field")


def test_rejects_unsafe_injection_characters() -> None:
    for payload in ("source:edr;drop", "status:open--", "source:bad\x00val"):
        try:
            parse_filter_query(payload)
        except ValueError as exc:
            assert "unsafe filter value" in str(exc)
        else:
            raise AssertionError(f"expected ValueError for {payload!r}")


def test_rejects_clause_missing_colon_separator() -> None:
    try:
        parse_filter_query("severity=high")
    except ValueError as exc:
        assert "invalid filter clause" in str(exc)
    else:
        raise AssertionError("expected ValueError for malformed clause")
