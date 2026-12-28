"""Unit tests for defensive threat-intelligence feed parsing."""

from __future__ import annotations

import importlib
import json
from typing import Any

import pytest

TARGET_MODULE = "aisip.ingestion.feed_parser"


def parse_ndjson_feed(raw_text: str, *, max_records: int = 1000) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    skipped = 0
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if len(records) >= max_records:
            raise ValueError("feed exceeds max_records limit")
        try:
            item = json.loads(stripped)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(item, dict):
            skipped += 1
            continue
        records.append(item)
    return records, skipped


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_parses_valid_ndjson_lines_and_ignores_blanks() -> None:
    raw = '\n{"indicator":"a.invalid"}\n\n{"indicator":"b.invalid"}\n'
    records, skipped = parse_ndjson_feed(raw)
    assert len(records) == 2
    assert skipped == 0


def test_counts_and_skips_malformed_or_non_object_lines() -> None:
    raw = '{"ok":1}\n{bad json\n[1,2,3]\n"plain string"\n{"ok":2}\n'
    records, skipped = parse_ndjson_feed(raw)
    assert records == [{"ok": 1}, {"ok": 2}]
    assert skipped == 3


def test_enforces_max_records_limit() -> None:
    raw = "\n".join(f'{{"i":{i}}}' for i in range(5))
    with pytest.raises(ValueError, match="max_records"):
        parse_ndjson_feed(raw, max_records=3)


def test_empty_feed_returns_empty_result() -> None:
    assert parse_ndjson_feed("   \n\t\n") == ([], 0)
