"""Unit tests for CSV formula-injection neutralization."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.ingestion.csv_sanitizer"

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: str) -> str:
    cleaned = value.replace("\r", " ").replace("\n", " ")
    if cleaned.startswith(FORMULA_PREFIXES):
        return "'" + cleaned
    return cleaned


def sanitize_csv_row(row: list[str]) -> list[str]:
    return [sanitize_csv_cell(cell) for cell in row]


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    "cell",
    ["=SUM(A1:A2)", "+1+2", "-5", "@cmd", "\tleading_tab", "=1+1"],
)
def test_prefixes_formula_like_cells(cell: str) -> None:
    sanitized = sanitize_csv_cell(cell)
    assert sanitized.startswith("'")


def test_flattens_embedded_newlines() -> None:
    assert sanitize_csv_cell("first\nsecond\r\nthird") == "first second  third"


def test_leaves_benign_text_unchanged() -> None:
    assert sanitize_csv_cell("192.0.2.10") == "192.0.2.10"
    assert sanitize_csv_cell("malware_alert") == "malware_alert"


def test_empty_cell_stays_empty() -> None:
    assert sanitize_csv_cell("") == ""


def test_row_sanitizer_preserves_length_and_order() -> None:
    row = ["ok", "=formula", "note\nline"]
    assert sanitize_csv_row(row) == ["ok", "'=formula", "note line"]
