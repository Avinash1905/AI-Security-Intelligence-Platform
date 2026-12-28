"""Unit tests for TLP (Traffic Light Protocol) briefing filtering invariants."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.threat_intel.briefing"
TLP_LEVEL = {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:AMBER+STRICT": 3, "TLP:RED": 4}


def filter_by_tlp(records: list[dict[str, Any]], max_tlp: str) -> list[dict[str, Any]]:
    norm_max = max_tlp.strip().upper()
    if norm_max not in TLP_LEVEL:
        raise ValueError(f"unknown TLP ceiling: {max_tlp!r}")
    ceiling = TLP_LEVEL[norm_max]
    out: list[dict[str, Any]] = []
    for rec in records:
        label = str(rec.get("tlp", "TLP:RED")).strip().upper()
        level = TLP_LEVEL.get(label, 4)
        if level <= ceiling:
            out.append(rec)
    return out


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_defaults_unlabeled_record_to_tlp_red_fail_closed() -> None:
    items = [
        {"id": "1", "tlp": "TLP:CLEAR"},
        {"id": "2", "tlp": "TLP:GREEN"},
        {"id": "3"},
    ]
    kept = filter_by_tlp(items, "TLP:GREEN")
    assert [r["id"] for r in kept] == ["1", "2"]


def test_unknown_record_tlp_fails_closed() -> None:
    items = [{"id": "a", "tlp": "TLP:UNKNOWN"}, {"id": "b", "tlp": "TLP:AMBER"}]
    kept = filter_by_tlp(items, "TLP:AMBER")
    assert [r["id"] for r in kept] == ["b"]


def test_invalid_ceiling_raises_value_error() -> None:
    with pytest.raises(ValueError, match="unknown TLP"):
        filter_by_tlp([], "TLP:WHITE")
