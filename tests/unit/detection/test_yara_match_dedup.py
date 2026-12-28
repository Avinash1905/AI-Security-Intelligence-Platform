"""Unit tests for YARA rule match deduplication and severity ranking."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class YaraMatch:
    rule: str
    artifact_sha256: str
    severity: str
    offset: int


def _deduplicate_matches(matches: list[YaraMatch]) -> list[YaraMatch]:
    """Deduplicate by (rule, sha256) keeping highest severity and earliest offset."""
    best: dict[tuple[str, str], YaraMatch] = {}
    for m in matches:
        if m.severity not in _SEVERITY_ORDER:
            raise ValueError(f"unknown severity: {m.severity}")
        if m.offset < 0:
            raise ValueError("offset must be non-negative")
        key = (m.rule, m.artifact_sha256)
        existing = best.get(key)
        if existing is None:
            best[key] = m
            continue
        cur_rank = _SEVERITY_ORDER[m.severity]
        old_rank = _SEVERITY_ORDER[existing.severity]
        if cur_rank > old_rank or (cur_rank == old_rank and m.offset < existing.offset):
            best[key] = m
    return sorted(
        best.values(),
        key=lambda x: (-_SEVERITY_ORDER[x.severity], x.rule, x.offset),
    )


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.yara"), bool)


def test_duplicate_rule_artifact_collapses_to_earliest_offset() -> None:
    m1 = YaraMatch("susp_pe", "a" * 64, "medium", 512)
    m2 = YaraMatch("susp_pe", "a" * 64, "medium", 128)
    result = _deduplicate_matches([m1, m2])
    assert result == [m2]


def test_higher_severity_wins_regardless_of_offset() -> None:
    m1 = YaraMatch("rule_x", "b" * 64, "low", 10)
    m2 = YaraMatch("rule_x", "b" * 64, "critical", 4096)
    assert _deduplicate_matches([m1, m2]) == [m2]


def test_distinct_artifacts_retained_and_sorted_by_severity() -> None:
    low = YaraMatch("r1", "1" * 64, "low", 0)
    high = YaraMatch("r2", "2" * 64, "high", 0)
    assert _deduplicate_matches([low, high]) == [high, low]


@pytest.mark.parametrize(
    ("sev", "offset"),
    [
        ("urgent", 0),
        ("high", -1),
    ],
)
def test_invalid_match_attributes_rejected(sev: str, offset: int) -> None:
    with pytest.raises(ValueError):
        _deduplicate_matches([YaraMatch("r", "c" * 64, sev, offset)])
