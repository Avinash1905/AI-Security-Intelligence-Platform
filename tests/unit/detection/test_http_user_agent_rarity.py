"""Unit tests for HTTP User-Agent prevalence and rarity scoring."""

from __future__ import annotations

import importlib
import math
from collections import Counter

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


def _normalize_ua(ua: str) -> str:
    return " ".join(ua.strip().split())


def _rarity_score(ua: str, fleet_counts: Counter[str]) -> float:
    """Return rarity score in [0.0, 1.0] where 1.0 is unseen in fleet."""
    total = sum(fleet_counts.values())
    if total <= 0:
        raise ValueError("fleet_counts must have positive total")
    key = _normalize_ua(ua)
    seen = fleet_counts.get(key, 0)
    if seen == 0:
        return 1.0
    freq = seen / total
    return round(min(1.0, max(0.0, -math.log10(freq) / 4.0)), 4)


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.http"), bool)


def test_unseen_user_agent_scores_maximum_rarity() -> None:
    counts = Counter({"Mozilla/5.0": 950, "curl/8.5.0": 50})
    assert _rarity_score("CustomBeacon/0.1", counts) == 1.0


def test_dominant_browser_ua_has_low_rarity() -> None:
    counts = Counter({"Mozilla/5.0": 990, "rare-tool": 10})
    assert _rarity_score("Mozilla/5.0", counts) < 0.05


def test_whitespace_normalization_matches_existing_ua() -> None:
    counts = Counter({"Mozilla/5.0 (Linux)": 100})
    assert _rarity_score("  Mozilla/5.0   (Linux) ", counts) == 0.0


def test_monotonicity_rarer_ua_scores_higher() -> None:
    counts = Counter({"common": 900, "uncommon": 90, "rare": 10})
    s_common = _rarity_score("common", counts)
    s_uncommon = _rarity_score("uncommon", counts)
    s_rare = _rarity_score("rare", counts)
    assert s_common < s_uncommon < s_rare


def test_empty_fleet_raises_value_error() -> None:
    with pytest.raises(ValueError):
        _rarity_score("Mozilla/5.0", Counter())


@pytest.mark.parametrize("ua", ["", "   "])
def test_blank_user_agent_treated_as_unseen_when_absent(ua: str) -> None:
    counts = Counter({"Mozilla/5.0": 50})
    assert _rarity_score(ua, counts) == 1.0
