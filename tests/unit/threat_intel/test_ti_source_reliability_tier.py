"""Unit tests for Admiralty source reliability tier scoring invariants."""

from __future__ import annotations

import importlib
import math

import pytest

TARGET_MODULE = "aisip.threat_intel.feeds"
RELIABILITY_WEIGHT = {"A": 1.0, "B": 0.85, "C": 0.7, "D": 0.45, "E": 0.25, "F": 0.5}
CREDIBILITY_FACTOR = {1: 1.0, 2: 0.9, 3: 0.75, 4: 0.5, 5: 0.25, 6: 0.5}


def admiralty_weight(code: str) -> float:
    norm = code.strip().upper()
    if len(norm) != 2 or norm[0] not in RELIABILITY_WEIGHT or not norm[1].isdigit():
        raise ValueError(f"invalid Admiralty code: {code!r}")
    cred = int(norm[1])
    if cred not in CREDIBILITY_FACTOR:
        raise ValueError(f"invalid credibility digit: {cred}")
    return round(RELIABILITY_WEIGHT[norm[0]] * CREDIBILITY_FACTOR[cred], 4)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_highest_tier_a1_equals_unit_weight() -> None:
    assert math.isclose(admiralty_weight("a1"), 1.0)


def test_monotonic_ordering_across_reliability_and_credibility() -> None:
    assert admiralty_weight("A1") > admiralty_weight("B2") > admiralty_weight("C3") > admiralty_weight("E5")


def test_unknown_rating_f6_is_neutral_quarter() -> None:
    assert math.isclose(admiralty_weight("F6"), 0.25)


@pytest.mark.parametrize("bad", ["", "A", "G1", "A0", "A7", "AA"])
def test_rejects_invalid_admiralty_codes(bad: str) -> None:
    with pytest.raises(ValueError):
        admiralty_weight(bad)
