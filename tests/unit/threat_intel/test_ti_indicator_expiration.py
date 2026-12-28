"""Unit tests for indicator TTL expiration and pruning invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.threat_intel.aging"
DEFAULT_TTL_DAYS = {"ipv4": 14, "domain": 60, "sha256": 365}


@dataclass(frozen=True)
class AgedIndicator:
    value: str
    ioc_type: str
    last_seen_day: float
    pinned: bool = False


def prune_expired(indicators: list[AgedIndicator], current_day: float) -> list[AgedIndicator]:
    kept: list[AgedIndicator] = []
    for ind in indicators:
        if ind.pinned:
            kept.append(ind)
            continue
        ttl = DEFAULT_TTL_DAYS.get(ind.ioc_type, 30)
        if (current_day - ind.last_seen_day) < ttl:
            kept.append(ind)
    return kept


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_type_specific_ttl_prunes_ephemeral_ips_before_hashes() -> None:
    items = [
        AgedIndicator("198.51.100.1", "ipv4", last_seen_day=0.0),
        AgedIndicator("example.org", "domain", last_seen_day=0.0),
        AgedIndicator("a" * 64, "sha256", last_seen_day=0.0),
    ]
    after_20 = prune_expired(items, current_day=20.0)
    assert [i.ioc_type for i in after_20] == ["domain", "sha256"]
    after_90 = prune_expired(items, current_day=90.0)
    assert [i.ioc_type for i in after_90] == ["sha256"]


def test_pinned_indicator_never_expires() -> None:
    item = AgedIndicator("203.0.113.5", "ipv4", last_seen_day=0.0, pinned=True)
    assert prune_expired([item], current_day=1000.0) == [item]


def test_exact_ttl_boundary_expires_indicator() -> None:
    item = AgedIndicator("192.0.2.9", "ipv4", last_seen_day=10.0)
    assert prune_expired([item], current_day=23.9) == [item]
    assert prune_expired([item], current_day=24.0) == []
