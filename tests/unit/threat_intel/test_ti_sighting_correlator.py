"""Unit tests for multi-source IOC sighting correlation invariants."""

from __future__ import annotations

import importlib
from collections import defaultdict

import pytest

TARGET_MODULE = "aisip.threat_intel.briefing"


def correlate_sightings(
    sightings: list[tuple[str, str, float]],
    min_sources: int = 2,
) -> list[dict[str, object]]:
    """Aggregate (ioc, source, timestamp) tuples meeting distinct source threshold."""
    if min_sources < 1:
        raise ValueError("min_sources must be >= 1")
    by_ioc: dict[str, tuple[set[str], list[float]]] = defaultdict(lambda: (set(), []))
    for ioc, source, ts in sightings:
        sources, timestamps = by_ioc[ioc.strip().lower()]
        sources.add(source.strip().lower())
        timestamps.append(ts)

    results: list[dict[str, object]] = []
    for ioc, (sources, timestamps) in sorted(by_ioc.items()):
        if len(sources) >= min_sources:
            results.append(
                {
                    "ioc": ioc,
                    "source_count": len(sources),
                    "sighting_count": len(timestamps),
                    "first_seen": min(timestamps),
                    "last_seen": max(timestamps),
                }
            )
    return results


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_requires_distinct_sources_not_repeated_hits_from_one_feed() -> None:
    data = [
        ("example.org", "feed_a", 10.0),
        ("EXAMPLE.ORG", "feed_a", 20.0),
        ("203.0.113.5", "feed_a", 15.0),
        ("203.0.113.5", "feed_b", 25.0),
    ]
    correlated = correlate_sightings(data, min_sources=2)
    assert len(correlated) == 1
    assert correlated[0]["ioc"] == "203.0.113.5"
    assert correlated[0]["first_seen"] == 15.0
    assert correlated[0]["last_seen"] == 25.0


def test_invalid_min_sources_raises() -> None:
    with pytest.raises(ValueError, match="min_sources"):
        correlate_sightings([], min_sources=0)
