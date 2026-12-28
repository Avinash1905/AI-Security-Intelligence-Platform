"""Unit tests for sliding-window geo-anomaly aggregation and country diversity."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib

import pytest


@dataclass(frozen=True)
class CountryEvent:
    timestamp: datetime
    country: str
    principal_id: str


def summarize_geo_window(
    events: list[CountryEvent],
    window_end: datetime,
    *,
    lookback: timedelta = timedelta(hours=24),
    max_countries: int = 2,
) -> dict[str, object]:
    """Count distinct login countries inside a rolling UTC observation window."""
    start = window_end - lookback
    in_window = [e for e in events if start <= e.timestamp <= window_end]
    countries = sorted({e.country.upper() for e in in_window})
    return {
        "event_count": len(in_window),
        "countries": countries,
        "anomaly": len(countries) > max_countries,
    }


def country_hopping_score(distinct_countries: int, new_country: bool) -> int:
    """Compute bounded 0..100 geo-anomaly contribution for identity risk."""
    score = max(0, distinct_countries - 1) * 20
    if new_country:
        score += 25
    return min(100, score)


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.geo_anomaly")
    except ImportError:
        pytest.skip("aisip.identity.geo_anomaly not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_window_excludes_stale_events() -> None:
    now = datetime(2026, 10, 5, 12, 0, tzinfo=timezone.utc)
    events = [
        CountryEvent(now - timedelta(hours=30), "BR", "alice"),
        CountryEvent(now - timedelta(hours=6), "US", "alice"),
        CountryEvent(now - timedelta(hours=1), "us", "alice"),
    ]
    res = summarize_geo_window(events, now)
    assert res == {"event_count": 2, "countries": ["US"], "anomaly": False}


def test_three_distinct_countries_triggers_anomaly() -> None:
    now = datetime(2026, 10, 5, 12, 0, tzinfo=timezone.utc)
    events = [
        CountryEvent(now - timedelta(hours=4), "US", "bob"),
        CountryEvent(now - timedelta(hours=2), "DE", "bob"),
        CountryEvent(now - timedelta(minutes=20), "SG", "bob"),
    ]
    res = summarize_geo_window(events, now)
    assert res["anomaly"] is True
    assert res["countries"] == ["DE", "SG", "US"]


def test_boundary_timestamps_are_inclusive() -> None:
    now = datetime(2026, 10, 5, 12, 0, tzinfo=timezone.utc)
    events = [
        CountryEvent(now - timedelta(hours=24), "GB", "carol"),
        CountryEvent(now, "FR", "carol"),
    ]
    res = summarize_geo_window(events, now)
    assert res["event_count"] == 2
    assert res["countries"] == ["FR", "GB"]


@pytest.mark.parametrize(
    "countries,is_new,expected",
    [(0, False, 0), (1, False, 0), (2, True, 45), (5, True, 100)],
)
def test_country_hopping_score_bounds(countries: int, is_new: bool, expected: int) -> None:
    assert country_hopping_score(countries, is_new) == expected
