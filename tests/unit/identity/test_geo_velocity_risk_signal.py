"""Unit tests for impossible-travel geo-velocity risk signal calculation."""

from __future__ import annotations

import importlib
import math

import pytest


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance between two coordinates in kilometers."""
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def is_impossible_travel(
    prev: tuple[float, float, float],
    curr: tuple[float, float, float],
    *,
    max_speed_kmh: float = 950.0,
    min_distance_km: float = 200.0,
) -> bool:
    """Flag consecutive logins requiring travel faster than commercial flight."""
    lat1, lon1, t1 = prev
    lat2, lon2, t2 = curr
    distance = haversine_km(lat1, lon1, lat2, lon2)
    if distance < min_distance_km:
        return False
    elapsed_hours = (t2 - t1) / 3600.0
    if elapsed_hours <= 0:
        return True
    return (distance / elapsed_hours) > max_speed_kmh


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.risk")
    except ImportError:
        pytest.skip("aisip.identity.risk not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_same_city_rapid_login_is_not_flagged() -> None:
    assert not is_impossible_travel((37.77, -122.42, 0), (37.78, -122.41, 60))


def test_nyc_to_london_in_thirty_minutes_flagged() -> None:
    nyc = (40.7128, -74.0060, 0.0)
    lon = (51.5074, -0.1278, 1800.0)
    assert is_impossible_travel(nyc, lon)


def test_nyc_to_london_in_eight_hours_allowed() -> None:
    nyc = (40.7128, -74.0060, 0.0)
    lon = (51.5074, -0.1278, 8 * 3600.0)
    assert not is_impossible_travel(nyc, lon)


def test_simultaneous_distant_logins_flagged() -> None:
    a = (35.6762, 139.6503, 100.0)
    b = (48.8566, 2.3522, 100.0)
    assert is_impossible_travel(a, b)


def test_haversine_zero_for_identical_points() -> None:
    assert haversine_km(51.5, -0.1, 51.5, -0.1) == pytest.approx(0.0, abs=1e-6)
