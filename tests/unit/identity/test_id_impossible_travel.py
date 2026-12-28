"""Unit tests for impossible travel detection between authentication events."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib
import math

import pytest

EARTH_RADIUS_KM = 6371.0


@dataclass(frozen=True)
class GeoLogin:
    timestamp: datetime
    lat: float
    lon: float
    asn: str = "AS64500"
    is_corporate_vpn: bool = False


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two WGS84 points."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


def evaluate_impossible_travel(
    prev: GeoLogin,
    curr: GeoLogin,
    *,
    max_speed_kmh: float = 900.0,
    min_distance_km: float = 100.0,
) -> dict[str, object]:
    """Flag consecutive logins requiring physically implausible travel speed."""
    if curr.is_corporate_vpn or prev.is_corporate_vpn:
        return {"flagged": False, "reason": "vpn_suppressed", "speed_kmh": 0.0}
    dist = haversine_km(prev.lat, prev.lon, curr.lat, curr.lon)
    elapsed_hours = abs((curr.timestamp - prev.timestamp).total_seconds()) / 3600.0
    if dist < min_distance_km:
        return {"flagged": False, "reason": "below_distance_threshold", "speed_kmh": 0.0}
    if elapsed_hours == 0.0:
        return {"flagged": True, "reason": "simultaneous_distant_login", "speed_kmh": math.inf}
    speed = dist / elapsed_hours
    flagged = speed > max_speed_kmh
    return {
        "flagged": flagged,
        "reason": "excessive_velocity" if flagged else "plausible_travel",
        "speed_kmh": round(speed, 2),
    }


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.travel")
    except ImportError:
        pytest.skip("aisip.identity.travel not installed in isolated run")
    assert mod is not None


def test_london_to_tokyo_in_one_hour_is_flagged() -> None:
    t0 = datetime(2026, 10, 1, 8, 0, tzinfo=timezone.utc)
    prev = GeoLogin(t0, 51.5074, -0.1278)
    curr = GeoLogin(t0 + timedelta(hours=1), 35.6762, 139.6503)
    res = evaluate_impossible_travel(prev, curr)
    assert res["flagged"] is True
    assert res["reason"] == "excessive_velocity"
    assert float(res["speed_kmh"]) > 9000.0


def test_london_to_tokyo_in_fifteen_hours_is_plausible() -> None:
    t0 = datetime(2026, 10, 1, 8, 0, tzinfo=timezone.utc)
    prev = GeoLogin(t0, 51.5074, -0.1278)
    curr = GeoLogin(t0 + timedelta(hours=15), 35.6762, 139.6503)
    res = evaluate_impossible_travel(prev, curr)
    assert res["flagged"] is False
    assert res["reason"] == "plausible_travel"


def test_corporate_vpn_suppresses_false_positive() -> None:
    t0 = datetime(2026, 10, 1, 8, 0, tzinfo=timezone.utc)
    prev = GeoLogin(t0, 40.7128, -74.0060, is_corporate_vpn=True)
    curr = GeoLogin(t0 + timedelta(minutes=5), 52.5200, 13.4050)
    res = evaluate_impossible_travel(prev, curr)
    assert res["flagged"] is False
    assert res["reason"] == "vpn_suppressed"


def test_nearby_city_jitter_below_threshold() -> None:
    t0 = datetime(2026, 10, 1, 8, 0, tzinfo=timezone.utc)
    prev = GeoLogin(t0, 37.7749, -122.4194)
    curr = GeoLogin(t0 + timedelta(minutes=1), 37.8044, -122.2712)
    res = evaluate_impossible_travel(prev, curr)
    assert res["flagged"] is False
    assert res["reason"] == "below_distance_threshold"
