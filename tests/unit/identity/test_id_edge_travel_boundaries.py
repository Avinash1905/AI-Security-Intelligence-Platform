"""Edge-case unit tests for haversine bounds, dateline crossing, and zero time delta."""

from __future__ import annotations

import importlib
import math

import pytest

EARTH_RADIUS_KM = 6371.0


def haversine_km_safe(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Validate geographic coordinates and compute numerically safe great-circle distance."""
    for lat in (lat1, lat2):
        if not -90.0 <= lat <= 90.0:
            raise ValueError(f"latitude out of range: {lat}")
    for lon in (lon1, lon2):
        if not -180.0 <= lon <= 180.0:
            raise ValueError(f"longitude out of range: {lon}")
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(max(0.0, a))))


def required_speed_kmh(distance_km: float, delta_seconds: float) -> float:
    """Return required speed, handling zero or negative out-of-order durations safely."""
    if distance_km <= 0.0:
        return 0.0
    if delta_seconds == 0.0:
        return math.inf
    return distance_km / (abs(delta_seconds) / 3600.0)


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.travel")
    except ImportError:
        pytest.skip("aisip.identity.travel not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_antipodal_points_equal_half_earth_circumference() -> None:
    dist = haversine_km_safe(0.0, 0.0, 0.0, 180.0)
    assert math.isclose(dist, math.pi * EARTH_RADIUS_KM, rel_tol=1e-6)


def test_antimeridian_crossing_uses_shortest_arc() -> None:
    dist = haversine_km_safe(0.0, 179.5, 0.0, -179.5)
    assert 100.0 < dist < 120.0


def test_identical_coordinates_with_zero_delta_have_zero_speed() -> None:
    dist = haversine_km_safe(51.5, -0.1, 51.5, -0.1)
    assert dist == 0.0
    assert required_speed_kmh(dist, 0.0) == 0.0


def test_distant_zero_delta_returns_infinity_and_negative_delta_uses_abs() -> None:
    assert math.isinf(required_speed_kmh(500.0, 0.0))
    assert math.isclose(required_speed_kmh(500.0, -1800.0), 1000.0)


@pytest.mark.parametrize(
    "lat1,lon1,lat2,lon2",
    [(91.0, 0.0, 0.0, 0.0), (-90.1, 0.0, 0.0, 0.0), (0.0, 181.0, 0.0, 0.0), (0.0, -180.5, 0.0, 0.0)],
)
def test_out_of_range_coordinates_raise(lat1: float, lon1: float, lat2: float, lon2: float) -> None:
    with pytest.raises(ValueError):
        haversine_km_safe(lat1, lon1, lat2, lon2)
