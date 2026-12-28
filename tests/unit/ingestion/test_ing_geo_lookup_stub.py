"""Unit tests for offline GeoIP lookup stub invariants."""

from __future__ import annotations

import importlib
import ipaddress
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.ingestion.geo_asn"


@dataclass(frozen=True)
class GeoStubResult:
    ip: str
    country: str
    scope: str


def lookup_geo_stub(raw_ip: str, fixture_map: dict[str, str] | None = None) -> GeoStubResult:
    addr = ipaddress.ip_address(raw_ip.strip())
    if addr.is_loopback:
        return GeoStubResult(str(addr), "LOCAL", "loopback")
    if addr.is_private:
        return GeoStubResult(str(addr), "INTERNAL", "private")
    if addr.is_reserved or addr.is_multicast:
        return GeoStubResult(str(addr), "RESERVED", "reserved")
    country = (fixture_map or {}).get(str(addr), "ZZ")
    return GeoStubResult(str(addr), country, "public")


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    ("ip", "country", "scope"),
    [
        ("127.0.0.1", "LOCAL", "loopback"),
        ("::1", "LOCAL", "loopback"),
        ("10.10.0.5", "INTERNAL", "private"),
        ("192.168.1.20", "INTERNAL", "private"),
        ("224.0.0.1", "RESERVED", "reserved"),
    ],
)
def test_special_address_scopes_short_circuit(ip: str, country: str, scope: str) -> None:
    res = lookup_geo_stub(ip, fixture_map={ip: "US"})
    assert res.country == country
    assert res.scope == scope


def test_public_ip_uses_fixture_map_or_zz_fallback() -> None:
    assert lookup_geo_stub("1.1.1.1", {"1.1.1.1": "AU"}).country == "AU"
    assert lookup_geo_stub("8.8.8.8", {}).country == "ZZ"


@pytest.mark.parametrize("bad_ip", ["", "not-an-ip", "999.0.0.1"])
def test_invalid_ip_raises_value_error(bad_ip: str) -> None:
    with pytest.raises(ValueError):
        lookup_geo_stub(bad_ip)
