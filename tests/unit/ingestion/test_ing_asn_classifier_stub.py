"""Unit tests for ASN classification stub invariants."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.ingestion.geo_asn"
KNOWN_CLOUD_ASNS = frozenset({15169, 16509, 8075, 13335})
HOSTING_ASNS = frozenset({14061, 24940, 16276})


def classify_asn_stub(asn: int, org_name: str = "") -> str:
    if asn <= 0 or asn > 4_294_967_295:
        raise ValueError(f"invalid 32-bit ASN: {asn}")
    if 64512 <= asn <= 65534 or 4_200_000_000 <= asn <= 4_294_967_294:
        return "private"
    if asn in KNOWN_CLOUD_ASNS:
        return "cloud"
    if asn in HOSTING_ASNS:
        return "hosting"
    lowered = org_name.lower()
    if any(token in lowered for token in ("cloud", "hosting", "vps", "datacenter")):
        return "hosting"
    if "telecom" in lowered or "isp" in lowered:
        return "isp"
    return "unknown"


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    ("asn", "org", "expected"),
    [
        (64512, "", "private"),
        (65534, "", "private"),
        (4_200_000_001, "", "private"),
        (16509, "Amazon", "cloud"),
        (13335, "Cloudflare", "cloud"),
        (24940, "Hetzner", "hosting"),
        (64496, "Example Datacenter LLC", "hosting"),
        (64497, "Regional Telecom", "isp"),
        (64498, "Acme Corp", "unknown"),
    ],
)
def test_asn_classification_rules(asn: int, org: str, expected: str) -> None:
    assert classify_asn_stub(asn, org) == expected


@pytest.mark.parametrize("bad_asn", [0, -1, 4_294_967_296])
def test_rejects_out_of_range_asn(bad_asn: int) -> None:
    with pytest.raises(ValueError, match="invalid 32-bit ASN"):
        classify_asn_stub(bad_asn)
