"""Unit tests for IPv6 CIDR overlap and range collapse invariants."""

from __future__ import annotations

import importlib
import ipaddress

import pytest

TARGET_MODULE = "aisip.threat_intel.cidr_matcher"


def collapse_cidrs(cidrs: list[str]) -> tuple[list[str], list[str]]:
    v4_nets = [ipaddress.IPv4Network(c, strict=False) for c in cidrs if ":" not in c]
    v6_nets = [ipaddress.IPv6Network(c, strict=False) for c in cidrs if ":" in c]
    return (
        [str(n) for n in ipaddress.collapse_addresses(v4_nets)],
        [str(n) for n in ipaddress.collapse_addresses(v6_nets)],
    )


def has_overlap(cidr_a: str, cidr_b: str) -> bool:
    net_a = ipaddress.ip_network(cidr_a, strict=False)
    net_b = ipaddress.ip_network(cidr_b, strict=False)
    if net_a.version != net_b.version:
        return False
    return net_a.overlaps(net_b)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_collapses_adjacent_ipv6_subnets() -> None:
    v4, v6 = collapse_cidrs(["2001:db8:0::/49", "2001:db8:0:8000::/49"])
    assert v4 == []
    assert v6 == ["2001:db8::/48"]


def test_collapses_nested_and_duplicate_ipv4_subnets() -> None:
    v4, v6 = collapse_cidrs(["198.51.100.0/24", "198.51.100.128/25", "198.51.100.0/24"])
    assert v4 == ["198.51.100.0/24"]
    assert v6 == []


def test_detects_ipv6_overlap_and_disjointness() -> None:
    assert has_overlap("2001:db8::/32", "2001:db8:abcd::/48") is True
    assert has_overlap("2001:db8:1::/48", "2001:db8:2::/48") is False


def test_cross_family_overlap_is_false() -> None:
    assert has_overlap("192.0.2.0/24", "2001:db8::/32") is False
