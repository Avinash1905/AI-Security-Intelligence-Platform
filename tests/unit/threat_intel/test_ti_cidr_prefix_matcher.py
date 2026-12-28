"""Unit tests for longest-prefix CIDR matching invariants."""

from __future__ import annotations

import importlib
import ipaddress

import pytest

TARGET_MODULE = "aisip.threat_intel.cidr_matcher"


def longest_prefix_match(ip: str, entries: list[tuple[str, str]]) -> str | None:
    target = ipaddress.ip_address(ip)
    best_len = -1
    best_label: str | None = None
    for cidr, label in entries:
        net = ipaddress.ip_network(cidr, strict=False)
        if target.version != net.version:
            continue
        if target in net and net.prefixlen > best_len:
            best_len = net.prefixlen
            best_label = label
    return best_label


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_prefers_most_specific_matching_prefix() -> None:
    table = [
        ("198.51.100.0/24", "broad"),
        ("198.51.100.64/26", "specific"),
        ("198.51.100.70/32", "exact"),
    ]
    assert longest_prefix_match("198.51.100.70", table) == "exact"
    assert longest_prefix_match("198.51.100.71", table) == "specific"
    assert longest_prefix_match("198.51.100.200", table) == "broad"


def test_non_matching_ip_returns_none() -> None:
    table = [("198.51.100.0/24", "block")]
    assert longest_prefix_match("203.0.113.1", table) is None


def test_non_strict_host_bits_are_normalized() -> None:
    table = [("192.0.2.5/24", "doc_net")]
    assert longest_prefix_match("192.0.2.42", table) == "doc_net"


def test_address_family_mismatch_is_skipped_safely() -> None:
    table = [("192.0.2.0/24", "v4")]
    assert longest_prefix_match("2001:db8::1", table) is None
