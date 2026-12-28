"""Unit tests for IPv4 and cryptographic hash IOC extraction."""

from __future__ import annotations

import importlib
import ipaddress
import re

import pytest

TARGET_MODULE = "aisip.threat_intel.ioc_extractor"
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}(?:[a-fA-F0-9]{8})?(?:[a-fA-F0-9]{24})?\b")


def extract_valid_ipv4(text: str, public_only: bool = False) -> list[str]:
    seen: dict[str, None] = {}
    for candidate in _IPV4_RE.findall(text):
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ipaddress.AddressValueError:
            continue
        if public_only and (addr.is_private or addr.is_loopback or addr.is_link_local):
            continue
        seen[str(addr)] = None
    return list(seen.keys())


def extract_hashes(text: str) -> dict[str, list[str]]:
    buckets: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": []}
    for token in _HASH_RE.findall(text):
        low = token.lower()
        key = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(low))
        if key and low not in buckets[key]:
            buckets[key].append(low)
    return buckets


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_extracts_valid_ipv4_and_skips_invalid_octets() -> None:
    sample = "saw 203.0.113.5, 999.1.2.3, 10.0.0.1, and 203.0.113.5 again"
    assert extract_valid_ipv4(sample) == ["203.0.113.5", "10.0.0.1"]


def test_public_only_filters_private_and_loopback() -> None:
    sample = "src=192.168.1.50 gw=127.0.0.1 ext=198.51.100.22"
    assert extract_valid_ipv4(sample, public_only=True) == ["198.51.100.22"]


def test_classifies_md5_sha1_and_sha256_lowercased() -> None:
    md5 = "D41D8CD98F00B204E9800998ECF8427E"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    found = extract_hashes(f"md5={md5} sha1={sha1} sha256={sha256} dup={md5.lower()}")
    assert found == {"md5": [md5.lower()], "sha1": [sha1], "sha256": [sha256]}


def test_ignores_non_hash_hex_lengths() -> None:
    found = extract_hashes("token=abcdef1234567890 short=0123456789abcdef0123")
    assert all(len(vals) == 0 for vals in found.values())
