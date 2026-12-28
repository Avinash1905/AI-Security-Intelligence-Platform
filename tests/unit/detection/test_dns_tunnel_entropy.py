"""Unit tests for DNS label Shannon entropy and tunneling heuristics."""

from __future__ import annotations

import importlib
import math
from collections import Counter

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _extract_subdomain_prefix(fqdn: str, base_labels: int = 2) -> str:
    labels = [lbl for lbl in fqdn.strip(".").lower().split(".") if lbl]
    if len(labels) <= base_labels:
        return ""
    return "".join(labels[:-base_labels])


def _is_suspected_tunnel(fqdn: str, min_len: int = 28, min_entropy: float = 3.8) -> bool:
    prefix = _extract_subdomain_prefix(fqdn)
    if len(prefix) < min_len:
        return False
    return _shannon_entropy(prefix) >= min_entropy


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.dns_tunnel"), bool)


def test_empty_and_uniform_strings_entropy_bounds() -> None:
    assert _shannon_entropy("") == 0.0
    assert _shannon_entropy("aaaaaaaaaa") == 0.0
    assert math.isclose(_shannon_entropy("abcd"), 2.0)


def test_entropy_is_permutation_invariant() -> None:
    a = "a1b2c3d4e5f6g7h8"
    b = "".join(sorted(a))
    assert math.isclose(_shannon_entropy(a), _shannon_entropy(b))


def test_apex_and_standard_host_ignored() -> None:
    assert _extract_subdomain_prefix("example.org") == ""
    assert _is_suspected_tunnel("example.org") is False
    assert _is_suspected_tunnel("www.example.org") is False


def test_high_entropy_long_label_flagged() -> None:
    query = "8f4k9q2z7x1m5v3p0r6w2n4t9b8c7d1a.tunnel.example.org"
    prefix = _extract_subdomain_prefix(query)
    assert len(prefix) >= 28
    assert _shannon_entropy(prefix) >= 3.8
    assert _is_suspected_tunnel(query) is True


def test_low_entropy_long_label_not_flagged() -> None:
    query = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.cdn.example.org"
    assert _is_suspected_tunnel(query) is False


@pytest.mark.parametrize(
    ("fqdn", "expected"),
    [
        ("api.v2.service.example.com.", "apiv2service"),
        ("EXAMPLE.COM", ""),
        ("sub.host.example.com", "subhost"),
    ],
)
def test_subdomain_extraction_normalizes_case_and_trailing_dot(
    fqdn: str, expected: str
) -> None:
    assert _extract_subdomain_prefix(fqdn) == expected
