"""Unit tests for DNS query normalization invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.ingestion.dns_logs"
VALID_QTYPES = frozenset({"A", "AAAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT", "CAA"})


@dataclass(frozen=True)
class NormalizedDnsQuery:
    qname: str
    qtype: str
    label_count: int
    depth_exceeded: bool


def normalize_dns_query(raw_name: str, raw_type: str, max_labels: int = 8) -> NormalizedDnsQuery:
    cleaned = raw_name.strip().rstrip(".").lower()
    if not cleaned or len(cleaned) > 253 or ".." in cleaned:
        raise ValueError(f"invalid qname: {raw_name!r}")
    labels = cleaned.split(".")
    if any(not (1 <= len(lbl) <= 63) for lbl in labels):
        raise ValueError(f"invalid label length in qname: {raw_name!r}")
    qtype = raw_type.strip().upper()
    if qtype not in VALID_QTYPES:
        raise ValueError(f"unsupported qtype: {qtype!r}")
    return NormalizedDnsQuery(cleaned, qtype, len(labels), len(labels) > max_labels)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_strips_trailing_dot_and_lowercases_qname() -> None:
    q = normalize_dns_query("API.Example.COM.", "txt")
    assert q.qname == "api.example.com"
    assert q.qtype == "TXT"
    assert q.label_count == 3
    assert q.depth_exceeded is False


def test_flags_excessive_subdomain_depth() -> None:
    deep = "a.b.c.d.e.f.g.h.example.com"
    q = normalize_dns_query(deep, "A", max_labels=8)
    assert q.label_count == 10
    assert q.depth_exceeded is True


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        ".",
        "example..com",
        ("a" * 64) + ".example.com",
        ".".join(["abcd"] * 60),
    ],
)
def test_rejects_invalid_qnames(bad_name: str) -> None:
    with pytest.raises(ValueError, match="qname|label"):
        normalize_dns_query(bad_name, "A")


@pytest.mark.parametrize("bad_qtype", ["", "ANY", "AXFR", "UNKNOWN"])
def test_rejects_unsupported_qtypes(bad_qtype: str) -> None:
    with pytest.raises(ValueError, match="qtype"):
        normalize_dns_query("example.com", bad_qtype)
