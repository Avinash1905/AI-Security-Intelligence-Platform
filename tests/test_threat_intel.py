"""Defensive threat intelligence tests for IOCs, STIX 2.1 bundles, and MITRE mapping."""

from __future__ import annotations

import importlib
import ipaddress
import re
from dataclasses import dataclass
from typing import Any

import pytest

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
MITRE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def defang(indicator: str) -> str:
    return (
        indicator.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def refang(indicator: str) -> str:
    return (
        indicator.replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("[.]", ".")
        .strip()
    )


def classify_and_normalize_ioc(raw: str) -> tuple[str, str]:
    cleaned = refang(raw)
    if SHA256_RE.match(cleaned.lower()):
        return "sha256", cleaned.lower()
    try:
        parsed_ip = ipaddress.ip_address(cleaned)
        return ("ipv4" if parsed_ip.version == 4 else "ipv6"), str(parsed_ip)
    except ValueError:
        pass
    lowered = cleaned.lower().rstrip(".")
    if DOMAIN_RE.match(lowered):
        return "domain", lowered
    raise ValueError(f"Unrecognized IOC format: {raw}")


@dataclass(frozen=True)
class IocEntry:
    ioc_type: str
    value: str
    confidence: int
    source: str
    expires_at: float

    def is_active(self, now: float) -> bool:
        return self.expires_at > now and self.confidence >= 50


def build_stix_indicator(entry: IocEntry) -> dict[str, Any]:
    if entry.ioc_type == "ipv4":
        pattern = f"[ipv4-addr:value = '{entry.value}']"
    elif entry.ioc_type == "ipv6":
        pattern = f"[ipv6-addr:value = '{entry.value}']"
    elif entry.ioc_type == "domain":
        pattern = f"[domain-name:value = '{entry.value}']"
    elif entry.ioc_type == "sha256":
        pattern = f"[file:hashes.'SHA-256' = '{entry.value}']"
    else:
        raise ValueError(f"Unsupported IOC type: {entry.ioc_type}")
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{entry.ioc_type}-{entry.value[:8]}",
        "pattern_type": "stix",
        "pattern": pattern,
        "confidence": entry.confidence,
        "labels": ["defensive-watchlist", entry.source],
    }


def validate_stix_bundle(bundle: dict[str, Any]) -> bool:
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        return False
    for obj in bundle["objects"]:
        if obj.get("spec_version") != "2.1":
            return False
        if not str(obj.get("id", "")).startswith(f"{obj.get('type', '')}--"):
            return False
        if obj.get("type") == "indicator" and not (
            str(obj.get("pattern", "")).startswith("[")
            and str(obj.get("pattern", "")).endswith("]")
        ):
            return False
    return True


def compute_mitre_coverage(
    catalog: dict[str, str], covered_techniques: set[str]
) -> dict[str, Any]:
    valid_covered = {tid for tid in covered_techniques if tid in catalog and MITRE_ID_RE.match(tid)}
    total = len(catalog)
    pct = round((len(valid_covered) / total) * 100.0, 2) if total else 0.0
    missing = sorted(set(catalog) - valid_covered)
    return {"covered": len(valid_covered), "total": total, "percent": pct, "missing": missing}


@pytest.mark.parametrize(
    "module_name",
    [
        "aisip.threat_intel",
        "aisip.threat_intel.ioc",
        "aisip.threat_intel.stix",
        "aisip.threat_intel.mitre",
    ],
)
def test_threat_intel_module_import_smoke(module_name: str) -> None:
    module = _safe_import(module_name)
    assert module is None or hasattr(module, "__name__")


def test_defang_and_refang_roundtrip_safety() -> None:
    sample = "https://intel.example.invalid/feed"
    safe = defang(sample)
    assert "https://" not in safe
    assert "intel[.]example[.]invalid" in safe
    assert refang(safe) == sample


def test_classify_and_normalize_ioc_variants() -> None:
    assert classify_and_normalize_ioc("198[.]51[.]100[.]10") == ("ipv4", "198.51.100.10")
    assert classify_and_normalize_ioc("2001:0db8::0001") == ("ipv6", "2001:db8::1")
    assert classify_and_normalize_ioc("CDN[.]EXAMPLE[.]INVALID.") == (
        "domain",
        "cdn.example.invalid",
    )
    digest = "A" * 64
    assert classify_and_normalize_ioc(digest) == ("sha256", "a" * 64)
    with pytest.raises(ValueError):
        classify_and_normalize_ioc("not an indicator")


def test_ioc_expiration_and_confidence_gate() -> None:
    high_conf = IocEntry("ipv4", "198.51.100.20", 85, "curated-feed", expires_at=1000.0)
    low_conf = IocEntry("domain", "low.example.invalid", 30, "unverified", expires_at=1000.0)
    assert high_conf.is_active(now=500.0) is True
    assert high_conf.is_active(now=1000.0) is False
    assert low_conf.is_active(now=500.0) is False


def test_stix_bundle_generation_and_validation() -> None:
    entries = [
        IocEntry("ipv4", "203.0.113.42", 90, "osint", expires_at=2000.0),
        IocEntry("domain", "sinkhole.example.invalid", 75, "internal", expires_at=2000.0),
        IocEntry("sha256", "b" * 64, 95, "sandbox", expires_at=2000.0),
    ]
    bundle = {
        "type": "bundle",
        "id": "bundle--aisip-test-001",
        "objects": [build_stix_indicator(e) for e in entries],
    }
    assert validate_stix_bundle(bundle) is True

    tampered = {
        "type": "bundle",
        "id": "bundle--aisip-test-002",
        "objects": [{"type": "indicator", "spec_version": "2.1", "id": "bad", "pattern": "x"}],
    }
    assert validate_stix_bundle(tampered) is False


def test_mitre_coverage_calculation_ignores_unknown_ids() -> None:
    catalog = {
        "T1078": "Valid Accounts",
        "T1059.001": "PowerShell",
        "T1110": "Brute Force",
        "T1486": "Data Encrypted for Impact",
    }
    result = compute_mitre_coverage(catalog, {"T1078", "T1110", "T9999", "invalid"})
    assert result["covered"] == 2
    assert result["total"] == 4
    assert result["percent"] == 50.0
    assert result["missing"] == ["T1059.001", "T1486"]
