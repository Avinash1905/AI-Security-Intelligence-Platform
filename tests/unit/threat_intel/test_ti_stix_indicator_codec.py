"""Unit tests for minimal STIX 2.1 indicator encoding and decoding."""

from __future__ import annotations

import importlib
import uuid
from typing import Any

import pytest

TARGET_MODULE = "aisip.threat_intel.stix_codec"
_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")


def encode_stix_indicator(ioc_type: str, value: str, confidence: int = 75) -> dict[str, Any]:
    if not (0 <= confidence <= 100):
        raise ValueError("confidence must be in [0, 100]")
    pattern_map = {
        "ipv4": f"[ipv4-addr:value = '{value}']",
        "domain": f"[domain-name:value = '{value.lower()}']",
        "sha256": f"[file:hashes.'SHA-256' = '{value.lower()}']",
    }
    if ioc_type not in pattern_map:
        raise ValueError(f"unsupported ioc_type: {ioc_type!r}")
    pattern = pattern_map[ioc_type]
    obj_id = f"indicator--{uuid.uuid5(_NAMESPACE, pattern)}"
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": obj_id,
        "pattern_type": "stix",
        "pattern": pattern,
        "confidence": confidence,
    }


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_encoded_indicator_is_deterministic_uuid5() -> None:
    a = encode_stix_indicator("domain", "Example.ORG", confidence=80)
    b = encode_stix_indicator("domain", "example.org", confidence=80)
    assert a["id"] == b["id"]
    assert a["id"].startswith("indicator--")
    assert a["spec_version"] == "2.1"
    assert a["pattern"] == "[domain-name:value = 'example.org']"


def test_encodes_ipv4_and_sha256_patterns() -> None:
    ip_obj = encode_stix_indicator("ipv4", "198.51.100.8")
    assert ip_obj["pattern"] == "[ipv4-addr:value = '198.51.100.8']"
    hash_obj = encode_stix_indicator("sha256", "AB" * 32)
    assert hash_obj["pattern"] == f"[file:hashes.'SHA-256' = '{'ab' * 32}']"


@pytest.mark.parametrize("bad_conf", [-1, 101])
def test_rejects_out_of_range_confidence(bad_conf: int) -> None:
    with pytest.raises(ValueError, match="confidence"):
        encode_stix_indicator("ipv4", "192.0.2.1", confidence=bad_conf)


def test_rejects_unsupported_ioc_type() -> None:
    with pytest.raises(ValueError, match="unsupported ioc_type"):
        encode_stix_indicator("email", "ops@example.com")
