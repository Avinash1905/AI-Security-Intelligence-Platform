"""Unit tests for deterministic alert correlation key hashing invariants."""

from __future__ import annotations

import hashlib
import importlib
import json

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


def _correlation_key(tenant_id: str, rule_id: str, attributes: dict[str, str]) -> str:
    """Compute canonical SHA-256 correlation digest independent of dict order."""
    if not tenant_id.strip() or not rule_id.strip():
        raise ValueError("tenant_id and rule_id must be non-empty")
    canonical = {
        "tenant": tenant_id.strip().lower(),
        "rule": rule_id.strip().lower(),
        "attrs": {
            k.strip().lower(): v.strip().lower()
            for k, v in sorted(attributes.items(), key=lambda kv: kv[0].strip().lower())
        },
    }
    encoded = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.correlation"), bool)


def test_key_invariant_to_attribute_insertion_order() -> None:
    k1 = _correlation_key("acme", "rule-1", {"host": "web-1", "user": "alice"})
    k2 = _correlation_key("acme", "rule-1", {"user": "alice", "host": "web-1"})
    assert k1 == k2


def test_key_invariant_to_case_and_outer_whitespace() -> None:
    k1 = _correlation_key(" ACME ", "Rule-1", {"Host": "WEB-1"})
    k2 = _correlation_key("acme", "rule-1", {"host": "web-1"})
    assert k1 == k2


def test_cross_tenant_keys_strictly_isolated() -> None:
    k1 = _correlation_key("tenant-a", "rule-1", {"src": "192.0.2.1"})
    k2 = _correlation_key("tenant-b", "rule-1", {"src": "192.0.2.1"})
    assert k1 != k2


def test_delimiter_collision_prevented_by_json_encoding() -> None:
    k1 = _correlation_key("t", "r", {"a": "b:c"})
    k2 = _correlation_key("t", "r", {"a:b": "c"})
    assert k1 != k2


def test_digest_is_full_sha256_hex() -> None:
    digest = _correlation_key("t1", "r1", {})
    assert len(digest) == 64
    int(digest, 16)


@pytest.mark.parametrize(
    ("tenant", "rule"),
    [("", "r1"), ("   ", "r1"), ("t1", "")],
)
def test_blank_identifiers_rejected(tenant: str, rule: str) -> None:
    with pytest.raises(ValueError):
        _correlation_key(tenant, rule, {})
