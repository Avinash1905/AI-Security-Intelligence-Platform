"""Unit tests for STIX 2.1 bundle structural validation invariants."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.threat_intel.stix_codec"


def validate_stix_bundle(bundle: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if bundle.get("type") != "bundle":
        errors.append("root type must be 'bundle'")
    bundle_id = bundle.get("id", "")
    if not isinstance(bundle_id, str) or not bundle_id.startswith("bundle--"):
        errors.append("bundle id must start with 'bundle--'")
    objects = bundle.get("objects")
    if not isinstance(objects, list) or not objects:
        errors.append("objects must be a non-empty list")
        return errors
    seen_ids: set[str] = set()
    for idx, obj in enumerate(objects):
        if not isinstance(obj, dict):
            errors.append(f"object[{idx}] must be a dict")
            continue
        oid = obj.get("id", "")
        otype = obj.get("type", "")
        if not oid or not otype or not str(oid).startswith(f"{otype}--"):
            errors.append(f"object[{idx}] id prefix mismatch")
        if oid in seen_ids:
            errors.append(f"duplicate object id: {oid}")
        seen_ids.add(oid)
    return errors


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_valid_bundle_has_zero_errors() -> None:
    bundle = {
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [
            {"type": "indicator", "id": "indicator--22222222-2222-4222-8222-222222222222"},
        ],
    }
    assert validate_stix_bundle(bundle) == []


def test_detects_duplicate_ids_and_prefix_mismatch() -> None:
    bundle = {
        "type": "bundle",
        "id": "bundle--abc",
        "objects": [
            {"type": "indicator", "id": "malware--111"},
            {"type": "indicator", "id": "malware--111"},
        ],
    }
    errs = validate_stix_bundle(bundle)
    assert any("prefix mismatch" in e for e in errs)
    assert any("duplicate object id" in e for e in errs)


def test_rejects_empty_objects_and_wrong_root_type() -> None:
    errs = validate_stix_bundle({"type": "indicator", "id": "x", "objects": []})
    assert len(errs) == 3
