"""Edge-case unit tests for dangling and malformed STIX relationship references."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.threat_intel.stix_codec"


def audit_stix_references(objects: list[dict[str, Any]]) -> dict[str, list[str]]:
    known_ids = {str(obj["id"]) for obj in objects if isinstance(obj.get("id"), str)}
    dangling: list[str] = []
    malformed: list[str] = []
    for obj in objects:
        if obj.get("type") != "relationship":
            continue
        for field in ("source_ref", "target_ref"):
            ref = obj.get(field)
            if not isinstance(ref, str) or "--" not in ref:
                malformed.append(f"{obj.get('id')}:{field}")
            elif ref not in known_ids:
                dangling.append(f"{obj.get('id')}:{field}->{ref}")
    return {"malformed": sorted(malformed), "dangling": sorted(dangling)}


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_flags_dangling_and_malformed_relationship_refs() -> None:
    objects = [
        {"type": "indicator", "id": "indicator--1"},
        {
            "type": "relationship",
            "id": "relationship--1",
            "source_ref": "indicator--1",
            "target_ref": "malware--missing",
        },
        {
            "type": "relationship",
            "id": "relationship--2",
            "source_ref": "bad-ref",
            "target_ref": None,
        },
    ]
    report = audit_stix_references(objects)
    assert report["dangling"] == ["relationship--1:target_ref->malware--missing"]
    assert report["malformed"] == ["relationship--2:source_ref", "relationship--2:target_ref"]


def test_valid_closed_bundle_reports_no_issues() -> None:
    objects = [
        {"type": "indicator", "id": "indicator--1"},
        {"type": "malware", "id": "malware--1"},
        {
            "type": "relationship",
            "id": "relationship--1",
            "source_ref": "indicator--1",
            "target_ref": "malware--1",
        },
    ]
    assert audit_stix_references(objects) == {"malformed": [], "dangling": []}
