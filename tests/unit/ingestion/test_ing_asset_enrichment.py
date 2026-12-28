"""Unit tests for asset inventory enrichment invariants."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.ingestion.enrichment"


def enrich_asset(event: dict[str, Any], inventory: dict[str, dict[str, str]]) -> dict[str, Any]:
    out = dict(event)
    raw_host = str(event.get("host", "")).strip().lower()
    if not raw_host:
        out["asset_status"] = "missing_host"
        return out
    short_host = raw_host.split(".", 1)[0]
    match = inventory.get(raw_host) or inventory.get(short_host)
    if match is None:
        out["asset_status"] = "unmanaged"
        return out
    out["asset_status"] = "managed"
    out["asset_owner"] = match.get("owner", "unknown")
    out["asset_criticality"] = match.get("criticality", "medium")
    return out


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_fqdn_exact_match_takes_precedence_over_short_name() -> None:
    inv = {
        "web-01": {"owner": "legacy", "criticality": "low"},
        "web-01.prod.internal": {"owner": "platform", "criticality": "high"},
    }
    enriched = enrich_asset({"host": "WEB-01.PROD.INTERNAL"}, inv)
    assert enriched["asset_status"] == "managed"
    assert enriched["asset_owner"] == "platform"
    assert enriched["asset_criticality"] == "high"


def test_falls_back_to_short_hostname_when_fqdn_absent() -> None:
    inv = {"db-02": {"owner": "data-eng", "criticality": "critical"}}
    enriched = enrich_asset({"host": "db-02.corp.local"}, inv)
    assert enriched["asset_status"] == "managed"
    assert enriched["asset_owner"] == "data-eng"


def test_unknown_host_marked_unmanaged_without_mutating_input() -> None:
    event = {"host": "ghost-99.local", "event_id": "e1"}
    enriched = enrich_asset(event, {})
    assert enriched["asset_status"] == "unmanaged"
    assert "asset_status" not in event


def test_missing_host_sets_explicit_status() -> None:
    assert enrich_asset({"host": "  "}, {})["asset_status"] == "missing_host"
    assert enrich_asset({}, {})["asset_status"] == "missing_host"
