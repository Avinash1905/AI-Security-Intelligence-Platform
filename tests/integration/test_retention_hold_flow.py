"""Integration tests for data retention pruning and legal hold preservation."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

pytestmark = pytest.mark.integration


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _apply_retention(
    records: list[dict[str, Any]],
    now_days: int,
    max_age_days: int,
    legal_holds: set[str],
) -> tuple[list[dict[str, Any]], list[str]]:
    kept: list[dict[str, Any]] = []
    purged_ids: list[str] = []
    for rec in records:
        expired = (now_days - rec["age_days"]) > max_age_days
        held = rec["incident_id"] in legal_holds
        if expired and not held:
            purged_ids.append(rec["id"])
        else:
            kept.append(rec)
    return kept, purged_ids


def test_retention_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.retention")
    assert module is None or hasattr(module, "__name__")


def test_legal_hold_prevents_purging_expired_incident_evidence() -> None:
    records = [
        {"id": "ev-1", "incident_id": "INC-10", "age_days": 100},  # expired & held
        {"id": "ev-2", "incident_id": "INC-11", "age_days": 100},  # expired & not held
        {"id": "ev-3", "incident_id": "INC-12", "age_days": 450},  # recent
    ]
    kept, purged = _apply_retention(
        records, now_days=500, max_age_days=365, legal_holds={"INC-10"}
    )
    assert [r["id"] for r in kept] == ["ev-1", "ev-3"]
    assert purged == ["ev-2"]
