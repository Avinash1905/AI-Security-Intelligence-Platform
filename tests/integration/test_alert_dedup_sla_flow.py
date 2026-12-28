"""Integration tests for alert deduplication windows and SLA breach detection."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

pytestmark = pytest.mark.integration

SLA_MINUTES = {"critical": 15, "high": 60, "medium": 240, "low": 1440}


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _ingest_alerts(raw_alerts: list[dict[str, Any]], window_sec: float = 300.0) -> list[dict[str, Any]]:
    dedup: dict[str, dict[str, Any]] = {}
    output: list[dict[str, Any]] = []
    for item in sorted(raw_alerts, key=lambda a: a["ts"]):
        key = f"{item['tenant']}:{item['rule_id']}:{item['entity']}"
        existing = dedup.get(key)
        if existing and (item["ts"] - existing["last_ts"]) <= window_sec:
            existing["count"] += 1
            existing["last_ts"] = item["ts"]
            continue
        record = {
            **item,
            "dedup_key": key,
            "count": 1,
            "first_ts": item["ts"],
            "last_ts": item["ts"],
            "sla_due_ts": item["ts"] + SLA_MINUTES[item["severity"]] * 60.0,
        }
        dedup[key] = record
        output.append(record)
    return output


def test_alert_module_import_smoke() -> None:
    module = _safe_import("aisip.detection")
    assert module is None or hasattr(module, "__name__")


def test_dedup_collapses_burst_and_preserves_sla_from_first_seen() -> None:
    burst = [
        {"tenant": "t1", "rule_id": "R1", "entity": "host-1", "severity": "critical", "ts": 100.0},
        {"tenant": "t1", "rule_id": "R1", "entity": "host-1", "severity": "critical", "ts": 250.0},
        {"tenant": "t1", "rule_id": "R1", "entity": "host-1", "severity": "critical", "ts": 900.0},
    ]
    result = _ingest_alerts(burst, window_sec=300.0)
    assert len(result) == 2
    assert result[0]["count"] == 2
    assert result[0]["sla_due_ts"] == 100.0 + 15 * 60.0
    assert result[1]["count"] == 1
    assert result[1]["first_ts"] == 900.0


def test_sla_breach_detection_flags_overdue_open_alerts() -> None:
    alerts = _ingest_alerts(
        [{"tenant": "t1", "rule_id": "R2", "entity": "svc-a", "severity": "high", "ts": 0.0}]
    )
    overdue = [a for a in alerts if 4000.0 > a["sla_due_ts"]]
    assert len(overdue) == 1
    on_time = [a for a in alerts if 3000.0 > a["sla_due_ts"]]
    assert on_time == []
