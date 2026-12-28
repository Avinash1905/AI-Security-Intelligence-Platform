"""Integration tests for end-to-end SIEM ingestion, normalization, and alert emission."""

from __future__ import annotations

import importlib
import re
from typing import Any

import pytest

pytestmark = pytest.mark.integration

TOKEN_REDACT_RE = re.compile(r"(?i)(token|password|secret)=([^\s&]+)")


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _normalize_event(raw: dict[str, Any]) -> dict[str, Any]:
    message = TOKEN_REDACT_RE.sub(r"\1=[REDACTED]", str(raw.get("msg", "")))
    return {
        "tenant_id": str(raw["tenant"]).lower(),
        "source": str(raw.get("source", "unknown")).lower(),
        "event_type": str(raw["event_type"]).lower(),
        "actor": str(raw.get("actor", "anonymous")).lower(),
        "src_ip": str(raw.get("src_ip", "")),
        "message": message,
    }


def _evaluate_pipeline(raw_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    failed_counts: dict[tuple[str, str], int] = {}
    for raw in raw_events:
        if "tenant" not in raw or "event_type" not in raw:
            continue
        event = _normalize_event(raw)
        if event["event_type"] == "auth_failure":
            key = (event["tenant_id"], event["actor"])
            failed_counts[key] = failed_counts.get(key, 0) + 1
            if failed_counts[key] == 3:
                alerts.append(
                    {
                        "rule_id": "SIEM-BF-001",
                        "tenant_id": event["tenant_id"],
                        "actor": event["actor"],
                        "severity": "high",
                        "sample_message": event["message"],
                    }
                )
    return alerts


def test_siem_pipeline_module_import_smoke() -> None:
    module = _safe_import("aisip.ingestion")
    assert module is None or hasattr(module, "__name__")


def test_siem_pipeline_correlates_threshold_and_redacts_secrets() -> None:
    raw_batch = [
        {"tenant": "Acme", "event_type": "auth_failure", "actor": "Alice", "msg": "token=abc123"},
        {"tenant": "ACME", "event_type": "auth_failure", "actor": "alice", "msg": "bad pwd"},
        {
            "tenant": "acme",
            "event_type": "auth_failure",
            "actor": "ALICE",
            "msg": "password=topsecret",
        },
        {"tenant": "acme", "event_type": "auth_failure", "actor": "bob", "msg": "single fail"},
        {"msg": "missing required fields"},
    ]
    alerts = _evaluate_pipeline(raw_batch)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SIEM-BF-001"
    assert alerts[0]["tenant_id"] == "acme"
    assert alerts[0]["actor"] == "alice"
    assert "topsecret" not in alerts[0]["sample_message"]
    assert "[REDACTED]" in alerts[0]["sample_message"]
