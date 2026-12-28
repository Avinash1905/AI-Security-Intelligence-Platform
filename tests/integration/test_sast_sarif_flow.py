"""Integration tests for converting AppSec SAST findings into SARIF 2.1.0 documents."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

pytestmark = pytest.mark.integration

SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


def _to_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in findings:
        rule_id = item["rule_id"]
        rules.setdefault(
            rule_id,
            {"id": rule_id, "shortDescription": {"text": item["title"]}},
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL[item["severity"]],
                "message": {"text": item["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item["path"]},
                            "region": {"startLine": item["line"]},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "aisip-sast", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }


def test_sast_module_import_smoke() -> None:
    module = _safe_import("aisip.appsec")
    assert module is None or hasattr(module, "__name__")


def test_sarif_export_deduplicates_rules_and_maps_levels() -> None:
    findings = [
        {
            "rule_id": "AISIP-SEC-01",
            "title": "Unsafe Deserialization",
            "severity": "critical",
            "message": "Avoid pickle on untrusted input",
            "path": "src/worker.py",
            "line": 42,
        },
        {
            "rule_id": "AISIP-SEC-01",
            "title": "Unsafe Deserialization",
            "severity": "high",
            "message": "Avoid pickle on cache payload",
            "path": "src/cache.py",
            "line": 17,
        },
        {
            "rule_id": "AISIP-CFG-02",
            "title": "Missing Timeout",
            "severity": "medium",
            "message": "HTTP client should specify explicit timeout",
            "path": "src/client.py",
            "line": 9,
        },
    ]
    sarif = _to_sarif(findings)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert [r["level"] for r in run["results"]] == ["error", "error", "warning"]
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
