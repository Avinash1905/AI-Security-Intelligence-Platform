"""SARIF 2.1.0 report exporter for AppSec findings and scan results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Sequence

from aisip.appsec.base import Finding, ScanResult, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEVERITY_TO_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def severity_to_sarif_level(severity: Severity) -> str:
    """Map internal Severity values to SARIF result levels."""
    return _SEVERITY_TO_SARIF_LEVEL.get(severity, "warning")


def _normalize_uri(file_path: str) -> str:
    return file_path.replace("\\", "/").lstrip("./")


def _build_rule_descriptor(finding: Finding) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": finding.rule_id,
        "name": finding.title.replace(" ", ""),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description},
        "defaultConfiguration": {"level": severity_to_sarif_level(finding.severity)},
        "properties": {
            "category": finding.category.value,
            "tags": list(finding.tags),
            "security-severity": _SEVERITY_TO_SCORE.get(finding.severity, "5.0"),
        },
    }
    if finding.remediation:
        rule["help"] = {"text": finding.remediation}
    return rule


def _build_result_object(finding: Finding, rule_index: int) -> dict[str, Any]:
    region: dict[str, Any] = {
        "startLine": max(1, finding.location.start_line),
    }
    if finding.location.end_line and finding.location.end_line >= region["startLine"]:
        region["endLine"] = finding.location.end_line
    if finding.location.start_column is not None and finding.location.start_column >= 0:
        region["startColumn"] = finding.location.start_column + 1
    if finding.location.end_column is not None and finding.location.end_column >= 0:
        region["endColumn"] = finding.location.end_column + 1
    if finding.location.snippet:
        region["snippet"] = {"text": finding.location.snippet}

    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": severity_to_sarif_level(finding.severity),
        "message": {"text": f"{finding.title}: {finding.description}"},
        "partialFingerprints": {
            "aisip/v1": finding.fingerprint,
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _normalize_uri(finding.location.file_path)},
                    "region": region,
                }
            }
        ],
        "properties": {
            "scanner": finding.scanner,
            "confidence": finding.confidence.value,
            "severity": finding.severity.value,
            "category": finding.category.value,
        },
    }


def build_sarif_run(
    tool_name: str,
    findings: Iterable[Finding],
    tool_version: str = "1.0.0",
    information_uri: str = "https://example.invalid/aisip",
) -> dict[str, Any]:
    """Construct a single SARIF run entry for one scanner or combined set."""
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        if finding.rule_id not in rule_indices:
            rule_indices[finding.rule_id] = len(rules)
            rules.append(_build_rule_descriptor(finding))
        results.append(_build_result_object(finding, rule_indices[finding.rule_id]))

    return {
        "tool": {
            "driver": {
                "name": tool_name,
                "version": tool_version,
                "informationUri": information_uri,
                "rules": rules,
            }
        },
        "results": results,
    }


def export_scan_results_to_sarif(
    scan_results: Sequence[ScanResult],
    tool_version: str = "1.0.0",
) -> dict[str, Any]:
    """Convert one or more ScanResult objects into a complete SARIF 2.1.0 log."""
    runs = [
        build_sarif_run(result.scanner_name, result.findings, tool_version=tool_version)
        for result in scan_results
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": runs,
    }


def export_findings_to_sarif_json(
    findings: Iterable[Finding],
    tool_name: str = "aisip-appsec",
    tool_version: str = "1.0.0",
    indent: int = 2,
) -> str:
    """Serialize findings directly to formatted SARIF 2.1.0 JSON."""
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [build_sarif_run(tool_name, findings, tool_version=tool_version)],
    }
    return json.dumps(payload, indent=indent)


def write_sarif_report(
    output_path: Path | str,
    scan_results: Sequence[ScanResult],
    tool_version: str = "1.0.0",
) -> Path:
    """Write a SARIF report file to disk and return its Path."""
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    sarif_log = export_scan_results_to_sarif(scan_results, tool_version=tool_version)
    destination.write_text(json.dumps(sarif_log, indent=2), encoding="utf-8")
    return destination
