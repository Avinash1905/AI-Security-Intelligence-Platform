"""Configuration baseline and security drift detector."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from aisip.compliance.base import ComplianceSeverity


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class DriftType(str, Enum):
    """Kind of configuration change detected relative to a baseline."""

    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"


@dataclass(frozen=True)
class DriftItem:
    """Single detected drift event at a dotted configuration path."""

    path: str
    drift_type: DriftType
    baseline_value: Any
    current_value: Any
    severity: ComplianceSeverity
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "drift_type": self.drift_type.value,
            "baseline_value": self.baseline_value,
            "current_value": self.current_value,
            "severity": self.severity.value,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class SeverityRule:
    """Maps a glob path pattern to a drift severity and explanation."""

    pattern: str
    severity: ComplianceSeverity
    reason: str = ""


DEFAULT_SEVERITY_RULES: tuple[SeverityRule, ...] = (
    SeverityRule("*mfa*", ComplianceSeverity.CRITICAL, "Authentication assurance setting changed"),
    SeverityRule("*tls*", ComplianceSeverity.CRITICAL, "Transport encryption setting changed"),
    SeverityRule("*encrypt*", ComplianceSeverity.CRITICAL, "Encryption posture setting changed"),
    SeverityRule("*public*", ComplianceSeverity.CRITICAL, "Public exposure setting changed"),
    SeverityRule("*privileged*", ComplianceSeverity.HIGH, "Privilege boundary setting changed"),
    SeverityRule("*firewall*", ComplianceSeverity.HIGH, "Network firewall control changed"),
    SeverityRule("*ssh*", ComplianceSeverity.HIGH, "SSH daemon hardening setting changed"),
    SeverityRule("*audit*", ComplianceSeverity.HIGH, "Audit logging setting changed"),
    SeverityRule("*password*", ComplianceSeverity.HIGH, "Password policy setting changed"),
    SeverityRule("*retention*", ComplianceSeverity.MEDIUM, "Retention policy setting changed"),
)


@dataclass(frozen=True)
class DriftReport:
    """Summary of all configuration drift items comparing baseline to current state."""

    target: str
    baseline_label: str
    current_label: str
    items: tuple[DriftItem, ...]
    generated_at: str = field(default_factory=_utc_now)

    @property
    def has_drift(self) -> bool:
        return len(self.items) > 0

    @property
    def has_critical(self) -> bool:
        return any(item.severity == ComplianceSeverity.CRITICAL for item in self.items)

    def severity_counts(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in ComplianceSeverity}
        for item in self.items:
            counts[item.severity.value] += 1
        return counts

    def risk_score(self) -> float:
        """Compute a 0-100 risk score weighted by finding severities."""
        weights = {
            ComplianceSeverity.CRITICAL: 30.0,
            ComplianceSeverity.HIGH: 15.0,
            ComplianceSeverity.MEDIUM: 7.0,
            ComplianceSeverity.LOW: 2.0,
        }
        total = sum(weights[item.severity] for item in self.items)
        return min(100.0, round(total, 2))

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "baseline_label": self.baseline_label,
            "current_label": self.current_label,
            "generated_at": self.generated_at,
            "has_drift": self.has_drift,
            "drift_count": len(self.items),
            "risk_score": self.risk_score(),
            "severity_counts": self.severity_counts(),
            "items": [item.to_dict() for item in self.items],
        }


def _flatten_mapping(data: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten nested dicts and lists into dotted keys for deterministic diffing."""
    flat: dict[str, Any] = {}
    if isinstance(data, dict):
        if not data and prefix:
            flat[prefix] = {}
            return flat
        for key in sorted(data.keys(), key=str):
            path = f"{prefix}.{key}" if prefix else str(key)
            flat.update(_flatten_mapping(data[key], path))
    elif isinstance(data, (list, tuple)):
        if all(not isinstance(elem, (dict, list, tuple)) for elem in data):
            flat[prefix] = list(data)
        else:
            for idx, elem in enumerate(data):
                flat.update(_flatten_mapping(elem, f"{prefix}[{idx}]"))
    else:
        flat[prefix] = data
    return flat


class ConfigDriftDetector:
    """Compares configuration snapshots against approved security baselines."""

    def __init__(
        self,
        *,
        severity_rules: tuple[SeverityRule, ...] | list[SeverityRule] = DEFAULT_SEVERITY_RULES,
        ignore_patterns: tuple[str, ...] | list[str] = (
            "*.updated_at",
            "*.timestamp",
            "*.last_seen",
            "updated_at",
            "timestamp",
        ),
        default_severity: ComplianceSeverity = ComplianceSeverity.LOW,
    ) -> None:
        self.severity_rules = tuple(severity_rules)
        self.ignore_patterns = tuple(ignore_patterns)
        self.default_severity = default_severity

    def _is_ignored(self, path: str) -> bool:
        lower = path.lower()
        return any(fnmatch.fnmatch(lower, pat.lower()) for pat in self.ignore_patterns)

    def _classify(self, path: str) -> tuple[ComplianceSeverity, str]:
        lower = path.lower()
        for rule in self.severity_rules:
            if fnmatch.fnmatch(lower, rule.pattern.lower()):
                return rule.severity, rule.reason
        return self.default_severity, "Configuration value differs from approved baseline"

    def compare(
        self,
        baseline: dict[str, Any],
        current: dict[str, Any],
        *,
        target: str = "default",
        baseline_label: str = "baseline",
        current_label: str = "current",
    ) -> DriftReport:
        """Diff ``current`` against ``baseline`` and emit a ``DriftReport``."""
        base_flat = _flatten_mapping(baseline)
        curr_flat = _flatten_mapping(current)
        all_paths = sorted(set(base_flat) | set(curr_flat))

        findings: list[DriftItem] = []
        for path in all_paths:
            if self._is_ignored(path):
                continue
            in_base = path in base_flat
            in_curr = path in curr_flat
            if in_base and not in_curr:
                sev, reason = self._classify(path)
                findings.append(
                    DriftItem(
                        path=path,
                        drift_type=DriftType.REMOVED,
                        baseline_value=base_flat[path],
                        current_value=None,
                        severity=sev,
                        reason=reason or "Baseline key removed",
                    )
                )
            elif in_curr and not in_base:
                sev, reason = self._classify(path)
                findings.append(
                    DriftItem(
                        path=path,
                        drift_type=DriftType.ADDED,
                        baseline_value=None,
                        current_value=curr_flat[path],
                        severity=sev,
                        reason=reason or "Unexpected key added",
                    )
                )
            elif base_flat[path] != curr_flat[path]:
                sev, reason = self._classify(path)
                findings.append(
                    DriftItem(
                        path=path,
                        drift_type=DriftType.MODIFIED,
                        baseline_value=base_flat[path],
                        current_value=curr_flat[path],
                        severity=sev,
                        reason=reason,
                    )
                )

        rank = {
            ComplianceSeverity.CRITICAL: 0,
            ComplianceSeverity.HIGH: 1,
            ComplianceSeverity.MEDIUM: 2,
            ComplianceSeverity.LOW: 3,
        }
        findings.sort(key=lambda item: (rank[item.severity], item.path))
        return DriftReport(
            target=target,
            baseline_label=baseline_label,
            current_label=current_label,
            items=tuple(findings),
        )
