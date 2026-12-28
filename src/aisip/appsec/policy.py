"""Finding suppression, exception expiry, and remediation SLA policy engine."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Sequence

from aisip.appsec.base import Finding, Severity

DEFAULT_SLA_DAYS: dict[Severity, int] = {
    Severity.CRITICAL: 7,
    Severity.HIGH: 30,
    Severity.MEDIUM: 90,
    Severity.LOW: 180,
    Severity.INFO: 365,
}


@dataclass(frozen=True)
class SuppressionRule:
    """Time-bounded exception matching findings by fingerprint, rule, or path."""

    suppression_id: str
    reason: str
    owner: str
    rule_id: str | None = None
    fingerprint: str | None = None
    path_glob: str | None = None
    expires_at: datetime | None = None

    def is_expired(self, now: datetime) -> bool:
        if self.expires_at is None:
            return False
        ref = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
        exp = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=timezone.utc)
        return ref > exp

    def matches(self, finding: Finding, now: datetime) -> bool:
        if self.is_expired(now):
            return False
        if self.fingerprint and finding.fingerprint != self.fingerprint:
            return False
        if self.rule_id and finding.rule_id != self.rule_id:
            return False
        if self.path_glob and not fnmatch.fnmatch(finding.location.file_path, self.path_glob):
            return False
        return any((self.fingerprint, self.rule_id, self.path_glob))


@dataclass(frozen=True)
class SLAEvaluation:
    """Remediation deadline assessment for a single active finding."""

    finding: Finding
    detected_at: datetime
    due_at: datetime
    is_overdue: bool
    days_remaining: int

    def to_dict(self) -> dict[str, object]:
        return {
            "fingerprint": self.finding.fingerprint,
            "rule_id": self.finding.rule_id,
            "severity": self.finding.severity.value,
            "detected_at": self.detected_at.isoformat(),
            "due_at": self.due_at.isoformat(),
            "is_overdue": self.is_overdue,
            "days_remaining": self.days_remaining,
        }


@dataclass
class PolicyReport:
    """Aggregate result of evaluating findings against suppression and SLA policy."""

    active_findings: list[Finding] = field(default_factory=list)
    suppressed_findings: list[tuple[Finding, str]] = field(default_factory=list)
    expired_suppressions: list[str] = field(default_factory=list)
    sla_evaluations: list[SLAEvaluation] = field(default_factory=list)
    gate_failures: list[Finding] = field(default_factory=list)

    @property
    def gate_passed(self) -> bool:
        return not self.gate_failures

    @property
    def overdue_count(self) -> int:
        return sum(1 for item in self.sla_evaluations if item.is_overdue)

    def summary(self) -> dict[str, object]:
        return {
            "active_count": len(self.active_findings),
            "suppressed_count": len(self.suppressed_findings),
            "expired_suppressions": list(self.expired_suppressions),
            "overdue_count": self.overdue_count,
            "gate_passed": self.gate_passed,
            "gate_failure_count": len(self.gate_failures),
        }


class PolicyEngine:
    """Apply suppression rules, SLA deadlines, and fail-threshold gates."""

    def __init__(
        self,
        suppressions: Sequence[SuppressionRule] = (),
        sla_days: dict[Severity, int] | None = None,
        fail_on_severity: Severity = Severity.HIGH,
        require_suppression_owner: bool = True,
    ) -> None:
        self.suppressions = list(suppressions)
        self.sla_days = dict(sla_days or DEFAULT_SLA_DAYS)
        self.fail_on_severity = fail_on_severity
        self.require_suppression_owner = require_suppression_owner

    def _find_matching_suppression(self, finding: Finding, now: datetime) -> SuppressionRule | None:
        for rule in self.suppressions:
            if self.require_suppression_owner and not rule.owner.strip():
                continue
            if rule.matches(finding, now):
                return rule
        return None

    def evaluate(
        self,
        findings: Iterable[Finding],
        first_seen: dict[str, datetime] | None = None,
        now: datetime | None = None,
    ) -> PolicyReport:
        """Evaluate findings against active suppressions, SLAs, and gate rules."""
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        seen_map = first_seen or {}

        report = PolicyReport()
        for rule in self.suppressions:
            if rule.is_expired(current):
                report.expired_suppressions.append(rule.suppression_id)

        for finding in findings:
            matched_rule = self._find_matching_suppression(finding, current)
            if matched_rule is not None:
                report.suppressed_findings.append((finding, matched_rule.suppression_id))
                continue
            report.active_findings.append(finding)
            detected = seen_map.get(finding.fingerprint, current)
            if detected.tzinfo is None:
                detected = detected.replace(tzinfo=timezone.utc)
            window = self.sla_days.get(finding.severity, DEFAULT_SLA_DAYS[finding.severity])
            due = detected + timedelta(days=window)
            remaining = (due - current).days
            report.sla_evaluations.append(
                SLAEvaluation(
                    finding=finding,
                    detected_at=detected,
                    due_at=due,
                    is_overdue=current > due,
                    days_remaining=remaining,
                )
            )
            if finding.severity.meets_threshold(self.fail_on_severity):
                report.gate_failures.append(finding)

        return report
