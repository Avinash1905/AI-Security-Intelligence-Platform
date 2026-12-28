"""Core abstractions for compliance control definitions and framework registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ControlStatus(str, Enum):
    """Evaluation outcome for a compliance control check."""

    PASS = "pass"
    FAIL = "fail"
    PARTIAL = "partial"
    NOT_APPLICABLE = "not_applicable"
    MANUAL_REVIEW = "manual_review"


class ComplianceSeverity(str, Enum):
    """Impact severity assigned when a compliance control fails."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class ControlDefinition:
    """Metadata describing a single control in a security framework."""

    control_id: str
    framework: str
    domain: str
    title: str
    description: str
    severity: ComplianceSeverity = ComplianceSeverity.MEDIUM
    tags: frozenset[str] = field(default_factory=frozenset)
    remediation: str = ""
    cross_references: tuple[str, ...] = ()


@dataclass(frozen=True)
class AssessmentContext:
    """Environment signals and evidence references passed to control evaluators."""

    organization: str
    signals: dict[str, Any] = field(default_factory=dict)
    evidence_refs: dict[str, list[str]] = field(default_factory=dict)
    assessed_at: str = field(default_factory=_utc_now)

    def get_bool(self, key: str, default: bool = False) -> bool:
        value = self.signals.get(key, default)
        return bool(value)

    def get_number(self, key: str, default: float = 0.0) -> float:
        value = self.signals.get(key, default)
        try:
            return float(value)
        except (TypeError, ValueError):
            return default


@dataclass(frozen=True)
class ControlFinding:
    """Structured result emitted by evaluating a single compliance control."""

    control: ControlDefinition
    status: ControlStatus
    score: float  # 0.0 to 1.0
    message: str
    evidence: tuple[str, ...] = ()
    remediation: str = ""
    checked_at: str = field(default_factory=_utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control.control_id,
            "framework": self.control.framework,
            "domain": self.control.domain,
            "title": self.control.title,
            "severity": self.control.severity.value,
            "status": self.status.value,
            "score": round(self.score, 4),
            "message": self.message,
            "evidence": list(self.evidence),
            "remediation": self.remediation or self.control.remediation,
            "checked_at": self.checked_at,
        }


class ComplianceCheck(ABC):
    """Abstract control check evaluator bound to one ``ControlDefinition``."""

    definition: ControlDefinition

    @abstractmethod
    def evaluate(self, context: AssessmentContext) -> ControlFinding:
        """Evaluate this control against ``context`` and return a finding."""


@dataclass(frozen=True)
class FunctionControlCheck(ComplianceCheck):
    """Adapter turning a callable evaluator into a ``ComplianceCheck``."""

    definition: ControlDefinition
    evaluator: Callable[[ControlDefinition, AssessmentContext], ControlFinding]

    def evaluate(self, context: AssessmentContext) -> ControlFinding:
        return self.evaluator(self.definition, context)


@dataclass(frozen=True)
class FrameworkReport:
    """Aggregated evaluation report for a registered compliance framework."""

    framework: str
    organization: str
    findings: tuple[ControlFinding, ...]
    generated_at: str = field(default_factory=_utc_now)

    @property
    def applicable_findings(self) -> list[ControlFinding]:
        return [
            finding
            for finding in self.findings
            if finding.status != ControlStatus.NOT_APPLICABLE
        ]

    @property
    def score_percentage(self) -> float:
        applicable = self.applicable_findings
        if not applicable:
            return 100.0
        return (sum(f.score for f in applicable) / len(applicable)) * 100.0

    def status_counts(self) -> dict[str, int]:
        counts = {status.value: 0 for status in ControlStatus}
        for finding in self.findings:
            counts[finding.status.value] += 1
        return counts

    def failing_findings(self) -> list[ControlFinding]:
        return [f for f in self.findings if f.status == ControlStatus.FAIL]

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework,
            "organization": self.organization,
            "generated_at": self.generated_at,
            "score_percentage": round(self.score_percentage, 2),
            "status_counts": self.status_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


class FrameworkRegistry:
    """Central registry of compliance frameworks and executable control checks."""

    def __init__(self) -> None:
        self._checks: dict[str, dict[str, ComplianceCheck]] = {}

    def register_check(self, check: ComplianceCheck) -> None:
        framework = check.definition.framework
        control_id = check.definition.control_id
        self._checks.setdefault(framework, {})[control_id] = check

    def register_function(
        self,
        definition: ControlDefinition,
        evaluator: Callable[[ControlDefinition, AssessmentContext], ControlFinding],
    ) -> None:
        self.register_check(FunctionControlCheck(definition=definition, evaluator=evaluator))

    def frameworks(self) -> list[str]:
        return sorted(self._checks.keys())

    def controls(
        self, framework: str, *, tag: str | None = None, domain: str | None = None
    ) -> list[ControlDefinition]:
        checks = self._checks.get(framework, {})
        items = [check.definition for check in checks.values()]
        if tag is not None:
            items = [item for item in items if tag in item.tags]
        if domain is not None:
            items = [item for item in items if item.domain == domain]
        return sorted(items, key=lambda item: item.control_id)

    def evaluate_framework(
        self,
        framework: str,
        context: AssessmentContext,
        *,
        tags: set[str] | None = None,
    ) -> FrameworkReport:
        """Run all matching checks for ``framework`` and return a scored report."""
        if framework not in self._checks:
            raise KeyError(f"Unknown compliance framework: {framework}")
        findings: list[ControlFinding] = []
        for control_id in sorted(self._checks[framework]):
            check = self._checks[framework][control_id]
            if tags and not tags.intersection(check.definition.tags):
                continue
            findings.append(check.evaluate(context))
        return FrameworkReport(
            framework=framework,
            organization=context.organization,
            findings=tuple(findings),
        )
