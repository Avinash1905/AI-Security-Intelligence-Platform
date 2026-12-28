"""NIST Cybersecurity Framework (CSF) 2.0 posture scorer and checks."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from aisip.compliance.base import (
    AssessmentContext,
    ComplianceCheck,
    ComplianceSeverity,
    ControlDefinition,
    ControlFinding,
    ControlStatus,
    FrameworkRegistry,
    FrameworkReport,
)

FRAMEWORK_NIST_CSF = "NIST_CSF_2_0"


class CSFFunction(str, Enum):
    """The six core functions of NIST CSF 2.0."""

    GOVERN = "GV"
    IDENTIFY = "ID"
    PROTECT = "PR"
    DETECT = "DE"
    RESPOND = "RS"
    RECOVER = "RC"


FUNCTION_NAMES: dict[CSFFunction, str] = {
    CSFFunction.GOVERN: "Govern",
    CSFFunction.IDENTIFY: "Identify",
    CSFFunction.PROTECT: "Protect",
    CSFFunction.DETECT: "Detect",
    CSFFunction.RESPOND: "Respond",
    CSFFunction.RECOVER: "Recover",
}

DEFAULT_FUNCTION_WEIGHTS: dict[CSFFunction, float] = {
    CSFFunction.GOVERN: 1.0,
    CSFFunction.IDENTIFY: 1.0,
    CSFFunction.PROTECT: 1.5,
    CSFFunction.DETECT: 1.25,
    CSFFunction.RESPOND: 1.0,
    CSFFunction.RECOVER: 1.0,
}


def tier_from_score(score_pct: float) -> str:
    """Map a 0-100 posture score to a NIST CSF Implementation Tier label."""
    if score_pct >= 85.0:
        return "Tier 4 - Adaptive"
    if score_pct >= 70.0:
        return "Tier 3 - Repeatable"
    if score_pct >= 45.0:
        return "Tier 2 - Risk Informed"
    return "Tier 1 - Partial"


@dataclass(frozen=True)
class _CSFControlSpec:
    control_id: str
    function: CSFFunction
    title: str
    signal_key: str
    severity: ComplianceSeverity
    remediation: str
    target_numeric: float | None = None


_CSF_SPECS: tuple[_CSFControlSpec, ...] = (
    _CSFControlSpec(
        control_id="GV.OV-02",
        function=CSFFunction.GOVERN,
        title="Cybersecurity risk strategy review",
        signal_key="risk_strategy_reviewed",
        severity=ComplianceSeverity.MEDIUM,
        remediation="Conduct semi-annual leadership review of cybersecurity risk posture.",
    ),
    _CSFControlSpec(
        control_id="GV.SC-02",
        function=CSFFunction.GOVERN,
        title="Supply chain security roles defined",
        signal_key="vendor_risk_program_active",
        severity=ComplianceSeverity.MEDIUM,
        remediation="Establish vendor security assessments and SLA obligations.",
    ),
    _CSFControlSpec(
        control_id="ID.AM-01",
        function=CSFFunction.IDENTIFY,
        title="Hardware and cloud asset inventory",
        signal_key="asset_inventory_coverage_pct",
        severity=ComplianceSeverity.HIGH,
        target_numeric=95.0,
        remediation="Automate asset discovery across endpoints, containers, and cloud accounts.",
    ),
    _CSFControlSpec(
        control_id="ID.RA-01",
        function=CSFFunction.IDENTIFY,
        title="Asset vulnerability identification",
        signal_key="vuln_scanning_enabled",
        severity=ComplianceSeverity.HIGH,
        remediation="Enable continuous vulnerability scanning across production infrastructure.",
    ),
    _CSFControlSpec(
        control_id="PR.AA-03",
        function=CSFFunction.PROTECT,
        title="Users and services are authenticated",
        signal_key="mfa_coverage_pct",
        severity=ComplianceSeverity.CRITICAL,
        target_numeric=99.0,
        remediation="Require MFA for human users and short-lived credentials for workloads.",
    ),
    _CSFControlSpec(
        control_id="PR.DS-01",
        function=CSFFunction.PROTECT,
        title="Data-at-rest confidentiality and integrity",
        signal_key="encryption_at_rest_enabled",
        severity=ComplianceSeverity.CRITICAL,
        remediation="Encrypt all sensitive datastores and snapshots with managed KMS keys.",
    ),
    _CSFControlSpec(
        control_id="PR.DS-02",
        function=CSFFunction.PROTECT,
        title="Data-in-transit protection",
        signal_key="tls_enforced",
        severity=ComplianceSeverity.CRITICAL,
        remediation="Enforce TLS 1.2+ and disable deprecated protocol versions.",
    ),
    _CSFControlSpec(
        control_id="PR.PS-01",
        function=CSFFunction.PROTECT,
        title="Configuration management practices",
        signal_key="change_peer_review_enforced",
        severity=ComplianceSeverity.HIGH,
        remediation="Manage configs as code with mandatory peer review and drift checks.",
    ),
    _CSFControlSpec(
        control_id="DE.CM-01",
        function=CSFFunction.DETECT,
        title="Network and service monitoring",
        signal_key="centralized_siem_enabled",
        severity=ComplianceSeverity.HIGH,
        remediation="Centralize security telemetry with real-time alerting pipelines.",
    ),
    _CSFControlSpec(
        control_id="DE.AE-02",
        function=CSFFunction.DETECT,
        title="Potentially adverse events analyzed",
        signal_key="anomaly_detection_active",
        severity=ComplianceSeverity.HIGH,
        remediation="Deploy correlation rules and anomaly triage workflows.",
    ),
    _CSFControlSpec(
        control_id="RS.MA-01",
        function=CSFFunction.RESPOND,
        title="Incident response plan executed",
        signal_key="ir_tabletop_completed",
        severity=ComplianceSeverity.HIGH,
        remediation="Test incident response runbooks with cross-team exercises.",
    ),
    _CSFControlSpec(
        control_id="RS.MI-01",
        function=CSFFunction.RESPOND,
        title="Incidents are contained",
        signal_key="automated_containment_ready",
        severity=ComplianceSeverity.MEDIUM,
        remediation="Configure playbook-driven isolation for compromised hosts and tokens.",
    ),
    _CSFControlSpec(
        control_id="RC.RP-03",
        function=CSFFunction.RECOVER,
        title="Backup integrity verified before restore",
        signal_key="backup_restore_tested",
        severity=ComplianceSeverity.HIGH,
        remediation="Validate backup checksums and perform recurring restore tests.",
    ),
)


@dataclass(frozen=True)
class CSFControlCheck(ComplianceCheck):
    """Evaluator for a single NIST CSF 2.0 subcategory control."""

    spec: _CSFControlSpec
    definition: ControlDefinition

    def evaluate(self, context: AssessmentContext) -> ControlFinding:
        evidence = tuple(context.evidence_refs.get(self.spec.control_id, ()))
        if self.spec.signal_key not in context.signals:
            return ControlFinding(
                control=self.definition,
                status=ControlStatus.MANUAL_REVIEW,
                score=0.5,
                message=f"Missing signal '{self.spec.signal_key}'; manual review required.",
                evidence=evidence,
            )
        if self.spec.target_numeric is not None:
            actual = context.get_number(self.spec.signal_key)
            ratio = max(0.0, min(actual / self.spec.target_numeric, 1.0))
            if ratio >= 1.0:
                status = ControlStatus.PASS
            elif ratio >= 0.7:
                status = ControlStatus.PARTIAL
            else:
                status = ControlStatus.FAIL
            return ControlFinding(
                control=self.definition,
                status=status,
                score=round(ratio, 4),
                message=f"Observed {actual:.1f}% vs target {self.spec.target_numeric:.1f}%.",
                evidence=evidence,
            )
        passed = context.get_bool(self.spec.signal_key)
        return ControlFinding(
            control=self.definition,
            status=ControlStatus.PASS if passed else ControlStatus.FAIL,
            score=1.0 if passed else 0.0,
            message="Control implemented." if passed else "Control gap identified.",
            evidence=evidence,
        )


@dataclass(frozen=True)
class CSFPostureScore:
    """Weighted posture breakdown across all six NIST CSF 2.0 functions."""

    organization: str
    overall_score: float
    implementation_tier: str
    function_scores: dict[str, float]
    priority_gaps: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": FRAMEWORK_NIST_CSF,
            "organization": self.organization,
            "overall_score": round(self.overall_score, 2),
            "implementation_tier": self.implementation_tier,
            "function_scores": {k: round(v, 2) for k, v in self.function_scores.items()},
            "priority_gaps": list(self.priority_gaps),
        }


def build_nist_csf_checks() -> list[ComplianceCheck]:
    """Return built-in NIST CSF 2.0 subcategory checks."""
    checks: list[ComplianceCheck] = []
    for spec in _CSF_SPECS:
        definition = ControlDefinition(
            control_id=spec.control_id,
            framework=FRAMEWORK_NIST_CSF,
            domain=FUNCTION_NAMES[spec.function],
            title=spec.title,
            description=f"NIST CSF 2.0 {spec.function.value} subcategory {spec.control_id}.",
            severity=spec.severity,
            tags=frozenset({"nist-csf", "csf-2.0", spec.function.value.lower()}),
            remediation=spec.remediation,
        )
        checks.append(CSFControlCheck(spec=spec, definition=definition))
    return checks


def register_nist_csf_checks(registry: FrameworkRegistry) -> None:
    """Register all NIST CSF 2.0 checks in ``registry``."""
    for check in build_nist_csf_checks():
        registry.register_check(check)


def score_nist_csf_posture(
    context: AssessmentContext,
    weights: dict[CSFFunction, float] | None = None,
) -> CSFPostureScore:
    """Compute weighted NIST CSF 2.0 scores and prioritized remediation gaps."""
    registry = FrameworkRegistry()
    register_nist_csf_checks(registry)
    report: FrameworkReport = registry.evaluate_framework(FRAMEWORK_NIST_CSF, context)
    active_weights = weights or DEFAULT_FUNCTION_WEIGHTS

    grouped: dict[str, list[ControlFinding]] = {name: [] for name in FUNCTION_NAMES.values()}
    for finding in report.findings:
        grouped.setdefault(finding.control.domain, []).append(finding)

    function_scores: dict[str, float] = {}
    weighted_sum = 0.0
    total_weight = 0.0
    for fn, name in FUNCTION_NAMES.items():
        items = grouped.get(name, [])
        score = (sum(f.score for f in items) / len(items)) * 100.0 if items else 100.0
        function_scores[name] = score
        w = active_weights.get(fn, 1.0)
        weighted_sum += score * w
        total_weight += w

    overall = weighted_sum / total_weight if total_weight > 0 else 100.0
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    gaps = sorted(
        (f for f in report.findings if f.score < 1.0),
        key=lambda f: (severity_rank.get(f.control.severity.value, 0), 1.0 - f.score),
        reverse=True,
    )
    priority_gaps = tuple(
        {
            "control_id": f.control.control_id,
            "function": f.control.domain,
            "severity": f.control.severity.value,
            "score": round(f.score * 100.0, 1),
            "remediation": f.control.remediation,
        }
        for f in gaps[:5]
    )
    return CSFPostureScore(
        organization=context.organization,
        overall_score=overall,
        implementation_tier=tier_from_score(overall),
        function_scores=function_scores,
        priority_gaps=priority_gaps,
    )
