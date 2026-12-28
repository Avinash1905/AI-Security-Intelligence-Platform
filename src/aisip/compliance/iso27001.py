"""ISO/IEC 27001:2022 Annex A control mapper and automated check suite."""

from __future__ import annotations

from dataclasses import dataclass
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

FRAMEWORK_ISO27001 = "ISO27001"


@dataclass(frozen=True)
class AnnexAControlMapping:
    """Mapping between an ISO 27001:2022 Annex A control and peer frameworks."""

    annex_id: str
    theme: str
    title: str
    soc2_refs: tuple[str, ...]
    nist_csf_refs: tuple[str, ...]
    signal_key: str
    severity: ComplianceSeverity = ComplianceSeverity.HIGH
    is_threshold: bool = False
    min_value: float = 95.0
    partial_value: float = 80.0
    remediation: str = ""

    def to_definition(self) -> ControlDefinition:
        return ControlDefinition(
            control_id=self.annex_id,
            framework=FRAMEWORK_ISO27001,
            domain=self.theme,
            title=self.title,
            description=f"ISO/IEC 27001:2022 {self.theme} control {self.annex_id}: {self.title}.",
            severity=self.severity,
            tags=frozenset({"iso27001", "annex-a", self.theme.lower()}),
            remediation=self.remediation,
            cross_references=self.soc2_refs + self.nist_csf_refs,
        )


ANNEX_A_MAPPINGS: tuple[AnnexAControlMapping, ...] = (
    AnnexAControlMapping(
        annex_id="A.5.15",
        theme="Organizational",
        title="Access control policy",
        soc2_refs=("CC6.1", "CC6.2"),
        nist_csf_refs=("PR.AA-01", "PR.AA-05"),
        signal_key="access_control_policy_approved",
        severity=ComplianceSeverity.HIGH,
        remediation="Approve and enforce least-privilege access control policies across systems.",
    ),
    AnnexAControlMapping(
        annex_id="A.5.18",
        theme="Organizational",
        title="Access rights lifecycle",
        soc2_refs=("CC6.2", "CC6.3"),
        nist_csf_refs=("PR.AA-01", "GV.OV-02"),
        signal_key="access_review_completion_pct",
        severity=ComplianceSeverity.HIGH,
        is_threshold=True,
        min_value=95.0,
        partial_value=80.0,
        remediation="Automate provisioning/deprovisioning and complete periodic access reviews.",
    ),
    AnnexAControlMapping(
        annex_id="A.5.24",
        theme="Organizational",
        title="Information security incident management planning",
        soc2_refs=("CC7.3",),
        nist_csf_refs=("RS.MA-01", "RS.CO-02"),
        signal_key="ir_tabletop_completed",
        severity=ComplianceSeverity.MEDIUM,
        remediation="Maintain documented IR playbooks and run annual tabletop exercises.",
    ),
    AnnexAControlMapping(
        annex_id="A.5.30",
        theme="Organizational",
        title="ICT readiness for business continuity",
        soc2_refs=("A1.2",),
        nist_csf_refs=("RC.RP-01", "PR.IR-04"),
        signal_key="dr_failover_tested",
        severity=ComplianceSeverity.HIGH,
        remediation="Schedule and record disaster recovery failover exercises.",
    ),
    AnnexAControlMapping(
        annex_id="A.8.5",
        theme="Technological",
        title="Secure authentication",
        soc2_refs=("CC6.1",),
        nist_csf_refs=("PR.AA-03",),
        signal_key="mfa_coverage_pct",
        severity=ComplianceSeverity.CRITICAL,
        is_threshold=True,
        min_value=99.0,
        partial_value=90.0,
        remediation="Enforce MFA across all interactive and privileged authentication flows.",
    ),
    AnnexAControlMapping(
        annex_id="A.8.8",
        theme="Technological",
        title="Management of technical vulnerabilities",
        soc2_refs=("CC7.1",),
        nist_csf_refs=("ID.RA-01", "ID.RA-08"),
        signal_key="vuln_scanning_enabled",
        severity=ComplianceSeverity.HIGH,
        remediation="Run continuous vulnerability scans and track SLA remediation.",
    ),
    AnnexAControlMapping(
        annex_id="A.8.13",
        theme="Technological",
        title="Information backup",
        soc2_refs=("A1.2",),
        nist_csf_refs=("RC.RP-03", "PR.DS-11"),
        signal_key="backup_restore_tested",
        severity=ComplianceSeverity.HIGH,
        remediation="Verify immutable backups with periodic automated restore drills.",
    ),
    AnnexAControlMapping(
        annex_id="A.8.15",
        theme="Technological",
        title="Logging",
        soc2_refs=("CC7.2",),
        nist_csf_refs=("DE.CM-01", "DE.CM-09"),
        signal_key="centralized_siem_enabled",
        severity=ComplianceSeverity.HIGH,
        remediation="Aggregate authentication, admin, and network logs in tamper-evident storage.",
    ),
    AnnexAControlMapping(
        annex_id="A.8.16",
        theme="Technological",
        title="Monitoring activities",
        soc2_refs=("CC7.2",),
        nist_csf_refs=("DE.AE-02", "DE.CM-01"),
        signal_key="anomaly_detection_active",
        severity=ComplianceSeverity.HIGH,
        remediation="Enable continuous alerting for anomalous traffic and identity behaviors.",
    ),
    AnnexAControlMapping(
        annex_id="A.8.20",
        theme="Technological",
        title="Networks security",
        soc2_refs=("CC6.6",),
        nist_csf_refs=("PR.IR-01",),
        signal_key="waf_and_firewall_enabled",
        severity=ComplianceSeverity.HIGH,
        remediation="Enforce segmented firewalls, egress controls, and managed WAF rules.",
    ),
    AnnexAControlMapping(
        annex_id="A.8.24",
        theme="Technological",
        title="Use of cryptography",
        soc2_refs=("CC6.7", "C1.1"),
        nist_csf_refs=("PR.DS-01", "PR.DS-02"),
        signal_key="encryption_at_rest_enabled",
        severity=ComplianceSeverity.CRITICAL,
        remediation="Enforce modern TLS in transit and KMS-backed AES-256 at rest.",
    ),
    AnnexAControlMapping(
        annex_id="A.8.32",
        theme="Technological",
        title="Change management",
        soc2_refs=("CC8.1",),
        nist_csf_refs=("PR.PS-01", "PR.PS-02"),
        signal_key="change_peer_review_enforced",
        severity=ComplianceSeverity.HIGH,
        remediation="Require peer approval and automated CI checks before production deployment.",
    ),
)


@dataclass(frozen=True)
class AnnexAControlCheck(ComplianceCheck):
    """Executable check derived from an ``AnnexAControlMapping``."""

    mapping: AnnexAControlMapping
    definition: ControlDefinition

    def evaluate(self, context: AssessmentContext) -> ControlFinding:
        evidence = tuple(context.evidence_refs.get(self.mapping.annex_id, ()))
        if self.mapping.signal_key not in context.signals:
            return ControlFinding(
                control=self.definition,
                status=ControlStatus.MANUAL_REVIEW,
                score=0.5,
                message=f"Signal '{self.mapping.signal_key}' missing; manual verification needed.",
                evidence=evidence,
            )
        if self.mapping.is_threshold:
            value = context.get_number(self.mapping.signal_key)
            if value >= self.mapping.min_value:
                return ControlFinding(
                    control=self.definition,
                    status=ControlStatus.PASS,
                    score=1.0,
                    message=f"Observed {value:.1f}% meets target >= {self.mapping.min_value:.1f}%.",
                    evidence=evidence,
                )
            if value >= self.mapping.partial_value:
                return ControlFinding(
                    control=self.definition,
                    status=ControlStatus.PARTIAL,
                    score=0.6,
                    message=f"Observed {value:.1f}% partially meets {self.mapping.min_value:.1f}%.",
                    evidence=evidence,
                )
            return ControlFinding(
                control=self.definition,
                status=ControlStatus.FAIL,
                score=0.0,
                message=f"Observed {value:.1f}% below required {self.mapping.partial_value:.1f}%.",
                evidence=evidence,
            )
        passed = context.get_bool(self.mapping.signal_key)
        return ControlFinding(
            control=self.definition,
            status=ControlStatus.PASS if passed else ControlStatus.FAIL,
            score=1.0 if passed else 0.0,
            message="Control signal satisfied." if passed else "Control signal failed.",
            evidence=evidence,
        )


def map_control_to_annex_a(external_ref: str) -> list[AnnexAControlMapping]:
    """Return Annex A mappings cross-referenced to a SOC 2 or NIST CSF control ID."""
    target = external_ref.strip().upper()
    return [
        item
        for item in ANNEX_A_MAPPINGS
        if target in {r.upper() for r in item.soc2_refs}
        or target in {r.upper() for r in item.nist_csf_refs}
    ]


def build_crosswalk_index() -> dict[str, dict[str, list[str]]]:
    """Build a reverse crosswalk index grouped by peer framework."""
    soc2_map: dict[str, list[str]] = {}
    nist_map: dict[str, list[str]] = {}
    for item in ANNEX_A_MAPPINGS:
        for ref in item.soc2_refs:
            soc2_map.setdefault(ref, []).append(item.annex_id)
        for ref in item.nist_csf_refs:
            nist_map.setdefault(ref, []).append(item.annex_id)
    return {"SOC2": soc2_map, "NIST_CSF": nist_map}


def project_soc2_findings(soc2_report: FrameworkReport) -> dict[str, Any]:
    """Project SOC 2 findings onto corresponding ISO 27001 Annex A controls."""
    by_id = {f.control.control_id: f for f in soc2_report.findings}
    projected: list[dict[str, Any]] = []
    for mapping in ANNEX_A_MAPPINGS:
        matched = [by_id[ref] for ref in mapping.soc2_refs if ref in by_id]
        if not matched:
            status = ControlStatus.MANUAL_REVIEW.value
            avg_score = 0.5
        else:
            avg_score = sum(f.score for f in matched) / len(matched)
            if avg_score >= 0.99:
                status = ControlStatus.PASS.value
            elif avg_score >= 0.5:
                status = ControlStatus.PARTIAL.value
            else:
                status = ControlStatus.FAIL.value
        projected.append(
            {
                "annex_id": mapping.annex_id,
                "theme": mapping.theme,
                "title": mapping.title,
                "status": status,
                "score": round(avg_score, 4),
                "source_soc2_controls": [f.control.control_id for f in matched],
            }
        )
    overall = (
        sum(row["score"] for row in projected) / len(projected) * 100.0
        if projected
        else 100.0
    )
    return {
        "framework": FRAMEWORK_ISO27001,
        "organization": soc2_report.organization,
        "projected_score_percentage": round(overall, 2),
        "controls": projected,
    }


def build_iso27001_checks() -> list[ComplianceCheck]:
    """Construct the built-in suite of ISO 27001 Annex A checks."""
    return [
        AnnexAControlCheck(mapping=m, definition=m.to_definition())
        for m in ANNEX_A_MAPPINGS
    ]


def register_iso27001_checks(registry: FrameworkRegistry) -> None:
    """Register all ISO 27001 Annex A checks into ``registry``."""
    for check in build_iso27001_checks():
        registry.register_check(check)


def evaluate_iso27001(context: AssessmentContext) -> FrameworkReport:
    """Evaluate ISO 27001 Annex A controls directly against ``context``."""
    registry = FrameworkRegistry()
    register_iso27001_checks(registry)
    return registry.evaluate_framework(FRAMEWORK_ISO27001, context)
