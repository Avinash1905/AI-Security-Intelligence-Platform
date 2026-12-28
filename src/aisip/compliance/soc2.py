"""SOC 2 Trust Services Criteria automated compliance checks."""

from __future__ import annotations

from dataclasses import dataclass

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

FRAMEWORK_SOC2 = "SOC2"


@dataclass(frozen=True)
class _BooleanSignalCheck(ComplianceCheck):
    definition: ControlDefinition
    signal_key: str
    pass_message: str
    fail_message: str

    def evaluate(self, context: AssessmentContext) -> ControlFinding:
        evidence = tuple(context.evidence_refs.get(self.definition.control_id, ()))
        if self.signal_key not in context.signals:
            return ControlFinding(
                control=self.definition,
                status=ControlStatus.MANUAL_REVIEW,
                score=0.5,
                message=f"Signal '{self.signal_key}' missing; manual verification required",
                evidence=evidence,
            )
        passed = context.get_bool(self.signal_key)
        return ControlFinding(
            control=self.definition,
            status=ControlStatus.PASS if passed else ControlStatus.FAIL,
            score=1.0 if passed else 0.0,
            message=self.pass_message if passed else self.fail_message,
            evidence=evidence,
        )


@dataclass(frozen=True)
class _ThresholdSignalCheck(ComplianceCheck):
    definition: ControlDefinition
    signal_key: str
    min_value: float
    partial_value: float
    unit: str

    def evaluate(self, context: AssessmentContext) -> ControlFinding:
        evidence = tuple(context.evidence_refs.get(self.definition.control_id, ()))
        if self.signal_key not in context.signals:
            return ControlFinding(
                control=self.definition,
                status=ControlStatus.MANUAL_REVIEW,
                score=0.5,
                message=f"Signal '{self.signal_key}' missing; manual review required",
                evidence=evidence,
            )
        actual = context.get_number(self.signal_key)
        if actual >= self.min_value:
            return ControlFinding(
                control=self.definition,
                status=ControlStatus.PASS,
                score=1.0,
                message=f"Observed {actual:.1f}{self.unit} meets target >= {self.min_value:.1f}{self.unit}",
                evidence=evidence,
            )
        if actual >= self.partial_value:
            return ControlFinding(
                control=self.definition,
                status=ControlStatus.PARTIAL,
                score=0.6,
                message=f"Observed {actual:.1f}{self.unit} partially meets target {self.min_value:.1f}{self.unit}",
                evidence=evidence,
            )
        return ControlFinding(
            control=self.definition,
            status=ControlStatus.FAIL,
            score=0.0,
            message=f"Observed {actual:.1f}{self.unit} below minimum threshold {self.min_value:.1f}{self.unit}",
            evidence=evidence,
        )


def build_soc2_checks() -> list[ComplianceCheck]:
    """Return the built-in suite of SOC 2 Trust Services control checks."""
    return [
        _ThresholdSignalCheck(
            definition=ControlDefinition(
                control_id="CC6.1",
                framework=FRAMEWORK_SOC2,
                domain="Logical Access",
                title="MFA enforcement coverage",
                description="Logical access to production systems requires multi-factor authentication.",
                severity=ComplianceSeverity.CRITICAL,
                tags=frozenset({"access", "identity", "mfa"}),
                remediation="Enforce phishing-resistant MFA across 100% of privileged and production accounts.",
                cross_references=("A.8.5", "PR.AA-03"),
            ),
            signal_key="mfa_coverage_pct",
            min_value=99.0,
            partial_value=90.0,
            unit="%",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="CC6.2",
                framework=FRAMEWORK_SOC2,
                domain="Logical Access",
                title="Automated access provisioning and deprovisioning",
                description="User access is granted via documented approval and revoked upon termination.",
                severity=ComplianceSeverity.HIGH,
                tags=frozenset({"access", "lifecycle"}),
                remediation="Integrate HR offboarding webhooks with IdP automated revocation.",
                cross_references=("A.5.18", "PR.AA-01"),
            ),
            signal_key="automated_offboarding",
            pass_message="Automated offboarding revocation is active.",
            fail_message="Automated offboarding revocation is not enabled.",
        ),
        _ThresholdSignalCheck(
            definition=ControlDefinition(
                control_id="CC6.3",
                framework=FRAMEWORK_SOC2,
                domain="Logical Access",
                title="Quarterly access review completion",
                description="Role-based permissions are reviewed on a recurring schedule.",
                severity=ComplianceSeverity.MEDIUM,
                tags=frozenset({"access", "governance"}),
                remediation="Complete pending quarterly access certifications and revoke stale grants.",
                cross_references=("A.5.18", "GV.OV-02"),
            ),
            signal_key="access_review_completion_pct",
            min_value=95.0,
            partial_value=80.0,
            unit="%",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="CC6.6",
                framework=FRAMEWORK_SOC2,
                domain="Logical Access",
                title="Perimeter boundary protection",
                description="Network ingress/egress boundaries restrict unauthorized external traffic.",
                severity=ComplianceSeverity.HIGH,
                tags=frozenset({"network", "boundary"}),
                remediation="Enable deny-by-default egress rules and managed WAF policies.",
                cross_references=("A.8.20", "PR.IR-01"),
            ),
            signal_key="waf_and_firewall_enabled",
            pass_message="Boundary firewall and WAF protections are enforced.",
            fail_message="Boundary firewall or WAF protection is disabled.",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="CC6.7",
                framework=FRAMEWORK_SOC2,
                domain="Logical Access",
                title="Encryption in transit",
                description="Sensitive data transmitted over networks uses strong TLS.",
                severity=ComplianceSeverity.CRITICAL,
                tags=frozenset({"crypto", "tls"}),
                remediation="Enforce TLS 1.2+ with modern cipher suites across all external and service endpoints.",
                cross_references=("A.8.24", "PR.DS-02"),
            ),
            signal_key="tls_enforced",
            pass_message="Strong TLS encryption in transit is enforced.",
            fail_message="Unencrypted or legacy TLS endpoints detected.",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="CC7.1",
                framework=FRAMEWORK_SOC2,
                domain="System Operations",
                title="Continuous vulnerability scanning",
                description="Infrastructure and dependencies are continuously scanned for flaws.",
                severity=ComplianceSeverity.HIGH,
                tags=frozenset({"vuln", "operations"}),
                remediation="Enable scheduled container, OS, and dependency vulnerability scanning.",
                cross_references=("A.8.8", "ID.RA-01"),
            ),
            signal_key="vuln_scanning_enabled",
            pass_message="Automated vulnerability scanning is enabled.",
            fail_message="Vulnerability scanning is not active across assets.",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="CC7.2",
                framework=FRAMEWORK_SOC2,
                domain="System Operations",
                title="Security anomaly monitoring",
                description="System telemetry is continuously monitored for anomalous events.",
                severity=ComplianceSeverity.HIGH,
                tags=frozenset({"monitoring", "siem"}),
                remediation="Forward host, cloud, and identity logs into centralized SIEM alerting.",
                cross_references=("A.8.16", "DE.CM-01"),
            ),
            signal_key="centralized_siem_enabled",
            pass_message="Centralized security monitoring and alerting is enabled.",
            fail_message="Centralized SIEM monitoring is not configured.",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="CC7.3",
                framework=FRAMEWORK_SOC2,
                domain="System Operations",
                title="Incident response plan tested",
                description="Incident response procedures are documented and periodically tested.",
                severity=ComplianceSeverity.MEDIUM,
                tags=frozenset({"incident", "ir"}),
                remediation="Run an annual tabletop exercise and archive post-exercise findings.",
                cross_references=("A.5.24", "RS.MA-01"),
            ),
            signal_key="ir_tabletop_completed",
            pass_message="Incident response tabletop exercise completed within policy window.",
            fail_message="No recent incident response tabletop exercise recorded.",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="CC8.1",
                framework=FRAMEWORK_SOC2,
                domain="Change Management",
                title="Peer-reviewed production changes",
                description="Production changes require code review and automated checks prior to deploy.",
                severity=ComplianceSeverity.HIGH,
                tags=frozenset({"change", "sdlc"}),
                remediation="Enforce branch protection rules requiring approval and passing CI checks.",
                cross_references=("A.8.32", "PR.PS-01"),
            ),
            signal_key="change_peer_review_enforced",
            pass_message="Mandatory peer review is enforced for production changes.",
            fail_message="Production changes can bypass mandatory peer review.",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="A1.2",
                framework=FRAMEWORK_SOC2,
                domain="Availability",
                title="Backup restoration testing",
                description="Backups are encrypted and restoration procedures are periodically verified.",
                severity=ComplianceSeverity.HIGH,
                tags=frozenset({"backup", "resilience"}),
                remediation="Execute automated quarterly backup restore drills and validate checksums.",
                cross_references=("A.8.13", "RC.RP-03"),
            ),
            signal_key="backup_restore_tested",
            pass_message="Encrypted backup restoration test passed within policy interval.",
            fail_message="Backup restoration has not been verified recently.",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="PI1.1",
                framework=FRAMEWORK_SOC2,
                domain="Processing Integrity",
                title="Input validation and integrity checks",
                description="Data processing pipelines validate schema and checksum integrity.",
                severity=ComplianceSeverity.MEDIUM,
                tags=frozenset({"integrity", "validation"}),
                remediation="Enable strict schema validation and hash checks on ingestion pipelines.",
                cross_references=("A.8.26", "PR.DS-01"),
            ),
            signal_key="input_integrity_checks_enabled",
            pass_message="Processing integrity validation checks are active.",
            fail_message="Input integrity validation checks are missing or disabled.",
        ),
        _BooleanSignalCheck(
            definition=ControlDefinition(
                control_id="C1.1",
                framework=FRAMEWORK_SOC2,
                domain="Confidentiality",
                title="Encryption at rest for confidential data",
                description="Confidential stores use AES-256 or equivalent encryption at rest.",
                severity=ComplianceSeverity.CRITICAL,
                tags=frozenset({"crypto", "confidentiality"}),
                remediation="Enable KMS-backed encryption at rest on all confidential databases and buckets.",
                cross_references=("A.8.24", "PR.DS-01"),
            ),
            signal_key="encryption_at_rest_enabled",
            pass_message="Encryption at rest is enabled for confidential data stores.",
            fail_message="Unencrypted confidential data stores detected.",
        ),
    ]


def register_soc2_checks(registry: FrameworkRegistry) -> None:
    """Register all built-in SOC 2 checks on ``registry``."""
    for check in build_soc2_checks():
        registry.register_check(check)


def evaluate_soc2(context: AssessmentContext) -> FrameworkReport:
    """Convenience helper running all SOC 2 checks directly."""
    registry = FrameworkRegistry()
    register_soc2_checks(registry)
    return registry.evaluate_framework(FRAMEWORK_SOC2, context)
