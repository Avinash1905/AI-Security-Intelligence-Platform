"""CIS Benchmark hardening rule checker for Linux, cloud, and containers."""

from __future__ import annotations

from collections.abc import Callable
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

FRAMEWORK_CIS = "CIS"


@dataclass(frozen=True)
class CISRule:
    """Declarative CIS benchmark rule with a pure-Python predicate evaluator."""

    rule_id: str
    section: str
    level: int  # 1 (baseline) or 2 (defense-in-depth)
    title: str
    description: str
    severity: ComplianceSeverity
    signal_key: str
    remediation: str
    predicate: Callable[[Any], bool]
    tags: frozenset[str] = frozenset()

    def to_definition(self) -> ControlDefinition:
        return ControlDefinition(
            control_id=self.rule_id,
            framework=FRAMEWORK_CIS,
            domain=self.section,
            title=self.title,
            description=self.description,
            severity=self.severity,
            tags=self.tags | frozenset({"cis", f"level-{self.level}"}),
            remediation=self.remediation,
        )


def _is_true(value: Any) -> bool:
    return value is True or str(value).strip().lower() in {"true", "yes", "1", "enabled"}


def _is_false(value: Any) -> bool:
    return value is False or str(value).strip().lower() in {"false", "no", "0", "disabled"}


def _min_int(threshold: int) -> Callable[[Any], bool]:
    def _check(value: Any) -> bool:
        try:
            return int(value) >= threshold
        except (TypeError, ValueError):
            return False

    return _check


def _max_int(threshold: int) -> Callable[[Any], bool]:
    def _check(value: Any) -> bool:
        try:
            return int(value) <= threshold
        except (TypeError, ValueError):
            return False

    return _check


def _tls_version_ok(value: Any) -> bool:
    normalized = str(value).strip().upper()
    return normalized in {"1.2", "1.3", "TLSV1.2", "TLSV1.3"}


DEFAULT_CIS_RULES: tuple[CISRule, ...] = (
    CISRule(
        rule_id="CIS-1.1.1",
        section="Identity & IAM",
        level=1,
        title="Root account MFA enabled",
        description="Ensure hardware or phishing-resistant MFA is active on root/superadmin accounts.",
        severity=ComplianceSeverity.CRITICAL,
        signal_key="root_mfa_enabled",
        predicate=_is_true,
        remediation="Enable FIDO2/hardware MFA on root and break-glass accounts immediately.",
        tags=frozenset({"iam", "mfa"}),
    ),
    CISRule(
        rule_id="CIS-1.1.2",
        section="Identity & IAM",
        level=1,
        title="Minimum password length >= 14",
        description="Ensure local and directory password policies enforce at least 14 characters.",
        severity=ComplianceSeverity.HIGH,
        signal_key="password_min_length",
        predicate=_min_int(14),
        remediation="Update password policy minimum length to at least 14 characters.",
        tags=frozenset({"iam", "password"}),
    ),
    CISRule(
        rule_id="CIS-1.1.3",
        section="Identity & IAM",
        level=2,
        title="Access key rotation <= 90 days",
        description="Ensure static API/cloud access keys are rotated within 90 days.",
        severity=ComplianceSeverity.MEDIUM,
        signal_key="max_access_key_age_days",
        predicate=_max_int(90),
        remediation="Rotate stale keys and migrate workloads to short-lived federated tokens.",
        tags=frozenset({"iam", "keys"}),
    ),
    CISRule(
        rule_id="CIS-2.1.1",
        section="Storage & Encryption",
        level=1,
        title="Public object storage buckets blocked",
        description="Ensure object storage accounts block unauthenticated public read/write.",
        severity=ComplianceSeverity.CRITICAL,
        signal_key="public_buckets_blocked",
        predicate=_is_true,
        remediation="Enable account-level block public access policies on all storage buckets.",
        tags=frozenset({"cloud", "storage"}),
    ),
    CISRule(
        rule_id="CIS-2.1.2",
        section="Storage & Encryption",
        level=1,
        title="Minimum TLS version 1.2+",
        description="Ensure ingress endpoints reject SSLv3, TLS 1.0, and TLS 1.1 connections.",
        severity=ComplianceSeverity.HIGH,
        signal_key="min_tls_version",
        predicate=_tls_version_ok,
        remediation="Set load balancer and ingress TLS policy minimum version to TLSv1.2 or TLSv1.3.",
        tags=frozenset({"network", "tls"}),
    ),
    CISRule(
        rule_id="CIS-3.1.1",
        section="Host Hardening",
        level=1,
        title="SSH root login disabled",
        description="Ensure PermitRootLogin is set to no on managed Linux hosts.",
        severity=ComplianceSeverity.HIGH,
        signal_key="ssh_permit_root_login",
        predicate=_is_false,
        remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd.",
        tags=frozenset({"linux", "ssh"}),
    ),
    CISRule(
        rule_id="CIS-3.1.2",
        section="Host Hardening",
        level=1,
        title="SSH password authentication disabled",
        description="Ensure SSH requires key-based or certificate authentication only.",
        severity=ComplianceSeverity.HIGH,
        signal_key="ssh_password_auth",
        predicate=_is_false,
        remediation="Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and reload sshd.",
        tags=frozenset({"linux", "ssh"}),
    ),
    CISRule(
        rule_id="CIS-3.2.1",
        section="Host Hardening",
        level=2,
        title="Immutable auditd logging enabled",
        description="Ensure kernel and privileged command auditing is enabled and immutable.",
        severity=ComplianceSeverity.MEDIUM,
        signal_key="auditd_enabled",
        predicate=_is_true,
        remediation="Enable auditd service with immutable rule flag (-e 2).",
        tags=frozenset({"linux", "logging"}),
    ),
    CISRule(
        rule_id="CIS-4.1.1",
        section="Containers",
        level=1,
        title="Containers run as non-root user",
        description="Ensure production container images disallow UID 0 execution.",
        severity=ComplianceSeverity.HIGH,
        signal_key="containers_non_root",
        predicate=_is_true,
        remediation="Configure USER nonroot in Dockerfiles and runAsNonRoot in pod specs.",
        tags=frozenset({"container", "kubernetes"}),
    ),
    CISRule(
        rule_id="CIS-4.1.2",
        section="Containers",
        level=2,
        title="Privileged containers prohibited",
        description="Ensure admission policy blocks privileged container security contexts.",
        severity=ComplianceSeverity.CRITICAL,
        signal_key="privileged_containers_blocked",
        predicate=_is_true,
        remediation="Enforce Pod Security Admission 'restricted' profile across namespaces.",
        tags=frozenset({"container", "kubernetes"}),
    ),
)


@dataclass(frozen=True)
class CISRuleCheck(ComplianceCheck):
    """``ComplianceCheck`` wrapper around a ``CISRule``."""

    rule: CISRule
    definition: ControlDefinition

    def evaluate(self, context: AssessmentContext) -> ControlFinding:
        evidence = tuple(context.evidence_refs.get(self.rule.rule_id, ()))
        if self.rule.signal_key not in context.signals:
            return ControlFinding(
                control=self.definition,
                status=ControlStatus.NOT_APPLICABLE,
                score=0.0,
                message=f"Signal '{self.rule.signal_key}' not collected; marked not applicable.",
                evidence=evidence,
            )
        raw_value = context.signals[self.rule.signal_key]
        passed = bool(self.rule.predicate(raw_value))
        return ControlFinding(
            control=self.definition,
            status=ControlStatus.PASS if passed else ControlStatus.FAIL,
            score=1.0 if passed else 0.0,
            message=(
                f"CIS check passed ({self.rule.signal_key}={raw_value!r})."
                if passed
                else f"CIS check failed ({self.rule.signal_key}={raw_value!r})."
            ),
            evidence=evidence,
        )


def build_cis_checks(max_level: int = 2) -> list[ComplianceCheck]:
    """Return CIS checks filtered up to ``max_level`` (1 or 2)."""
    return [
        CISRuleCheck(rule=rule, definition=rule.to_definition())
        for rule in DEFAULT_CIS_RULES
        if rule.level <= max_level
    ]


def register_cis_checks(registry: FrameworkRegistry, *, max_level: int = 2) -> None:
    """Register CIS benchmark checks in ``registry``."""
    for check in build_cis_checks(max_level=max_level):
        registry.register_check(check)


def run_cis_benchmark(
    context: AssessmentContext,
    *,
    max_level: int = 2,
) -> FrameworkReport:
    """Execute CIS benchmark checks against ``context`` and return a report."""
    registry = FrameworkRegistry()
    register_cis_checks(registry, max_level=max_level)
    return registry.evaluate_framework(FRAMEWORK_CIS, context)
