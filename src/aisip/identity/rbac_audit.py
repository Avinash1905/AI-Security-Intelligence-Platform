"""RBAC and ABAC least-privilege entitlement auditor."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

from aisip.identity.base import IdentityAuditResult, RiskSignal

DEFAULT_SOD_CONFLICTS: tuple[tuple[str, str], ...] = (
    ("payment_creator", "payment_approver"),
    ("code_author", "prod_deployer"),
    ("iam_editor", "audit_log_admin"),
)


@dataclass(frozen=True)
class PolicyStatement:
    """Single RBAC/ABAC permission grant associated with a role or policy."""

    policy_id: str
    effect: str
    actions: frozenset[str]
    resources: frozenset[str]
    conditions: dict[str, str] = field(default_factory=dict)

    @property
    def is_allow(self) -> bool:
        return self.effect.strip().lower() == "allow"

    @property
    def has_wildcard_action(self) -> bool:
        return any(a == "*" or a.endswith(":*") for a in self.actions)

    @property
    def has_wildcard_resource(self) -> bool:
        return "*" in self.resources


@dataclass(frozen=True)
class EntitlementSnapshot:
    """Snapshot of a principal's granted roles, policies, and observed usage."""

    principal_id: str
    roles: frozenset[str]
    statements: tuple[PolicyStatement, ...]
    observed_actions: frozenset[str] = frozenset()
    sensitive_actions: frozenset[str] = frozenset()


class RBACAuditor:
    """Audit role bindings and ABAC policies against least-privilege principles."""

    analyzer_name = "rbac-abac-auditor"

    def __init__(
        self,
        sod_conflicts: Sequence[tuple[str, str]] = DEFAULT_SOD_CONFLICTS,
        unused_ratio_threshold: float = 0.5,
        required_abac_keys: frozenset[str] = frozenset({"environment", "owner", "mfa"}),
    ) -> None:
        self.sod_conflicts = list(sod_conflicts)
        self.unused_ratio_threshold = unused_ratio_threshold
        self.required_abac_keys = required_abac_keys

    def _check_wildcards(self, snap: EntitlementSnapshot) -> list[RiskSignal]:
        signals: list[RiskSignal] = []
        for stmt in snap.statements:
            if not stmt.is_allow:
                continue
            if stmt.has_wildcard_action and stmt.has_wildcard_resource:
                signals.append(
                    RiskSignal(
                        signal_id=f"ID-RBAC-WILD-{snap.principal_id}-{stmt.policy_id}",
                        category="excessive_permissions",
                        principal_id=snap.principal_id,
                        score=85.0,
                        summary=f"Policy '{stmt.policy_id}' grants wildcard actions on all resources.",
                        evidence={
                            "policy_id": stmt.policy_id,
                            "actions": sorted(stmt.actions),
                            "resources": sorted(stmt.resources),
                        },
                        remediation="Replace wildcard grants with explicitly scoped actions and resource ARNs/IDs.",
                    )
                )
            elif stmt.has_wildcard_action:
                signals.append(
                    RiskSignal(
                        signal_id=f"ID-RBAC-WACT-{snap.principal_id}-{stmt.policy_id}",
                        category="wildcard_action",
                        principal_id=snap.principal_id,
                        score=65.0,
                        summary=f"Policy '{stmt.policy_id}' contains wildcard action grants.",
                        evidence={"policy_id": stmt.policy_id, "actions": sorted(stmt.actions)},
                        remediation="Enumerate only the specific operations required by the role.",
                    )
                )
        return signals

    def _check_abac_conditions(self, snap: EntitlementSnapshot) -> list[RiskSignal]:
        if not snap.sensitive_actions:
            return []
        signals: list[RiskSignal] = []
        for stmt in snap.statements:
            if not stmt.is_allow:
                continue
            exposed = sorted(stmt.actions & snap.sensitive_actions)
            if not exposed:
                continue
            present_keys = {k.lower() for k in stmt.conditions}
            if not (present_keys & self.required_abac_keys):
                signals.append(
                    RiskSignal(
                        signal_id=f"ID-ABAC-COND-{snap.principal_id}-{stmt.policy_id}",
                        category="missing_abac_condition",
                        principal_id=snap.principal_id,
                        score=55.0,
                        summary=f"Sensitive actions in policy '{stmt.policy_id}' lack ABAC attribute constraints.",
                        evidence={
                            "policy_id": stmt.policy_id,
                            "sensitive_actions": exposed,
                            "recommended_conditions": sorted(self.required_abac_keys),
                        },
                        remediation="Restrict sensitive grants with environment, resource owner, or MFA conditions.",
                    )
                )
        return signals

    def _check_unused(self, snap: EntitlementSnapshot) -> list[RiskSignal]:
        granted: set[str] = set()
        for stmt in snap.statements:
            if stmt.is_allow:
                granted.update(a for a in stmt.actions if "*" not in a)
        if not granted:
            return []
        unused = sorted(granted - snap.observed_actions)
        ratio = len(unused) / len(granted)
        if ratio < self.unused_ratio_threshold or len(unused) < 3:
            return []
        return [
            RiskSignal(
                signal_id=f"ID-RBAC-UNUSED-{snap.principal_id}",
                category="unused_permissions",
                principal_id=snap.principal_id,
                score=min(75.0, 35.0 + ratio * 35.0),
                summary=f"{len(unused)} of {len(granted)} granted actions ({ratio:.0%}) have no observed usage.",
                evidence={"unused_count": len(unused), "granted_count": len(granted), "sample_unused": unused[:10]},
                remediation="Right-size the role to match observed task requirements and remove stale grants.",
            )
        ]

    def _check_sod(self, snap: EntitlementSnapshot) -> list[RiskSignal]:
        lower_roles = {r.lower() for r in snap.roles}
        signals: list[RiskSignal] = []
        for left, right in self.sod_conflicts:
            if left.lower() in lower_roles and right.lower() in lower_roles:
                signals.append(
                    RiskSignal(
                        signal_id=f"ID-RBAC-SOD-{snap.principal_id}-{left}-{right}",
                        category="sod_conflict",
                        principal_id=snap.principal_id,
                        score=75.0,
                        summary=f"Separation-of-duties conflict: principal holds both '{left}' and '{right}'.",
                        evidence={"conflicting_roles": [left, right]},
                        remediation="Separate incompatible duties across distinct principals or approval workflows.",
                    )
                )
        return signals

    def analyze(self, snapshots: Iterable[EntitlementSnapshot]) -> IdentityAuditResult:
        """Evaluate entitlement snapshots and return consolidated risk signals."""
        items = list(snapshots)
        result = IdentityAuditResult(analyzer=self.analyzer_name, inspected_count=len(items))
        for snap in items:
            result.signals.extend(self._check_wildcards(snap))
            result.signals.extend(self._check_abac_conditions(snap))
            result.signals.extend(self._check_unused(snap))
            result.signals.extend(self._check_sod(snap))
        return result
