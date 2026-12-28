"""OAuth grant and scope over-permission auditor for least-privilege reviews."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable


class ScopeRisk(str, Enum):
    """Risk tier assigned to an individual OAuth scope."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class OAuthGrant:
    """Representation of an OAuth authorization granted to an application."""

    grant_id: str
    app_name: str
    principal: str
    granted_scopes: tuple[str, ...]
    observed_used_scopes: tuple[str, ...] = ()
    publisher_verified: bool = False
    is_internal: bool = False
    offline_access: bool = False


@dataclass(frozen=True, slots=True)
class ScopeFinding:
    """Specific over-permission issue discovered on an OAuth grant."""

    scope: str
    risk: ScopeRisk
    issue: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scope finding to a dictionary."""
        return {
            "scope": self.scope,
            "risk": self.risk.value,
            "issue": self.issue,
            "recommendation": self.recommendation,
        }


@dataclass(frozen=True, slots=True)
class GrantAuditResult:
    """Consolidated audit result for a single OAuth grant."""

    grant_id: str
    app_name: str
    principal: str
    risk_score: float
    highest_risk: ScopeRisk
    unused_scopes: tuple[str, ...]
    findings: tuple[ScopeFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the grant audit result to a dictionary."""
        return {
            "grant_id": self.grant_id,
            "app_name": self.app_name,
            "principal": self.principal,
            "risk_score": round(self.risk_score, 2),
            "highest_risk": self.highest_risk.value,
            "unused_scopes": list(self.unused_scopes),
            "findings": [f.to_dict() for f in self.findings],
        }


_RISK_WEIGHTS: dict[ScopeRisk, float] = {
    ScopeRisk.LOW: 5.0,
    ScopeRisk.MEDIUM: 15.0,
    ScopeRisk.HIGH: 30.0,
    ScopeRisk.CRITICAL: 45.0,
}

_RISK_ORDER: dict[ScopeRisk, int] = {
    ScopeRisk.LOW: 0,
    ScopeRisk.MEDIUM: 1,
    ScopeRisk.HIGH: 2,
    ScopeRisk.CRITICAL: 3,
}

_CRITICAL_KEYWORDS = ("admin", "full_access", "readwrite.all", "directory.readwrite", "root", "iam")
_HIGH_KEYWORDS = ("write", "delete", "manage", "mail.send", "files.readwrite", "secrets", "billing")
_MEDIUM_KEYWORDS = ("read.all", "directory.read", "mail.read", "calendar", "offline_access")


def classify_scope_risk(scope: str) -> ScopeRisk:
    """Classify a single OAuth scope string into a risk tier."""
    normalized = scope.strip().lower()
    if not normalized:
        return ScopeRisk.LOW
    if normalized in {"*", "all"} or normalized.endswith(".*") or normalized.endswith(":*"):
        return ScopeRisk.CRITICAL
    if any(token in normalized for token in _CRITICAL_KEYWORDS):
        return ScopeRisk.CRITICAL
    if any(token in normalized for token in _HIGH_KEYWORDS):
        return ScopeRisk.HIGH
    if any(token in normalized for token in _MEDIUM_KEYWORDS):
        return ScopeRisk.MEDIUM
    return ScopeRisk.LOW


class OAuthScopeAuditor:
    """Audit OAuth grants for excessive scopes, unused rights, and unverified apps."""

    def __init__(self, *, max_recommended_scopes: int = 8) -> None:
        self.max_recommended_scopes = max(1, max_recommended_scopes)

    def _highest_risk(self, findings: Iterable[ScopeFinding]) -> ScopeRisk:
        best = ScopeRisk.LOW
        for finding in findings:
            if _RISK_ORDER[finding.risk] > _RISK_ORDER[best]:
                best = finding.risk
        return best

    def audit_grant(self, grant: OAuthGrant) -> GrantAuditResult:
        """Evaluate a single OAuth grant and return prioritized findings."""
        granted = sorted({scope.strip() for scope in grant.granted_scopes if scope.strip()})
        used = {scope.strip().lower() for scope in grant.observed_used_scopes if scope.strip()}
        unused = tuple(scope for scope in granted if grant.observed_used_scopes and scope.lower() not in used)

        findings: list[ScopeFinding] = []
        score = 0.0

        for scope in granted:
            risk = classify_scope_risk(scope)
            is_wildcard = scope == "*" or scope.endswith(".*") or scope.endswith(":*")
            is_unused = scope in unused

            if is_wildcard:
                findings.append(
                    ScopeFinding(
                        scope=scope,
                        risk=ScopeRisk.CRITICAL,
                        issue="Wildcard scope grants unrestricted broad access.",
                        recommendation="Replace wildcard grant with explicit minimal resource scopes.",
                    )
                )
                score += _RISK_WEIGHTS[ScopeRisk.CRITICAL]
            elif risk in {ScopeRisk.CRITICAL, ScopeRisk.HIGH}:
                findings.append(
                    ScopeFinding(
                        scope=scope,
                        risk=risk,
                        issue=f"High-privilege scope granted to {grant.app_name}.",
                        recommendation="Confirm business justification and narrow to read-only if feasible.",
                    )
                )
                score += _RISK_WEIGHTS[risk]

            if is_unused and risk in {ScopeRisk.MEDIUM, ScopeRisk.HIGH, ScopeRisk.CRITICAL}:
                findings.append(
                    ScopeFinding(
                        scope=scope,
                        risk=risk,
                        issue="Elevated scope has not been observed in active usage telemetry.",
                        recommendation="Revoke unused scope during next access recertification.",
                    )
                )
                score += 10.0

        if not grant.is_internal and not grant.publisher_verified:
            has_elevated = any(
                classify_scope_risk(scope) in {ScopeRisk.HIGH, ScopeRisk.CRITICAL} for scope in granted
            )
            penalty_risk = ScopeRisk.HIGH if has_elevated else ScopeRisk.MEDIUM
            findings.append(
                ScopeFinding(
                    scope="<app-publisher>",
                    risk=penalty_risk,
                    issue="External OAuth application lacks publisher verification.",
                    recommendation="Require vendor verification and security review before renewal.",
                )
            )
            score += 20.0 if has_elevated else 10.0

        if grant.offline_access or any(s.lower() == "offline_access" for s in granted):
            findings.append(
                ScopeFinding(
                    scope="offline_access",
                    risk=ScopeRisk.MEDIUM,
                    issue="Persistent refresh token access allows ongoing off-session API calls.",
                    recommendation="Apply shorter refresh token lifetime and conditional access policies.",
                )
            )
            score += 8.0

        if len(granted) > self.max_recommended_scopes:
            findings.append(
                ScopeFinding(
                    scope="<scope-count>",
                    risk=ScopeRisk.MEDIUM,
                    issue=f"Grant bundles {len(granted)} scopes (recommended max {self.max_recommended_scopes}).",
                    recommendation="Split permissions across least-privilege application roles.",
                )
            )
            score += 6.0

        bounded_score = max(0.0, min(100.0, score))
        return GrantAuditResult(
            grant_id=grant.grant_id,
            app_name=grant.app_name,
            principal=grant.principal,
            risk_score=bounded_score,
            highest_risk=self._highest_risk(findings),
            unused_scopes=unused,
            findings=tuple(findings),
        )

    def audit_all(self, grants: Iterable[OAuthGrant]) -> list[GrantAuditResult]:
        """Audit multiple OAuth grants and return results sorted by risk score descending."""
        results = [self.audit_grant(grant) for grant in grants]
        results.sort(key=lambda item: (-item.risk_score, item.app_name, item.grant_id))
        return results
