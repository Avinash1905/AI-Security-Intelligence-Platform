"""Identity hygiene checker for stale accounts and MFA coverage gaps."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable


class HygieneIssueKind(str, Enum):
    """Categories of identity hygiene findings."""

    STALE_ACCOUNT = "stale_account"
    NEVER_USED = "never_used"
    MFA_MISSING_PRIVILEGED = "mfa_missing_privileged"
    MFA_MISSING_STANDARD = "mfa_missing_standard"
    PASSWORD_EXPIRED = "password_expired"


class FindingSeverity(str, Enum):
    """Severity assigned to a hygiene finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class AccountRecord:
    """Snapshot of a user or admin account evaluated for hygiene gaps."""

    account_id: str
    username: str
    created_at: datetime
    last_login_at: datetime | None
    enabled: bool = True
    is_privileged: bool = False
    mfa_enabled: bool = False
    password_last_changed_at: datetime | None = None
    department: str = "general"


@dataclass(frozen=True, slots=True)
class HygieneFinding:
    """Actionable hygiene issue detected on an account."""

    account_id: str
    username: str
    kind: HygieneIssueKind
    severity: FindingSeverity
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a JSON-compatible dictionary."""
        return {
            "account_id": self.account_id,
            "username": self.username,
            "kind": self.kind.value,
            "severity": self.severity.value,
            "detail": self.detail,
            "remediation": self.remediation,
        }


@dataclass(frozen=True, slots=True)
class HygieneSummary:
    """Aggregate metrics across all evaluated enabled accounts."""

    evaluated_accounts: int
    skipped_disabled: int
    mfa_coverage_ratio: float
    finding_counts: dict[str, int]
    findings: tuple[HygieneFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary metrics and findings to a dictionary."""
        return {
            "evaluated_accounts": self.evaluated_accounts,
            "skipped_disabled": self.skipped_disabled,
            "mfa_coverage_ratio": round(self.mfa_coverage_ratio, 4),
            "finding_counts": dict(self.finding_counts),
            "findings": [f.to_dict() for f in self.findings],
        }


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _days_since(moment: datetime, reference: datetime) -> int:
    delta = reference - _to_utc(moment)
    return max(0, int(delta.total_seconds() // 86_400))


class IdentityHygieneChecker:
    """Evaluate account inventories for staleness, unused profiles, and MFA gaps."""

    def __init__(
        self,
        *,
        stale_days: int = 90,
        privileged_stale_days: int = 45,
        never_used_grace_days: int = 14,
        max_password_age_days: int = 180,
    ) -> None:
        if stale_days <= 0 or privileged_stale_days <= 0:
            raise ValueError("Staleness thresholds must be positive")
        self.stale_days = stale_days
        self.privileged_stale_days = privileged_stale_days
        self.never_used_grace_days = max(0, never_used_grace_days)
        self.max_password_age_days = max_password_age_days

    def check_account(self, account: AccountRecord, *, now: datetime | None = None) -> list[HygieneFinding]:
        """Run all hygiene checks against a single enabled account."""
        if not account.enabled:
            return []

        reference = _to_utc(now if now is not None else datetime.now(timezone.utc))
        findings: list[HygieneFinding] = []

        if not account.mfa_enabled:
            if account.is_privileged:
                findings.append(
                    HygieneFinding(
                        account_id=account.account_id,
                        username=account.username,
                        kind=HygieneIssueKind.MFA_MISSING_PRIVILEGED,
                        severity=FindingSeverity.CRITICAL,
                        detail="Privileged account lacks multi-factor authentication.",
                        remediation="Enforce hardware-backed MFA or suspend privileged role assignment.",
                    )
                )
            else:
                findings.append(
                    HygieneFinding(
                        account_id=account.account_id,
                        username=account.username,
                        kind=HygieneIssueKind.MFA_MISSING_STANDARD,
                        severity=FindingSeverity.HIGH,
                        detail="Standard user account is not enrolled in MFA.",
                        remediation="Require MFA enrollment at next sign-in.",
                    )
                )

        if account.last_login_at is None:
            age = _days_since(account.created_at, reference)
            if age >= self.never_used_grace_days:
                findings.append(
                    HygieneFinding(
                        account_id=account.account_id,
                        username=account.username,
                        kind=HygieneIssueKind.NEVER_USED,
                        severity=FindingSeverity.HIGH if account.is_privileged else FindingSeverity.MEDIUM,
                        detail=f"Account provisioned {age} days ago has never signed in.",
                        remediation="Verify ownership and disable or deprovision if unneeded.",
                    )
                )
        else:
            inactive_days = _days_since(account.last_login_at, reference)
            threshold = self.privileged_stale_days if account.is_privileged else self.stale_days
            if inactive_days >= threshold:
                findings.append(
                    HygieneFinding(
                        account_id=account.account_id,
                        username=account.username,
                        kind=HygieneIssueKind.STALE_ACCOUNT,
                        severity=FindingSeverity.HIGH if account.is_privileged else FindingSeverity.MEDIUM,
                        detail=f"No sign-in recorded for {inactive_days} days (threshold {threshold}).",
                        remediation="Disable account and revoke active sessions pending owner review.",
                    )
                )

        if account.password_last_changed_at is not None and self.max_password_age_days > 0:
            pw_age = _days_since(account.password_last_changed_at, reference)
            if pw_age >= self.max_password_age_days:
                findings.append(
                    HygieneFinding(
                        account_id=account.account_id,
                        username=account.username,
                        kind=HygieneIssueKind.PASSWORD_EXPIRED,
                        severity=FindingSeverity.LOW if account.mfa_enabled else FindingSeverity.MEDIUM,
                        detail=f"Password age is {pw_age} days (limit {self.max_password_age_days}).",
                        remediation="Rotate credential and ensure MFA remains enforced.",
                    )
                )

        return findings

    def audit(self, accounts: Iterable[AccountRecord], *, now: datetime | None = None) -> HygieneSummary:
        """Audit an inventory of accounts and return an aggregated hygiene summary."""
        reference = _to_utc(now if now is not None else datetime.now(timezone.utc))
        evaluated = 0
        disabled = 0
        mfa_ok = 0
        counts: dict[str, int] = {kind.value: 0 for kind in HygieneIssueKind}
        all_findings: list[HygieneFinding] = []

        for account in accounts:
            if not account.enabled:
                disabled += 1
                continue
            evaluated += 1
            if account.mfa_enabled:
                mfa_ok += 1
            account_findings = self.check_account(account, now=reference)
            for finding in account_findings:
                counts[finding.kind.value] += 1
                all_findings.append(finding)

        coverage = (mfa_ok / evaluated) if evaluated > 0 else 1.0
        return HygieneSummary(
            evaluated_accounts=evaluated,
            skipped_disabled=disabled,
            mfa_coverage_ratio=coverage,
            finding_counts=counts,
            findings=tuple(all_findings),
        )
