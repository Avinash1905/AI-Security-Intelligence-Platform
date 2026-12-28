"""Core principal, session, authentication event, and risk signal models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def ensure_utc(dt: datetime) -> datetime:
    """Normalize naive or offset-aware datetimes to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def clamp_score(value: float, low: float = 0.0, high: float = 100.0) -> float:
    """Clamp a numeric risk score into the bounded `[low, high]` interval."""
    return round(max(low, min(high, value)), 2)


class RiskLevel(str, Enum):
    """Categorical risk tiers derived from normalized 0-100 risk scores."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RISK_RANK[self]

    @classmethod
    def from_score(cls, score: float) -> "RiskLevel":
        if score >= 80.0:
            return cls.CRITICAL
        if score >= 60.0:
            return cls.HIGH
        if score >= 30.0:
            return cls.MEDIUM
        return cls.LOW


_RISK_RANK: dict[RiskLevel, int] = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}


class PrincipalType(str, Enum):
    """High-level classification of an identity principal."""

    HUMAN = "human"
    SERVICE_ACCOUNT = "service_account"
    WORKLOAD = "workload"
    ADMIN = "admin"
    EXTERNAL = "external"


@dataclass(frozen=True)
class Principal:
    """Identity record representing a human user, admin, or non-human account."""

    principal_id: str
    username: str
    principal_type: PrincipalType = PrincipalType.HUMAN
    email: str = ""
    department: str = ""
    roles: tuple[str, ...] = ()
    mfa_enabled: bool = False
    is_active: bool = True
    is_privileged: bool = False
    created_at: datetime | None = None
    last_login_at: datetime | None = None
    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_non_human(self) -> bool:
        return self.principal_type in {PrincipalType.SERVICE_ACCOUNT, PrincipalType.WORKLOAD}

    def to_dict(self) -> dict[str, Any]:
        return {
            "principal_id": self.principal_id,
            "username": self.username,
            "principal_type": self.principal_type.value,
            "email": self.email,
            "department": self.department,
            "roles": list(self.roles),
            "mfa_enabled": self.mfa_enabled,
            "is_active": self.is_active,
            "is_privileged": self.is_privileged,
            "created_at": ensure_utc(self.created_at).isoformat() if self.created_at else None,
            "last_login_at": ensure_utc(self.last_login_at).isoformat() if self.last_login_at else None,
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class SessionContext:
    """Attributes describing an active or recently observed identity session."""

    session_id: str
    principal_id: str
    started_at: datetime
    last_seen_at: datetime
    source_ip: str
    user_agent: str = ""
    country: str = ""
    latitude: float | None = None
    longitude: float | None = None
    mfa_verified: bool = False
    device_id: str = ""
    token_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def duration_minutes(self) -> float:
        delta = ensure_utc(self.last_seen_at) - ensure_utc(self.started_at)
        return max(0.0, delta.total_seconds() / 60.0)


@dataclass(frozen=True)
class AuthEvent:
    """Normalized authentication or authorization telemetry event."""

    event_id: str
    principal_id: str
    timestamp: datetime
    source_ip: str
    action: str = "login"
    outcome: str = "success"
    country: str = ""
    latitude: float | None = None
    longitude: float | None = None
    mfa_used: bool = False
    user_agent: str = ""
    device_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def succeeded(self) -> bool:
        return self.outcome.strip().lower() in {"success", "succeeded", "allow", "allowed"}


@dataclass(frozen=True)
class RiskSignal:
    """Single defensive risk indicator emitted by an identity analyzer."""

    signal_id: str
    category: str
    principal_id: str
    score: float
    summary: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    level: RiskLevel = field(init=False)
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def __post_init__(self) -> None:
        clamped = clamp_score(self.score)
        object.__setattr__(self, "score", clamped)
        object.__setattr__(self, "level", RiskLevel.from_score(clamped))

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "category": self.category,
            "principal_id": self.principal_id,
            "score": self.score,
            "level": self.level.value,
            "summary": self.summary,
            "timestamp": ensure_utc(self.timestamp).isoformat(),
            "evidence": dict(self.evidence),
            "remediation": self.remediation,
        }


@dataclass
class IdentityAuditResult:
    """Container for risk signals produced by one identity security analyzer."""

    analyzer: str
    signals: list[RiskSignal] = field(default_factory=list)
    inspected_count: int = 0

    def max_score(self) -> float:
        return max((s.score for s in self.signals), default=0.0)

    def signals_for(self, principal_id: str) -> list[RiskSignal]:
        return [s for s in self.signals if s.principal_id == principal_id]

    def summary(self) -> dict[str, Any]:
        by_level = {lvl.value: 0 for lvl in RiskLevel}
        for sig in self.signals:
            by_level[sig.level.value] += 1
        return {
            "analyzer": self.analyzer,
            "inspected_count": self.inspected_count,
            "total_signals": len(self.signals),
            "max_score": self.max_score(),
            "by_level": by_level,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "signals": [s.to_dict() for s in self.signals],
        }
