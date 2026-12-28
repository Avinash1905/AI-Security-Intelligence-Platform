"""Service-account credential and API key rotation compliance tracker."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Iterable


class RotationState(str, Enum):
    """Lifecycle compliance state for a service-account key."""

    COMPLIANT = "compliant"
    DUE_SOON = "due_soon"
    OVERDUE = "overdue"
    EXPIRED = "expired"
    UNUSED = "unused"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class ServiceAccountKey:
    """Metadata describing a service-account key without storing secret material."""

    key_id: str
    service_account: str
    owner_team: str
    created_at: datetime
    last_used_at: datetime | None = None
    expires_at: datetime | None = None
    revoked: bool = False
    environment: str = "production"


@dataclass(frozen=True, slots=True)
class KeyRotationStatus:
    """Computed rotation assessment for a single service-account key."""

    key_id: str
    service_account: str
    owner_team: str
    state: RotationState
    age_days: int
    days_until_rotation: int
    recommended_action: str
    next_rotation_date: datetime

    def to_dict(self) -> dict[str, Any]:
        """Serialize assessment to a JSON-compatible dictionary."""
        return {
            "key_id": self.key_id,
            "service_account": self.service_account,
            "owner_team": self.owner_team,
            "state": self.state.value,
            "age_days": self.age_days,
            "days_until_rotation": self.days_until_rotation,
            "recommended_action": self.recommended_action,
            "next_rotation_date": self.next_rotation_date.isoformat(),
        }


@dataclass(frozen=True, slots=True)
class RotationPolicy:
    """Configurable key-age thresholds controlling rotation compliance."""

    max_age_days: int = 90
    warning_window_days: int = 14
    unused_threshold_days: int = 30

    def __post_init__(self) -> None:
        if self.max_age_days <= 0:
            raise ValueError("max_age_days must be positive")
        if self.warning_window_days < 0:
            raise ValueError("warning_window_days must be non-negative")
        if self.unused_threshold_days <= 0:
            raise ValueError("unused_threshold_days must be positive")


@dataclass(frozen=True, slots=True)
class ComplianceReport:
    """Organization-wide rotation compliance metrics and key statuses."""

    total_keys: int
    active_keys: int
    compliance_ratio: float
    counts_by_state: dict[str, int]
    statuses: tuple[KeyRotationStatus, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize compliance report to a dictionary."""
        return {
            "total_keys": self.total_keys,
            "active_keys": self.active_keys,
            "compliance_ratio": round(self.compliance_ratio, 4),
            "counts_by_state": dict(self.counts_by_state),
            "statuses": [s.to_dict() for s in self.statuses],
        }


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _days_between(start: datetime, end: datetime) -> int:
    return int((_to_utc(end) - _to_utc(start)).total_seconds() // 86_400)


class KeyRotationTracker:
    """Evaluate service-account key inventories against a rotation policy."""

    def __init__(self, policy: RotationPolicy | None = None) -> None:
        self.policy = policy or RotationPolicy()

    def evaluate_key(self, key: ServiceAccountKey, *, now: datetime | None = None) -> KeyRotationStatus:
        """Compute compliance state and recommended action for a single key."""
        reference = _to_utc(now if now is not None else datetime.now(timezone.utc))
        created = _to_utc(key.created_at)
        age_days = max(0, _days_between(created, reference))
        rotation_due = created + timedelta(days=self.policy.max_age_days)
        if key.expires_at is not None:
            expires_utc = _to_utc(key.expires_at)
            if expires_utc < rotation_due:
                rotation_due = expires_utc
        days_remaining = _days_between(reference, rotation_due)

        if key.revoked:
            return KeyRotationStatus(
                key_id=key.key_id,
                service_account=key.service_account,
                owner_team=key.owner_team,
                state=RotationState.REVOKED,
                age_days=age_days,
                days_until_rotation=0,
                recommended_action="No action required; confirm key is removed from active configs.",
                next_rotation_date=rotation_due,
            )

        if key.expires_at is not None and reference >= _to_utc(key.expires_at):
            return KeyRotationStatus(
                key_id=key.key_id,
                service_account=key.service_account,
                owner_team=key.owner_team,
                state=RotationState.EXPIRED,
                age_days=age_days,
                days_until_rotation=days_remaining,
                recommended_action="Revoke expired key and replace with short-lived workload identity.",
                next_rotation_date=rotation_due,
            )

        if age_days >= self.policy.max_age_days:
            return KeyRotationStatus(
                key_id=key.key_id,
                service_account=key.service_account,
                owner_team=key.owner_team,
                state=RotationState.OVERDUE,
                age_days=age_days,
                days_until_rotation=days_remaining,
                recommended_action="Issue replacement key, roll out to consumers, and revoke old key.",
                next_rotation_date=rotation_due,
            )

        if key.last_used_at is None and age_days >= self.policy.unused_threshold_days:
            return KeyRotationStatus(
                key_id=key.key_id,
                service_account=key.service_account,
                owner_team=key.owner_team,
                state=RotationState.UNUSED,
                age_days=age_days,
                days_until_rotation=days_remaining,
                recommended_action="Disable and delete unused key after confirming with owner team.",
                next_rotation_date=rotation_due,
            )

        if key.last_used_at is not None and _days_between(key.last_used_at, reference) >= self.policy.unused_threshold_days:
            return KeyRotationStatus(
                key_id=key.key_id,
                service_account=key.service_account,
                owner_team=key.owner_team,
                state=RotationState.UNUSED,
                age_days=age_days,
                days_until_rotation=days_remaining,
                recommended_action="Investigate dormant key and revoke if no longer required.",
                next_rotation_date=rotation_due,
            )

        if days_remaining <= self.policy.warning_window_days:
            return KeyRotationStatus(
                key_id=key.key_id,
                service_account=key.service_account,
                owner_team=key.owner_team,
                state=RotationState.DUE_SOON,
                age_days=age_days,
                days_until_rotation=days_remaining,
                recommended_action=f"Schedule key rotation within {max(0, days_remaining)} days.",
                next_rotation_date=rotation_due,
            )

        return KeyRotationStatus(
            key_id=key.key_id,
            service_account=key.service_account,
            owner_team=key.owner_team,
            state=RotationState.COMPLIANT,
            age_days=age_days,
            days_until_rotation=days_remaining,
            recommended_action="Maintain scheduled rotation cadence.",
            next_rotation_date=rotation_due,
        )

    def generate_report(
        self,
        keys: Iterable[ServiceAccountKey],
        *,
        now: datetime | None = None,
    ) -> ComplianceReport:
        """Evaluate all keys and compile a rotation compliance report."""
        reference = _to_utc(now if now is not None else datetime.now(timezone.utc))
        statuses = [self.evaluate_key(key, now=reference) for key in keys]
        counts: Counter[str] = Counter(status.state.value for status in statuses)
        active = [s for s in statuses if s.state is not RotationState.REVOKED]
        compliant = sum(1 for s in active if s.state in {RotationState.COMPLIANT, RotationState.DUE_SOON})
        ratio = (compliant / len(active)) if active else 1.0
        state_map = {state.value: counts.get(state.value, 0) for state in RotationState}
        return ComplianceReport(
            total_keys=len(statuses),
            active_keys=len(active),
            compliance_ratio=ratio,
            counts_by_state=state_map,
            statuses=tuple(statuses),
        )
