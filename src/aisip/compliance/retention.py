"""Data retention policy evaluator and legal-hold protection engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


class DispositionAction(str, Enum):
    """Lifecycle disposition assigned to a data record during evaluation."""

    RETAIN = "retain"
    ARCHIVE = "archive"
    PURGE = "purge"
    HOLD_LOCKED = "hold_locked"


@dataclass(frozen=True)
class RetentionPolicy:
    """Retention window defining hot retention, archive tier, and final purge."""

    name: str
    data_class: str
    hot_days: int
    archive_days: int = 0
    purge_after_archive: bool = True
    description: str = ""

    def __post_init__(self) -> None:
        if self.hot_days < 0 or self.archive_days < 0:
            raise ValueError("Retention day windows must be non-negative")

    @property
    def total_days(self) -> int:
        return self.hot_days + self.archive_days


@dataclass(frozen=True)
class LegalHold:
    """Active preservation order preventing archival deletion or purging."""

    hold_id: str
    reason: str
    owner: str
    created_at: datetime = field(default_factory=_utc_now)
    record_ids: frozenset[str] = field(default_factory=frozenset)
    data_classes: frozenset[str] = field(default_factory=frozenset)
    tags: frozenset[str] = field(default_factory=frozenset)
    active: bool = True

    def matches(self, record: DataRecord) -> bool:
        if not self.active:
            return False
        if record.record_id in self.record_ids:
            return True
        if record.data_class in self.data_classes:
            return True
        return bool(self.tags.intersection(record.tags))


@dataclass(frozen=True)
class DataRecord:
    """Metadata descriptor for a stored telemetry, alert, or audit record."""

    record_id: str
    data_class: str
    created_at: datetime
    size_bytes: int = 0
    tags: frozenset[str] = field(default_factory=frozenset)
    archived: bool = False


@dataclass(frozen=True)
class RetentionDecision:
    """Outcome of applying retention policies and legal holds to one record."""

    record_id: str
    data_class: str
    action: DispositionAction
    age_days: float
    policy_name: str | None
    hold_ids: tuple[str, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "data_class": self.data_class,
            "action": self.action.value,
            "age_days": round(self.age_days, 2),
            "policy_name": self.policy_name,
            "hold_ids": list(self.hold_ids),
            "reason": self.reason,
        }


DEFAULT_RETENTION_POLICIES: tuple[RetentionPolicy, ...] = (
    RetentionPolicy(
        name="audit-logs-7y",
        data_class="audit_log",
        hot_days=365,
        archive_days=2190,
        description="Immutable security audit trails retained 7 years total.",
    ),
    RetentionPolicy(
        name="alerts-2y",
        data_class="alert",
        hot_days=180,
        archive_days=550,
        description="Detection alerts kept hot for 6 months and archived for 18 months.",
    ),
    RetentionPolicy(
        name="raw-telemetry-1y",
        data_class="telemetry",
        hot_days=30,
        archive_days=335,
        description="Raw network/host telemetry tiered after 30 days, purged after 1 year.",
    ),
    RetentionPolicy(
        name="compliance-evidence-5y",
        data_class="evidence",
        hot_days=365,
        archive_days=1460,
        description="Sealed audit evidence kept 5 years total.",
    ),
)


class RetentionEngine:
    """Evaluates records against retention schedules and legal-hold orders."""

    def __init__(
        self,
        policies: tuple[RetentionPolicy, ...] | list[RetentionPolicy] = DEFAULT_RETENTION_POLICIES,
    ) -> None:
        self._policies: dict[str, RetentionPolicy] = {}
        self._holds: dict[str, LegalHold] = {}
        for policy in policies:
            self.register_policy(policy)

    def register_policy(self, policy: RetentionPolicy) -> None:
        """Add or replace the retention policy for ``policy.data_class``."""
        self._policies[policy.data_class] = policy

    def get_policy(self, data_class: str) -> RetentionPolicy | None:
        return self._policies.get(data_class)

    def place_hold(self, hold: LegalHold) -> None:
        """Register an active legal hold."""
        self._holds[hold.hold_id] = hold

    def release_hold(self, hold_id: str) -> bool:
        """Deactivate and release a legal hold if present."""
        hold = self._holds.get(hold_id)
        if hold is None or not hold.active:
            return False
        self._holds[hold_id] = LegalHold(
            hold_id=hold.hold_id,
            reason=hold.reason,
            owner=hold.owner,
            created_at=hold.created_at,
            record_ids=hold.record_ids,
            data_classes=hold.data_classes,
            tags=hold.tags,
            active=False,
        )
        return True

    def active_holds_for(self, record: DataRecord) -> list[LegalHold]:
        return [hold for hold in self._holds.values() if hold.matches(record)]

    def evaluate_record(
        self,
        record: DataRecord,
        *,
        as_of: datetime | None = None,
    ) -> RetentionDecision:
        """Return the retention disposition for a single ``DataRecord``."""
        now = _ensure_utc(as_of or _utc_now())
        created = _ensure_utc(record.created_at)
        age = max(timedelta(0), now - created)
        age_days = age.total_seconds() / 86400.0

        policy = self._policies.get(record.data_class)
        matching_holds = self.active_holds_for(record)
        hold_ids = tuple(sorted(h.hold_id for h in matching_holds))

        if matching_holds:
            return RetentionDecision(
                record_id=record.record_id,
                data_class=record.data_class,
                action=DispositionAction.HOLD_LOCKED,
                age_days=age_days,
                policy_name=policy.name if policy else None,
                hold_ids=hold_ids,
                reason=f"Preserved by active legal hold(s): {', '.join(hold_ids)}",
            )

        if policy is None:
            return RetentionDecision(
                record_id=record.record_id,
                data_class=record.data_class,
                action=DispositionAction.RETAIN,
                age_days=age_days,
                policy_name=None,
                hold_ids=(),
                reason=f"No policy configured for data class '{record.data_class}'; retaining safely.",
            )

        if age_days >= policy.total_days and policy.purge_after_archive:
            return RetentionDecision(
                record_id=record.record_id,
                data_class=record.data_class,
                action=DispositionAction.PURGE,
                age_days=age_days,
                policy_name=policy.name,
                hold_ids=(),
                reason=f"Exceeded total retention window ({policy.total_days}d).",
            )

        if age_days >= policy.hot_days and not record.archived and policy.archive_days > 0:
            return RetentionDecision(
                record_id=record.record_id,
                data_class=record.data_class,
                action=DispositionAction.ARCHIVE,
                age_days=age_days,
                policy_name=policy.name,
                hold_ids=(),
                reason=f"Exceeded hot retention window ({policy.hot_days}d); move to archive tier.",
            )

        return RetentionDecision(
            record_id=record.record_id,
            data_class=record.data_class,
            action=DispositionAction.RETAIN,
            age_days=age_days,
            policy_name=policy.name,
            hold_ids=(),
            reason="Within active retention window.",
        )

    def build_disposition_plan(
        self,
        records: list[DataRecord] | tuple[DataRecord, ...],
        *,
        as_of: datetime | None = None,
    ) -> dict[str, Any]:
        """Evaluate a batch of records and summarize storage/disposition counts."""
        decisions = [self.evaluate_record(rec, as_of=as_of) for rec in records]
        counts = {action.value: 0 for action in DispositionAction}
        bytes_by_action = {action.value: 0 for action in DispositionAction}
        for rec, dec in zip(records, decisions, strict=True):
            counts[dec.action.value] += 1
            bytes_by_action[dec.action.value] += rec.size_bytes
        return {
            "total_records": len(records),
            "counts": counts,
            "bytes_by_action": bytes_by_action,
            "decisions": [d.to_dict() for d in decisions],
        }
