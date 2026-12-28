"""SLA deadline tracker and MTTD/MTTA/MTTC/MTTR calculator."""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from aisip.response.base import SeverityLevel


def _ensure_utc(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


@dataclass(frozen=True)
class SLAPolicy:
    """Target response durations (minutes) for a given incident severity."""

    severity: SeverityLevel
    acknowledge_minutes: int
    contain_minutes: int
    resolve_minutes: int


DEFAULT_SLA_POLICIES: dict[SeverityLevel, SLAPolicy] = {
    SeverityLevel.CRITICAL: SLAPolicy(SeverityLevel.CRITICAL, 15, 60, 240),
    SeverityLevel.HIGH: SLAPolicy(SeverityLevel.HIGH, 30, 240, 720),
    SeverityLevel.MEDIUM: SLAPolicy(SeverityLevel.MEDIUM, 120, 720, 2880),
    SeverityLevel.LOW: SLAPolicy(SeverityLevel.LOW, 480, 2880, 10080),
    SeverityLevel.INFO: SLAPolicy(SeverityLevel.INFO, 1440, 5760, 20160),
}


@dataclass(frozen=True)
class PauseWindow:
    """Interval excluded from active SLA elapsed time (e.g. awaiting vendor)."""

    start: datetime
    end: datetime
    reason: str = ""

    def __post_init__(self) -> None:
        s = _ensure_utc(self.start)
        e = _ensure_utc(self.end)
        assert s is not None and e is not None
        if e < s:
            raise ValueError("PauseWindow end must not precede start")
        object.__setattr__(self, "start", s)
        object.__setattr__(self, "end", e)

    def overlap_minutes(self, start: datetime, end: datetime) -> float:
        ov_start = max(start, self.start)
        ov_end = min(end, self.end)
        if ov_end <= ov_start:
            return 0.0
        return (ov_end - ov_start).total_seconds() / 60.0


@dataclass
class IncidentTimestamps:
    """Key lifecycle timestamps tracked for SLA evaluation."""

    incident_id: str
    severity: SeverityLevel
    occurred_at: datetime | None = None
    detected_at: datetime | None = None
    acknowledged_at: datetime | None = None
    contained_at: datetime | None = None
    resolved_at: datetime | None = None
    pauses: list[PauseWindow] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.occurred_at = _ensure_utc(self.occurred_at)
        self.detected_at = _ensure_utc(self.detected_at)
        self.acknowledged_at = _ensure_utc(self.acknowledged_at)
        self.contained_at = _ensure_utc(self.contained_at)
        self.resolved_at = _ensure_utc(self.resolved_at)


@dataclass(frozen=True)
class MetricStat:
    """Summary distribution for a response-time metric (in minutes)."""

    count: int
    mean: float
    median: float
    p95: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "mean_minutes": round(self.mean, 2),
            "median_minutes": round(self.median, 2),
            "p95_minutes": round(self.p95, 2),
        }


@dataclass(frozen=True)
class SLAEvaluation:
    """Per-incident SLA compliance status and elapsed durations."""

    incident_id: str
    severity: SeverityLevel
    mttd_minutes: float | None
    mtta_minutes: float | None
    mttc_minutes: float | None
    mttr_minutes: float | None
    acknowledge_breached: bool
    contain_breached: bool
    resolve_breached: bool
    acknowledge_remaining_minutes: float | None
    contain_remaining_minutes: float | None
    resolve_remaining_minutes: float | None

    @property
    def any_breach(self) -> bool:
        return self.acknowledge_breached or self.contain_breached or self.resolve_breached

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "severity": self.severity.label,
            "mttd_minutes": None if self.mttd_minutes is None else round(self.mttd_minutes, 2),
            "mtta_minutes": None if self.mtta_minutes is None else round(self.mtta_minutes, 2),
            "mttc_minutes": None if self.mttc_minutes is None else round(self.mttc_minutes, 2),
            "mttr_minutes": None if self.mttr_minutes is None else round(self.mttr_minutes, 2),
            "acknowledge_breached": self.acknowledge_breached,
            "contain_breached": self.contain_breached,
            "resolve_breached": self.resolve_breached,
            "any_breach": self.any_breach,
        }


@dataclass(frozen=True)
class SLAMetricsReport:
    """Aggregate SLA compliance and response-time metrics across incidents."""

    total_incidents: int
    compliant_incidents: int
    compliance_rate: float
    mttd: MetricStat
    mtta: MetricStat
    mttc: MetricStat
    mttr: MetricStat

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_incidents": self.total_incidents,
            "compliant_incidents": self.compliant_incidents,
            "compliance_rate": round(self.compliance_rate, 4),
            "mttd": self.mttd.to_dict(),
            "mtta": self.mtta.to_dict(),
            "mttc": self.mttc.to_dict(),
            "mttr": self.mttr.to_dict(),
        }


def _summarize(values: list[float]) -> MetricStat:
    if not values:
        return MetricStat(count=0, mean=0.0, median=0.0, p95=0.0)
    return MetricStat(
        count=len(values),
        mean=statistics.fmean(values),
        median=statistics.median(values),
        p95=_percentile(values, 95.0),
    )


class SLATracker:
    """Evaluates per-incident SLA deadlines and computes aggregate metrics."""

    def __init__(self, policies: dict[SeverityLevel, SLAPolicy] | None = None) -> None:
        self.policies = dict(DEFAULT_SLA_POLICIES)
        if policies:
            self.policies.update(policies)
        self._records: dict[str, IncidentTimestamps] = {}

    def record(self, timestamps: IncidentTimestamps) -> None:
        self._records[timestamps.incident_id] = timestamps

    @staticmethod
    def _active_minutes(
        start: datetime | None, end: datetime | None, pauses: list[PauseWindow]
    ) -> float | None:
        if start is None or end is None:
            return None
        raw = max(0.0, (end - start).total_seconds() / 60.0)
        paused = sum(window.overlap_minutes(start, end) for window in pauses)
        return max(0.0, raw - paused)

    def evaluate(
        self, timestamps: IncidentTimestamps, *, now: datetime | None = None
    ) -> SLAEvaluation:
        """Evaluate SLA status for one incident using ``now`` for open milestones."""
        policy = self.policies[timestamps.severity]
        ref = _ensure_utc(now) or datetime.now(timezone.utc)

        mttd = self._active_minutes(timestamps.occurred_at, timestamps.detected_at, [])
        mtta = self._active_minutes(
            timestamps.detected_at, timestamps.acknowledged_at, timestamps.pauses
        )
        mttc = self._active_minutes(
            timestamps.detected_at, timestamps.contained_at, timestamps.pauses
        )
        mttr = self._active_minutes(
            timestamps.detected_at, timestamps.resolved_at, timestamps.pauses
        )

        def check(actual: float | None, target: int) -> tuple[bool, float | None]:
            if timestamps.detected_at is None:
                return False, None
            elapsed = (
                actual
                if actual is not None
                else self._active_minutes(timestamps.detected_at, ref, timestamps.pauses) or 0.0
            )
            return elapsed > target, target - elapsed

        ack_breach, ack_rem = check(mtta, policy.acknowledge_minutes)
        con_breach, con_rem = check(mttc, policy.contain_minutes)
        res_breach, res_rem = check(mttr, policy.resolve_minutes)

        return SLAEvaluation(
            incident_id=timestamps.incident_id,
            severity=timestamps.severity,
            mttd_minutes=mttd,
            mtta_minutes=mtta,
            mttc_minutes=mttc,
            mttr_minutes=mttr,
            acknowledge_breached=ack_breach,
            contain_breached=con_breach,
            resolve_breached=res_breach,
            acknowledge_remaining_minutes=ack_rem,
            contain_remaining_minutes=con_rem,
            resolve_remaining_minutes=res_rem,
        )

    def deadline_for(self, incident_id: str, milestone: str) -> datetime | None:
        """Return nominal UTC deadline (without pauses) for a named milestone."""
        rec = self._records.get(incident_id)
        if rec is None or rec.detected_at is None:
            return None
        policy = self.policies[rec.severity]
        mapping = {
            "acknowledge": policy.acknowledge_minutes,
            "contain": policy.contain_minutes,
            "resolve": policy.resolve_minutes,
        }
        if milestone not in mapping:
            raise ValueError(f"Unknown SLA milestone: {milestone}")
        return rec.detected_at + timedelta(minutes=mapping[milestone])

    def aggregate_report(self, *, now: datetime | None = None) -> SLAMetricsReport:
        """Compute aggregate MTTD/MTTA/MTTC/MTTR statistics and compliance rate."""
        evaluations = [self.evaluate(rec, now=now) for rec in self._records.values()]
        total = len(evaluations)
        compliant = sum(1 for item in evaluations if not item.any_breach)
        rate = compliant / total if total else 1.0

        return SLAMetricsReport(
            total_incidents=total,
            compliant_incidents=compliant,
            compliance_rate=rate,
            mttd=_summarize([e.mttd_minutes for e in evaluations if e.mttd_minutes is not None]),
            mtta=_summarize([e.mtta_minutes for e in evaluations if e.mtta_minutes is not None]),
            mttc=_summarize([e.mttc_minutes for e in evaluations if e.mttc_minutes is not None]),
            mttr=_summarize([e.mttr_minutes for e in evaluations if e.mttr_minutes is not None]),
        )
