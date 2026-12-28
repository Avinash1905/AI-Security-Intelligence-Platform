"""Defensive audit analyzer for suspicious privilege-escalation events."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable

from aisip.identity.base import IdentityAuditResult, RiskSignal, ensure_utc

_HIGH_PRIV_ROLE_KEYWORDS = (
    "admin",
    "owner",
    "superuser",
    "root",
    "security_officer",
    "billing_admin",
    "iam_manager",
)


@dataclass(frozen=True)
class PrivilegeChangeEvent:
    """Normalized audit record for a role or entitlement modification."""

    event_id: str
    timestamp: datetime
    actor_id: str
    target_id: str
    action: str
    role_or_permission: str
    approved: bool = False
    ticket_id: str = ""
    source_ip: str = ""
    metadata: dict[str, object] = field(default_factory=dict)

    @property
    def is_grant(self) -> bool:
        return self.action.strip().lower() in {"grant", "assign", "add_role", "attach_policy", "elevate"}

    @property
    def is_high_privilege(self) -> bool:
        lowered = self.role_or_permission.strip().lower()
        return any(keyword in lowered for keyword in _HIGH_PRIV_ROLE_KEYWORDS)


class PrivilegeEscalationAuditor:
    """Inspect privilege-change audit trails for policy violations and anomalies."""

    analyzer_name = "privilege-escalation-auditor"

    def __init__(
        self,
        business_hours_utc: tuple[int, int] = (7, 20),
        burst_window_minutes: int = 30,
        burst_threshold: int = 3,
        authorized_approvers: frozenset[str] = frozenset(),
    ) -> None:
        self.business_start, self.business_end = business_hours_utc
        self.burst_window = timedelta(minutes=burst_window_minutes)
        self.burst_threshold = burst_threshold
        self.authorized_approvers = authorized_approvers

    def _is_off_hours(self, ts: datetime) -> bool:
        utc_ts = ensure_utc(ts)
        return utc_ts.weekday() >= 5 or not (self.business_start <= utc_ts.hour < self.business_end)

    def _score_event(self, event: PrivilegeChangeEvent) -> tuple[float, list[str]]:
        score = 20.0
        reasons: list[str] = []

        if event.actor_id == event.target_id:
            score += 40.0
            reasons.append("self_elevation")
        if event.is_high_privilege:
            score += 25.0
            reasons.append("high_privilege_role")
        if not event.approved and not event.ticket_id:
            score += 20.0
            reasons.append("missing_approval_or_ticket")
        if self.authorized_approvers and event.actor_id not in self.authorized_approvers:
            score += 15.0
            reasons.append("unauthorized_grantor")
        if self._is_off_hours(event.timestamp):
            score += 10.0
            reasons.append("off_hours_change")

        return min(100.0, score), reasons

    def _detect_bursts(self, grants: list[PrivilegeChangeEvent]) -> list[RiskSignal]:
        by_target: dict[str, list[PrivilegeChangeEvent]] = defaultdict(list)
        for event in grants:
            by_target[event.target_id].append(event)

        signals: list[RiskSignal] = []
        for target_id, items in by_target.items():
            ordered = sorted(items, key=lambda e: ensure_utc(e.timestamp))
            left = 0
            flagged_ids: set[str] = set()
            for right, curr in enumerate(ordered):
                curr_ts = ensure_utc(curr.timestamp)
                while curr_ts - ensure_utc(ordered[left].timestamp) > self.burst_window:
                    left += 1
                window_size = right - left + 1
                if window_size >= self.burst_threshold and curr.event_id not in flagged_ids:
                    flagged_ids.add(curr.event_id)
                    roles = sorted({e.role_or_permission for e in ordered[left : right + 1]})
                    signals.append(
                        RiskSignal(
                            signal_id=f"ID-PRIVESC-BURST-{curr.event_id}",
                            category="privilege_escalation_burst",
                            principal_id=target_id,
                            score=min(100.0, 55.0 + 10.0 * (window_size - self.burst_threshold)),
                            summary=f"Target received {window_size} privilege grants within {int(self.burst_window.total_seconds() // 60)} min.",
                            timestamp=curr_ts,
                            evidence={
                                "window_count": window_size,
                                "roles": roles,
                                "actors": sorted({e.actor_id for e in ordered[left : right + 1]}),
                            },
                            remediation="Review recent role changes against change-management tickets and revert unapproved grants.",
                        )
                    )
        return signals

    def analyze(self, events: Iterable[PrivilegeChangeEvent]) -> IdentityAuditResult:
        """Audit privilege-change events and return structured risk signals."""
        all_events = list(events)
        result = IdentityAuditResult(analyzer=self.analyzer_name, inspected_count=len(all_events))
        grants = [event for event in all_events if event.is_grant]

        for event in grants:
            score, reasons = self._score_event(event)
            if not reasons:
                continue
            if score < 35.0:
                continue
            result.signals.append(
                RiskSignal(
                    signal_id=f"ID-PRIVESC-{event.event_id}",
                    category="privilege_escalation",
                    principal_id=event.target_id,
                    score=score,
                    summary=(
                        f"Privilege grant '{event.role_or_permission}' by '{event.actor_id}' "
                        f"flagged for: {', '.join(reasons)}."
                    ),
                    timestamp=ensure_utc(event.timestamp),
                    evidence={
                        "actor_id": event.actor_id,
                        "target_id": event.target_id,
                        "role_or_permission": event.role_or_permission,
                        "approved": event.approved,
                        "ticket_id": event.ticket_id,
                        "reasons": reasons,
                    },
                    remediation="Enforce peer-reviewed just-in-time elevation and revoke unauthorized assignments.",
                )
            )

        result.signals.extend(self._detect_bursts(grants))
        return result
