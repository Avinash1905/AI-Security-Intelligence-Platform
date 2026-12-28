"""Ticket generation and SOC tier escalation router."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from typing import Any
from uuid import uuid4

from aisip.response.base import IncidentRecord, SeverityLevel, utc_now_iso


class EscalationTier(IntEnum):
    """Operational SOC escalation tiers."""

    L1_SOC = 1
    L2_IR = 2
    L3_INCIDENT_COMMAND = 3
    EXECUTIVE = 4


@dataclass(frozen=True)
class OnCallShift:
    """UTC on-call rotation slot for a team and escalation tier."""

    team: str
    tier: EscalationTier
    primary: str
    backup: str
    start_hour_utc: int = 0
    end_hour_utc: int = 24
    weekdays_only: bool = False

    def is_active(self, moment: datetime) -> bool:
        utc_moment = moment.astimezone(timezone.utc)
        if self.weekdays_only and utc_moment.weekday() >= 5:
            return False
        hour = utc_moment.hour
        if self.start_hour_utc <= self.end_hour_utc:
            return self.start_hour_utc <= hour < self.end_hour_utc
        return hour >= self.start_hour_utc or hour < self.end_hour_utc


@dataclass(frozen=True)
class EscalationRule:
    """Declarative rule mapping incident criteria to target team and tier."""

    rule_id: str
    target_team: str
    tier: EscalationTier
    min_severity: SeverityLevel = SeverityLevel.LOW
    required_tags: frozenset[str] = field(default_factory=frozenset)
    page_immediately: bool = False
    priority_order: int = 100

    def matches(self, incident: IncidentRecord) -> bool:
        if incident.severity < self.min_severity:
            return False
        return self.required_tags.issubset(incident.tags)


@dataclass(frozen=True)
class TicketPayload:
    """Vendor-agnostic ticket payload ready for downstream ITSM adapters."""

    ticket_id: str
    incident_id: str
    title: str
    description: str
    queue: str
    tier: EscalationTier
    priority: str
    assignee: str
    backup_assignee: str
    page: bool
    labels: tuple[str, ...]
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "incident_id": self.incident_id,
            "title": self.title,
            "description": self.description,
            "queue": self.queue,
            "tier": self.tier.name,
            "priority": self.priority,
            "assignee": self.assignee,
            "backup_assignee": self.backup_assignee,
            "page": self.page,
            "labels": list(self.labels),
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class EscalationDecision:
    """Result of routing an incident through ``EscalationRouter``."""

    incident_id: str
    matched_rule_id: str
    tier: EscalationTier
    team: str
    ticket: TicketPayload
    suppressed_by_cooldown: bool
    reason: str


def _severity_to_ticket_priority(severity: SeverityLevel) -> str:
    if severity >= SeverityLevel.CRITICAL:
        return "P1"
    if severity >= SeverityLevel.HIGH:
        return "P2"
    if severity >= SeverityLevel.MEDIUM:
        return "P3"
    return "P4"


class EscalationRouter:
    """Routes incidents to SOC queues and prevents duplicate paging storms."""

    def __init__(self, cooldown_seconds: int = 600, default_team: str = "soc-triage") -> None:
        self.cooldown_seconds = max(0, cooldown_seconds)
        self.default_team = default_team
        self._rules: list[EscalationRule] = []
        self._shifts: list[OnCallShift] = []
        self._last_paged: dict[tuple[str, EscalationTier], datetime] = {}
        self._history: list[EscalationDecision] = []

    def add_rule(self, rule: EscalationRule) -> None:
        self._rules.append(rule)
        self._rules.sort(key=lambda item: (item.priority_order, -int(item.tier)))

    def add_shift(self, shift: OnCallShift) -> None:
        self._shifts.append(shift)

    def _resolve_oncall(self, team: str, tier: EscalationTier, now: datetime) -> tuple[str, str]:
        for shift in self._shifts:
            if shift.team == team and shift.tier == tier and shift.is_active(now):
                return shift.primary, shift.backup
        for shift in self._shifts:
            if shift.team == team and shift.is_active(now):
                return shift.primary, shift.backup
        return f"{team}-queue", f"{team}-manager"

    def _select_rule(self, incident: IncidentRecord) -> EscalationRule:
        for rule in self._rules:
            if rule.matches(incident):
                return rule
        default_tier = (
            EscalationTier.L3_INCIDENT_COMMAND
            if incident.severity >= SeverityLevel.CRITICAL
            else EscalationTier.L2_IR
            if incident.severity >= SeverityLevel.HIGH
            else EscalationTier.L1_SOC
        )
        return EscalationRule(
            rule_id="default-severity-fallback",
            target_team=self.default_team,
            tier=default_tier,
            min_severity=SeverityLevel.INFO,
            page_immediately=incident.severity >= SeverityLevel.HIGH,
        )

    def route(
        self,
        incident: IncidentRecord,
        *,
        now: datetime | None = None,
        override_tier: EscalationTier | None = None,
        override_team: str | None = None,
    ) -> EscalationDecision:
        """Compute routing target, ticket payload, and paging suppression state."""
        ref_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        rule = self._select_rule(incident)
        tier = override_tier or rule.tier
        team = override_team or rule.target_team
        primary, backup = self._resolve_oncall(team, tier, ref_time)

        page_key = (incident.incident_id, tier)
        suppressed = False
        should_page = rule.page_immediately or tier >= EscalationTier.L3_INCIDENT_COMMAND
        if should_page and self.cooldown_seconds > 0:
            last = self._last_paged.get(page_key)
            if last is not None and ref_time - last < timedelta(seconds=self.cooldown_seconds):
                suppressed = True
                should_page = False
            else:
                self._last_paged[page_key] = ref_time

        labels = tuple(sorted({"aisip", f"sev:{incident.severity.label}", *incident.tags}))
        ticket = TicketPayload(
            ticket_id=f"TKT-{uuid4().hex[:8].upper()}",
            incident_id=incident.incident_id,
            title=f"[{_severity_to_ticket_priority(incident.severity)}] {incident.title}",
            description=incident.summary,
            queue=team,
            tier=tier,
            priority=_severity_to_ticket_priority(incident.severity),
            assignee=primary,
            backup_assignee=backup,
            page=should_page,
            labels=labels,
            created_at=ref_time.isoformat(),
        )
        reason = (
            f"Matched rule '{rule.rule_id}'"
            if override_tier is None and override_team is None
            else f"Manual override applied over rule '{rule.rule_id}'"
        )
        decision = EscalationDecision(
            incident_id=incident.incident_id,
            matched_rule_id=rule.rule_id,
            tier=tier,
            team=team,
            ticket=ticket,
            suppressed_by_cooldown=suppressed,
            reason=reason,
        )
        self._history.append(decision)
        return decision

    def promote(
        self, incident: IncidentRecord, current_tier: EscalationTier, *, now: datetime | None = None
    ) -> EscalationDecision:
        """Promote an incident to the next escalation tier up to EXECUTIVE."""
        next_val = min(int(EscalationTier.EXECUTIVE), int(current_tier) + 1)
        return self.route(incident, now=now, override_tier=EscalationTier(next_val))

    def history(self, incident_id: str | None = None) -> list[EscalationDecision]:
        if incident_id is None:
            return list(self._history)
        return [item for item in self._history if item.incident_id == incident_id]
