"""Blameless post-incident report generator with redaction and exporters."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from aisip.response.base import IncidentRecord, utc_now_iso
from aisip.response.sla import SLAEvaluation
from aisip.response.timeline import IncidentTimeline

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*['\"]?[^\s'\"]+"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"),
)


def redact_sensitive(text: str) -> str:
    """Mask common secret patterns before distributing post-incident reports."""
    redacted = text
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


class RootCauseCategory(str, Enum):
    """High-level taxonomy for post-incident root-cause classification."""

    MISCONFIGURATION = "misconfiguration"
    SOFTWARE_DEFECT = "software_defect"
    CREDENTIAL_EXPOSURE = "credential_exposure"
    DEPENDENCY_VULNERABILITY = "dependency_vulnerability"
    PROCESS_GAP = "process_gap"
    DETECTION_GAP = "detection_gap"
    EXTERNAL_THREAT = "external_threat"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ActionItem:
    """Follow-up remediation task produced during post-incident review."""

    item_id: str
    description: str
    owner: str
    due_date: str
    priority: str = "P2"
    status: str = "open"


@dataclass(frozen=True)
class LessonLearned:
    """Structured observation covering what worked or needs improvement."""

    category: str  # went_well | went_wrong | lucky
    observation: str


@dataclass
class PostIncidentReport:
    """Complete blameless post-incident report artifact."""

    incident_id: str
    title: str
    severity: str
    executive_summary: str
    root_cause_category: RootCauseCategory
    root_cause_analysis: str
    impact_summary: str
    detection_summary: str
    timeline_highlights: list[str] = field(default_factory=list)
    sla_summary: dict[str, Any] = field(default_factory=dict)
    action_items: list[ActionItem] = field(default_factory=list)
    lessons: list[LessonLearned] = field(default_factory=list)
    affected_assets: list[str] = field(default_factory=list)
    generated_at: str = field(default_factory=utc_now_iso)

    def missing_sections(self) -> list[str]:
        """Return names of required review sections that remain empty."""
        missing: list[str] = []
        if not self.executive_summary.strip():
            missing.append("executive_summary")
        if not self.root_cause_analysis.strip():
            missing.append("root_cause_analysis")
        if not self.impact_summary.strip():
            missing.append("impact_summary")
        if not self.action_items:
            missing.append("action_items")
        return missing

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "generated_at": self.generated_at,
            "executive_summary": self.executive_summary,
            "root_cause_category": self.root_cause_category.value,
            "root_cause_analysis": self.root_cause_analysis,
            "impact_summary": self.impact_summary,
            "detection_summary": self.detection_summary,
            "affected_assets": list(self.affected_assets),
            "timeline_highlights": list(self.timeline_highlights),
            "sla_summary": dict(self.sla_summary),
            "action_items": [
                {
                    "item_id": item.item_id,
                    "description": item.description,
                    "owner": item.owner,
                    "due_date": item.due_date,
                    "priority": item.priority,
                    "status": item.status,
                }
                for item in self.action_items
            ],
            "lessons": [
                {"category": lesson.category, "observation": lesson.observation}
                for lesson in self.lessons
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        lines = [
            f"# Post-Incident Report: {self.title}",
            "",
            f"- **Incident ID:** `{self.incident_id}`",
            f"- **Severity:** `{self.severity}`",
            f"- **Root Cause Category:** `{self.root_cause_category.value}`",
            f"- **Generated At:** {self.generated_at}",
            "",
            "## Executive Summary",
            self.executive_summary,
            "",
            "## Impact Summary",
            self.impact_summary,
            "",
            f"- Affected assets: {', '.join(self.affected_assets) if self.affected_assets else 'none recorded'}",
            "",
            "## Detection & Response",
            self.detection_summary,
        ]
        if self.sla_summary:
            lines.extend(
                [
                    "",
                    "### SLA Performance",
                    f"- Any breach: `{self.sla_summary.get('any_breach', False)}`",
                    f"- MTTD (min): `{self.sla_summary.get('mttd_minutes')}`",
                    f"- MTTA (min): `{self.sla_summary.get('mtta_minutes')}`",
                    f"- MTTC (min): `{self.sla_summary.get('mttc_minutes')}`",
                    f"- MTTR (min): `{self.sla_summary.get('mttr_minutes')}`",
                ]
            )
        lines.extend(["", "## Root Cause Analysis", self.root_cause_analysis])

        if self.timeline_highlights:
            lines.extend(["", "## Timeline Highlights"])
            for entry in self.timeline_highlights:
                lines.append(f"- {entry}")

        if self.lessons:
            lines.extend(["", "## Lessons Learned"])
            for lesson in self.lessons:
                lines.append(f"- **[{lesson.category}]** {lesson.observation}")

        lines.extend(["", "## Action Items"])
        if self.action_items:
            lines.append("| ID | Priority | Owner | Due | Status | Description |")
            lines.append("|---|---|---|---|---|---|")
            for item in self.action_items:
                lines.append(
                    f"| {item.item_id} | {item.priority} | {item.owner} | {item.due_date} | "
                    f"{item.status} | {item.description.replace('|', '\\|')} |"
                )
        else:
            lines.append("- None recorded yet.")
        return "\n".join(lines)

    def to_plain_text(self) -> str:
        header = f"POST-INCIDENT REPORT [{self.incident_id}] - {self.title} ({self.severity.upper()})"
        parts = [
            header,
            "=" * len(header),
            f"Summary: {self.executive_summary}",
            f"Impact: {self.impact_summary}",
            f"Root Cause ({self.root_cause_category.value}): {self.root_cause_analysis}",
            f"Action Items: {len(self.action_items)}",
        ]
        for item in self.action_items:
            parts.append(f"  - [{item.priority}] {item.item_id}: {item.description} (owner={item.owner})")
        return "\n".join(parts)


class PostmortemGenerator:
    """Builds redacted, blameless post-incident reports from incident artifacts."""

    def __init__(self, *, redact_secrets: bool = True, max_highlights: int = 12) -> None:
        self.redact_secrets = redact_secrets
        self.max_highlights = max(1, max_highlights)

    def _clean(self, text: str) -> str:
        return redact_sensitive(text) if self.redact_secrets else text

    def generate(
        self,
        incident: IncidentRecord,
        *,
        root_cause_category: RootCauseCategory = RootCauseCategory.UNKNOWN,
        root_cause_analysis: str = "",
        impact_summary: str = "",
        timeline: IncidentTimeline | None = None,
        sla: SLAEvaluation | None = None,
        action_items: list[ActionItem] | None = None,
        lessons: list[LessonLearned] | None = None,
    ) -> PostIncidentReport:
        highlights: list[str] = []
        if timeline is not None:
            selected = list(timeline.milestones) or list(timeline.events[: self.max_highlights])
            for event in selected[: self.max_highlights]:
                highlights.append(
                    self._clean(f"{event.timestamp.isoformat()} - {event.summary} ({event.event_type.value})")
                )

        summary = self._clean(incident.summary)
        detection_note = (
            f"Detected via source '{incident.source}'. "
            f"Recorded {len(incident.history)} lifecycle transitions and {len(incident.artifacts)} artifacts."
        )
        cleaned_items = [
            ActionItem(
                item_id=item.item_id,
                description=self._clean(item.description),
                owner=item.owner,
                due_date=item.due_date,
                priority=item.priority,
                status=item.status,
            )
            for item in (action_items or [])
        ]
        cleaned_lessons = [
            LessonLearned(category=lesson.category, observation=self._clean(lesson.observation))
            for lesson in (lessons or [])
        ]
        return PostIncidentReport(
            incident_id=incident.incident_id,
            title=self._clean(incident.title),
            severity=incident.severity.label,
            executive_summary=summary,
            root_cause_category=root_cause_category,
            root_cause_analysis=self._clean(root_cause_analysis),
            impact_summary=self._clean(impact_summary or f"Affected {len(incident.assets)} asset(s)."),
            detection_summary=detection_note,
            timeline_highlights=highlights,
            sla_summary=sla.to_dict() if sla is not None else {},
            action_items=cleaned_items,
            lessons=cleaned_lessons,
            affected_assets=list(incident.assets),
        )
