"""Chronological incident timeline builder, gap detector, and exporter."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from aisip.response.base import IncidentRecord


class TimelineEventType(str, Enum):
    """Canonical categories of events appearing in an incident timeline."""

    ALERT = "alert"
    DETECTION = "detection"
    STATE_CHANGE = "state_change"
    CONTAINMENT = "containment"
    EVIDENCE = "evidence"
    NOTE = "note"
    COMMUNICATION = "communication"


_TYPE_PRIORITY: dict[TimelineEventType, int] = {
    TimelineEventType.ALERT: 0,
    TimelineEventType.DETECTION: 1,
    TimelineEventType.STATE_CHANGE: 2,
    TimelineEventType.CONTAINMENT: 3,
    TimelineEventType.EVIDENCE: 4,
    TimelineEventType.NOTE: 5,
    TimelineEventType.COMMUNICATION: 6,
}


def _to_utc(timestamp: datetime | str) -> datetime:
    if isinstance(timestamp, datetime):
        return timestamp.astimezone(timezone.utc) if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc)
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class TimelineEvent:
    """Single normalized entry in an incident timeline."""

    timestamp: datetime
    event_type: TimelineEventType
    source: str
    summary: str
    actor: str = "system"
    milestone: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "timestamp", _to_utc(self.timestamp))

    def digest(self) -> str:
        """Return deterministic SHA-256 identity hash for deduplication."""
        payload = json.dumps(
            {
                "ts": self.timestamp.isoformat(),
                "type": self.event_type.value,
                "source": self.source,
                "summary": self.summary,
                "actor": self.actor,
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type.value,
            "source": self.source,
            "actor": self.actor,
            "summary": self.summary,
            "milestone": self.milestone,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class TimelineGap:
    """Represents a silent interval exceeding the configured threshold."""

    start: datetime
    end: datetime
    duration_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "duration_seconds": round(self.duration_seconds, 2),
        }


@dataclass(frozen=True)
class IncidentTimeline:
    """Completed, ordered timeline with detected coverage gaps."""

    incident_id: str
    events: tuple[TimelineEvent, ...]
    gaps: tuple[TimelineGap, ...]

    @property
    def span_seconds(self) -> float:
        if len(self.events) < 2:
            return 0.0
        return (self.events[-1].timestamp - self.events[0].timestamp).total_seconds()

    @property
    def milestones(self) -> tuple[TimelineEvent, ...]:
        return tuple(event for event in self.events if event.milestone)

    def to_json(self, indent: int = 2) -> str:
        payload = {
            "incident_id": self.incident_id,
            "span_seconds": round(self.span_seconds, 2),
            "event_count": len(self.events),
            "events": [event.to_dict() for event in self.events],
            "gaps": [gap.to_dict() for gap in self.gaps],
        }
        return json.dumps(payload, indent=indent, sort_keys=False)

    def to_markdown(self) -> str:
        lines = [
            f"# Incident Timeline: {self.incident_id}",
            "",
            f"- Events: {len(self.events)}",
            f"- Span: {self.span_seconds:.1f}s",
            f"- Detected gaps: {len(self.gaps)}",
            "",
            "| Timestamp (UTC) | Type | Actor | Summary |",
            "|---|---|---|---|",
        ]
        for event in self.events:
            marker = " **[MILESTONE]**" if event.milestone else ""
            summary = event.summary.replace("|", "\\|")
            lines.append(
                f"| {event.timestamp.isoformat()} | {event.event_type.value} | "
                f"{event.actor} | {summary}{marker} |"
            )
        if self.gaps:
            lines.extend(["", "## Coverage Gaps"])
            for gap in self.gaps:
                lines.append(
                    f"- {gap.start.isoformat()} to {gap.end.isoformat()} ({gap.duration_seconds:.0f}s)"
                )
        return "\n".join(lines)

    def to_csv(self) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["timestamp", "event_type", "source", "actor", "milestone", "summary"])
        for event in self.events:
            writer.writerow(
                [
                    event.timestamp.isoformat(),
                    event.event_type.value,
                    event.source,
                    event.actor,
                    "true" if event.milestone else "false",
                    event.summary,
                ]
            )
        return buffer.getvalue()


class TimelineBuilder:
    """Incrementally constructs deduplicated, ordered incident timelines."""

    def __init__(self, incident_id: str, gap_threshold_seconds: int = 1800) -> None:
        self.incident_id = incident_id
        self.gap_threshold_seconds = max(60, gap_threshold_seconds)
        self._events: list[TimelineEvent] = []
        self._seen: set[str] = set()

    def add(self, event: TimelineEvent) -> bool:
        """Add an event if not already present; return True when inserted."""
        digest = event.digest()
        if digest in self._seen:
            return False
        self._seen.add(digest)
        self._events.append(event)
        return True

    def ingest_incident(self, incident: IncidentRecord) -> int:
        """Populate timeline events from an ``IncidentRecord`` lifecycle and notes."""
        added = 0
        if self.add(
            TimelineEvent(
                timestamp=incident.created_at,
                event_type=TimelineEventType.DETECTION,
                source=incident.source,
                summary=f"Incident opened: {incident.title}",
                actor="system",
                milestone=True,
                details={"severity": incident.severity.label},
            )
        ):
            added += 1

        for transition in incident.history:
            if self.add(
                TimelineEvent(
                    timestamp=transition.timestamp,
                    event_type=TimelineEventType.STATE_CHANGE,
                    source="state_machine",
                    summary=f"Status changed {transition.from_status.value} -> {transition.to_status.value}",
                    actor=transition.actor,
                    milestone=transition.to_status.value in {"contained", "resolved", "closed"},
                    details={"reason": transition.reason},
                )
            ):
                added += 1

        for note in incident.notes:
            if self.add(
                TimelineEvent(
                    timestamp=note["timestamp"],
                    event_type=TimelineEventType.NOTE,
                    source="analyst",
                    summary=note["text"],
                    actor=note["author"],
                )
            ):
                added += 1

        for artifact in incident.artifacts:
            if self.add(
                TimelineEvent(
                    timestamp=artifact["added_at"],
                    event_type=TimelineEventType.EVIDENCE,
                    source="evidence",
                    summary=f"Artifact added: {artifact['name']} ({artifact['artifact_type']})",
                    actor="analyst",
                    details={"reference": artifact["reference"]},
                )
            ):
                added += 1

        return added

    def build(self, *, event_types: set[TimelineEventType] | None = None) -> IncidentTimeline:
        """Sort events deterministically, detect silent gaps, and return timeline."""
        filtered = (
            [ev for ev in self._events if ev.event_type in event_types]
            if event_types is not None
            else list(self._events)
        )
        ordered = sorted(
            filtered,
            key=lambda ev: (ev.timestamp, _TYPE_PRIORITY[ev.event_type], ev.summary),
        )
        gaps: list[TimelineGap] = []
        for prev, curr in zip(ordered, ordered[1:]):
            delta = (curr.timestamp - prev.timestamp).total_seconds()
            if delta >= self.gap_threshold_seconds:
                gaps.append(TimelineGap(start=prev.timestamp, end=curr.timestamp, duration_seconds=delta))
        return IncidentTimeline(
            incident_id=self.incident_id,
            events=tuple(ordered),
            gaps=tuple(gaps),
        )
