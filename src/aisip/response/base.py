"""Core incident state machine, data models, and handler interfaces."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, IntEnum
from threading import RLock
from typing import Any
from uuid import uuid4


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class IncidentStatus(str, Enum):
    """Canonical lifecycle states for a security incident."""

    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    ERADICATING = "eradicating"
    RECOVERING = "recovering"
    RESOLVED = "resolved"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


class SeverityLevel(IntEnum):
    """Ordered incident severity levels."""

    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    @property
    def label(self) -> str:
        """Return lowercase display label."""
        return self.name.lower()


VALID_TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    IncidentStatus.NEW: frozenset(
        {IncidentStatus.TRIAGED, IncidentStatus.FALSE_POSITIVE, IncidentStatus.CLOSED}
    ),
    IncidentStatus.TRIAGED: frozenset(
        {
            IncidentStatus.INVESTIGATING,
            IncidentStatus.CONTAINED,
            IncidentStatus.FALSE_POSITIVE,
            IncidentStatus.CLOSED,
        }
    ),
    IncidentStatus.INVESTIGATING: frozenset(
        {
            IncidentStatus.CONTAINED,
            IncidentStatus.RESOLVED,
            IncidentStatus.FALSE_POSITIVE,
        }
    ),
    IncidentStatus.CONTAINED: frozenset(
        {
            IncidentStatus.ERADICATING,
            IncidentStatus.RECOVERING,
            IncidentStatus.INVESTIGATING,
            IncidentStatus.RESOLVED,
        }
    ),
    IncidentStatus.ERADICATING: frozenset(
        {IncidentStatus.RECOVERING, IncidentStatus.CONTAINED, IncidentStatus.RESOLVED}
    ),
    IncidentStatus.RECOVERING: frozenset(
        {IncidentStatus.RESOLVED, IncidentStatus.INVESTIGATING}
    ),
    IncidentStatus.RESOLVED: frozenset(
        {IncidentStatus.CLOSED, IncidentStatus.INVESTIGATING}
    ),
    IncidentStatus.CLOSED: frozenset({IncidentStatus.INVESTIGATING}),
    IncidentStatus.FALSE_POSITIVE: frozenset({IncidentStatus.CLOSED}),
}


class StateTransitionError(ValueError):
    """Raised when an incident state transition violates the state machine."""

    def __init__(self, current: IncidentStatus, target: IncidentStatus, incident_id: str) -> None:
        self.current = current
        self.target = target
        self.incident_id = incident_id
        super().__init__(
            f"Invalid transition for incident {incident_id}: {current.value} -> {target.value}"
        )


@dataclass(frozen=True)
class IncidentTransition:
    """Immutable audit entry capturing a single lifecycle transition."""

    from_status: IncidentStatus
    to_status: IncidentStatus
    actor: str
    reason: str
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, str]:
        return {
            "from_status": self.from_status.value,
            "to_status": self.to_status.value,
            "actor": self.actor,
            "reason": self.reason,
            "timestamp": self.timestamp,
        }


@dataclass
class ResponseAction:
    """Declarative defensive response action requested for an incident."""

    action_type: str
    target: str
    parameters: dict[str, Any] = field(default_factory=dict)
    action_id: str = field(default_factory=lambda: f"act-{uuid4().hex[:12]}")
    requested_by: str = "system"
    dry_run: bool = False


@dataclass
class ResponseResult:
    """Structured outcome returned by a defensive response handler."""

    action_id: str
    success: bool
    message: str
    details: dict[str, Any] = field(default_factory=dict)
    executed_at: str = field(default_factory=utc_now_iso)


class ResponseHandler(ABC):
    """Abstract interface implemented by automated response handlers."""

    @abstractmethod
    def can_handle(self, action_type: str) -> bool:
        """Return True if this handler supports the given action type."""

    @abstractmethod
    def execute(self, incident: IncidentRecord, action: ResponseAction) -> ResponseResult:
        """Execute a defensive action against the provided incident context."""


@dataclass
class IncidentRecord:
    """Primary record representing a tracked security incident."""

    title: str
    summary: str
    severity: SeverityLevel = SeverityLevel.MEDIUM
    status: IncidentStatus = IncidentStatus.NEW
    incident_id: str = field(default_factory=lambda: f"inc-{uuid4().hex[:12]}")
    source: str = "aisip"
    owner: str | None = None
    assets: list[str] = field(default_factory=list)
    tags: set[str] = field(default_factory=set)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    notes: list[dict[str, str]] = field(default_factory=list)
    history: list[IncidentTransition] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def can_transition_to(self, target: IncidentStatus) -> bool:
        """Return whether transitioning to ``target`` is permitted."""
        return target in VALID_TRANSITIONS.get(self.status, frozenset())

    def transition_to(
        self, target: IncidentStatus, actor: str, reason: str = ""
    ) -> IncidentTransition:
        """Transition incident state with strict validation and audit recording."""
        if not self.can_transition_to(target):
            raise StateTransitionError(self.status, target, self.incident_id)
        entry = IncidentTransition(
            from_status=self.status,
            to_status=target,
            actor=actor.strip() or "unknown",
            reason=reason.strip(),
        )
        self.status = target
        self.history.append(entry)
        self.updated_at = entry.timestamp
        return entry

    def add_note(self, author: str, text: str) -> dict[str, str]:
        """Append an analyst note and update modification timestamp."""
        note = {"author": author, "text": text, "timestamp": utc_now_iso()}
        self.notes.append(note)
        self.updated_at = note["timestamp"]
        return note

    def add_artifact(self, name: str, artifact_type: str, reference: str) -> dict[str, Any]:
        """Register an evidence artifact reference on the incident."""
        item = {
            "name": name,
            "artifact_type": artifact_type,
            "reference": reference,
            "added_at": utc_now_iso(),
        }
        self.artifacts.append(item)
        self.updated_at = item["added_at"]
        return item

    def to_dict(self) -> dict[str, Any]:
        """Serialize incident state to a JSON-compatible dictionary."""
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity.label,
            "status": self.status.value,
            "source": self.source,
            "owner": self.owner,
            "assets": list(self.assets),
            "tags": sorted(self.tags),
            "artifacts": list(self.artifacts),
            "notes": list(self.notes),
            "history": [entry.to_dict() for entry in self.history],
            "metadata": dict(self.metadata),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class IncidentStore:
    """Thread-safe in-memory store for managing security incident lifecycles."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._incidents: dict[str, IncidentRecord] = {}

    def create(self, incident: IncidentRecord) -> IncidentRecord:
        """Persist a new incident record."""
        with self._lock:
            if incident.incident_id in self._incidents:
                raise ValueError(f"Incident already exists: {incident.incident_id}")
            self._incidents[incident.incident_id] = incident
            return incident

    def get(self, incident_id: str) -> IncidentRecord | None:
        """Retrieve an incident by ID."""
        with self._lock:
            return self._incidents.get(incident_id)

    def transition(
        self, incident_id: str, target: IncidentStatus, actor: str, reason: str = ""
    ) -> IncidentTransition:
        """Transition a stored incident safely under the store lock."""
        with self._lock:
            incident = self._incidents.get(incident_id)
            if incident is None:
                raise KeyError(f"Incident not found: {incident_id}")
            return incident.transition_to(target, actor=actor, reason=reason)

    def list_incidents(
        self,
        *,
        status: IncidentStatus | None = None,
        min_severity: SeverityLevel | None = None,
        owner: str | None = None,
        tag: str | None = None,
    ) -> list[IncidentRecord]:
        """Return incidents matching optional filters, newest severity first."""
        with self._lock:
            results = list(self._incidents.values())
        if status is not None:
            results = [item for item in results if item.status == status]
        if min_severity is not None:
            results = [item for item in results if item.severity >= min_severity]
        if owner is not None:
            results = [item for item in results if item.owner == owner]
        if tag is not None:
            results = [item for item in results if tag in item.tags]
        return sorted(results, key=lambda item: (item.severity, item.updated_at), reverse=True)

    def counts_by_status(self) -> dict[str, int]:
        """Aggregate incident counts keyed by lifecycle status value."""
        with self._lock:
            counts: dict[str, int] = {status.value: 0 for status in IncidentStatus}
            for incident in self._incidents.values():
                counts[incident.status.value] += 1
            return counts
