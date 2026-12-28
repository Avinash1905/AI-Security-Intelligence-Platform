"""Core detector protocol, telemetry event model, and signal schema."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
from typing import Any, Iterable, Mapping, Protocol, Sequence, runtime_checkable


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    """Normalized severity levels for detection signals."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank


class SignalDisposition(str, Enum):
    """Lifecycle disposition assigned during triage."""

    NEW = "new"
    TRIAGED = "triaged"
    SUPPRESSED = "suppressed"
    ESCALATED = "escalated"


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    """Immutable representation of an ingested defensive telemetry event."""

    event_id: str
    event_type: str
    timestamp: datetime
    source: str = "unknown"
    entity: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    user: str | None = None
    outcome: str | None = None
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        """Look up a top-level field or attribute key."""
        if hasattr(self, key) and key != "attributes":
            return getattr(self, key)
        return self.attributes.get(key, default)

    def to_dict(self) -> dict[str, Any]:
        """Serialize event to a JSON-friendly dictionary."""
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "timestamp": self.timestamp.astimezone(timezone.utc).isoformat(),
            "source": self.source,
            "entity": self.entity,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "user": self.user,
            "outcome": self.outcome,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class Signal:
    """Normalized detection output emitted by a detector."""

    signal_id: str
    detector: str
    title: str
    summary: str
    severity: Severity
    confidence: float
    timestamp: datetime = field(default_factory=utc_now)
    category: str = "general"
    tactic: str | None = None
    entity: str | None = None
    event_ids: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    evidence: Mapping[str, Any] = field(default_factory=dict)
    disposition: SignalDisposition = SignalDisposition.NEW

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be within [0.0, 1.0]")

    def fingerprint(self) -> str:
        """Compute a stable deduplication key for this signal."""
        raw = f"{self.detector}|{self.category}|{self.entity or ''}|{self.title}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        """Serialize signal to a JSON-friendly dictionary."""
        return {
            "signal_id": self.signal_id,
            "detector": self.detector,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 4),
            "timestamp": self.timestamp.astimezone(timezone.utc).isoformat(),
            "category": self.category,
            "tactic": self.tactic,
            "entity": self.entity,
            "event_ids": list(self.event_ids),
            "tags": list(self.tags),
            "evidence": dict(self.evidence),
            "disposition": self.disposition.value,
        }


@dataclass(slots=True)
class DetectionContext:
    """Shared runtime parameters passed to detectors."""

    tenant_id: str = "default"
    min_severity: Severity = Severity.LOW
    window_seconds: int = 300
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DetectionResult:
    """Aggregated outcome from executing a detector batch."""

    signals: list[Signal] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    events_processed: int = 0

    def filter_by_severity(self, minimum: Severity) -> list[Signal]:
        """Return signals at or above the specified severity."""
        return [sig for sig in self.signals if sig.severity >= minimum]


@runtime_checkable
class Detector(Protocol):
    """Protocol implemented by all defensive detectors."""

    name: str

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        """Analyze telemetry events and return emitted detection signals."""


class DetectorRegistry:
    """Registry managing detector lifecycle and batch execution."""

    def __init__(self) -> None:
        self._detectors: dict[str, Detector] = {}

    def register(self, detector: Detector, *, replace: bool = False) -> None:
        """Register a detector instance by name."""
        if not detector.name:
            raise ValueError("detector name must be non-empty")
        if detector.name in self._detectors and not replace:
            raise ValueError(f"detector already registered: {detector.name}")
        self._detectors[detector.name] = detector

    def unregister(self, name: str) -> None:
        """Remove a detector if present."""
        self._detectors.pop(name, None)

    def get(self, name: str) -> Detector | None:
        """Retrieve a registered detector by name."""
        return self._detectors.get(name)

    def names(self) -> list[str]:
        """Return registered detector names in sorted order."""
        return sorted(self._detectors)

    def run_all(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
        *,
        deduplicate: bool = True,
    ) -> DetectionResult:
        """Execute all registered detectors while isolating per-detector errors."""
        ctx = context or DetectionContext()
        result = DetectionResult(events_processed=len(events))
        collected: list[Signal] = []
        for name in self.names():
            detector = self._detectors[name]
            try:
                emitted = detector.evaluate(events, ctx)
                collected.extend(s for s in emitted if s.severity >= ctx.min_severity)
            except Exception as exc:  # pragma: no cover - defensive isolation
                result.errors[name] = str(exc)
        result.signals = deduplicate_signals(collected) if deduplicate else collected
        return result


def make_signal_id(detector: str, seed: str) -> str:
    """Generate a deterministic short signal identifier."""
    digest = hashlib.sha256(f"{detector}:{seed}".encode("utf-8")).hexdigest()[:12]
    return f"sig-{digest}"


def deduplicate_signals(signals: Iterable[Signal]) -> list[Signal]:
    """Keep the highest-severity, highest-confidence signal per fingerprint."""
    best: dict[str, Signal] = {}
    for sig in signals:
        key = sig.fingerprint()
        current = best.get(key)
        if current is None or (sig.severity.rank, sig.confidence) > (
            current.severity.rank,
            current.confidence,
        ):
            best[key] = sig
    return sorted(best.values(), key=lambda s: (-s.severity.rank, s.timestamp))
