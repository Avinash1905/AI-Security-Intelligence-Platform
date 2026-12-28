"""Canonical defensive security domain models for AISIP."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_dt(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


class Severity(str, Enum):
    """Normalized severity levels ordered from lowest to highest impact."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Return numeric priority rank (0=INFO .. 4=CRITICAL)."""
        return _SEVERITY_ORDER[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class EventCategory(str, Enum):
    """High-level taxonomy for normalized security events."""

    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    NETWORK = "network"
    DNS = "dns"
    HTTP = "http"
    CLOUD_AUDIT = "cloud_audit"
    PROCESS = "process"
    FILE = "file"
    SYSTEM = "system"
    MALWARE = "malware"
    POLICY = "policy"
    OTHER = "other"


class AssetType(str, Enum):
    """Asset classifications tracked in the inventory."""

    WORKSTATION = "workstation"
    SERVER = "server"
    CONTAINER = "container"
    CLOUD_RESOURCE = "cloud_resource"
    NETWORK_DEVICE = "network_device"
    IDENTITY = "identity"
    APPLICATION = "application"
    UNKNOWN = "unknown"


class AlertStatus(str, Enum):
    """Lifecycle states for generated security alerts."""

    OPEN = "open"
    TRIAGED = "triaged"
    SUPPRESSED = "suppressed"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class IncidentStatus(str, Enum):
    """Lifecycle states for escalated security incidents."""

    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    ERADICATED = "eradicated"
    RECOVERED = "recovered"
    CLOSED = "closed"


@dataclass(frozen=True)
class Indicator:
    """Observable indicator of compromise or interest."""

    kind: str
    value: str
    confidence: float = 0.5
    source: str = "internal"
    tags: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not self.kind or not self.value:
            raise ValueError("Indicator kind and value must be non-empty")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("Indicator confidence must be between 0.0 and 1.0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "confidence": self.confidence,
            "source": self.source,
            "tags": list(self.tags),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Indicator:
        return cls(
            kind=str(data["kind"]),
            value=str(data["value"]),
            confidence=float(data.get("confidence", 0.5)),
            source=str(data.get("source", "internal")),
            tags=tuple(data.get("tags", ())),
        )


@dataclass(frozen=True)
class Evidence:
    """Immutable artifact snippet attached to an alert or incident."""

    evidence_id: str = field(default_factory=lambda: _new_id("ev"))
    kind: str = "log"
    summary: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    collected_at: datetime = field(default_factory=_utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "kind": self.kind,
            "summary": self.summary,
            "payload": dict(self.payload),
            "collected_at": _iso(self.collected_at),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Evidence:
        return cls(
            evidence_id=str(data.get("evidence_id") or _new_id("ev")),
            kind=str(data.get("kind", "log")),
            summary=str(data.get("summary", "")),
            payload=dict(data.get("payload", {})),
            collected_at=_parse_dt(data["collected_at"]) if "collected_at" in data else _utc_now(),
        )


@dataclass
class Asset:
    """Monitored host, identity, or cloud resource in the environment."""

    asset_id: str
    hostname: str = ""
    asset_type: AssetType = AssetType.UNKNOWN
    ip_addresses: list[str] = field(default_factory=list)
    owner: str = ""
    environment: str = "production"
    criticality: int = 3
    tags: list[str] = field(default_factory=list)
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.asset_id.strip():
            raise ValueError("asset_id must not be empty")
        if not 1 <= self.criticality <= 5:
            raise ValueError("criticality must be between 1 and 5")

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "hostname": self.hostname,
            "asset_type": self.asset_type.value,
            "ip_addresses": list(self.ip_addresses),
            "owner": self.owner,
            "environment": self.environment,
            "criticality": self.criticality,
            "tags": list(self.tags),
            "attributes": dict(self.attributes),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Asset:
        return cls(
            asset_id=str(data["asset_id"]),
            hostname=str(data.get("hostname", "")),
            asset_type=AssetType(data.get("asset_type", AssetType.UNKNOWN.value)),
            ip_addresses=list(data.get("ip_addresses", ())),
            owner=str(data.get("owner", "")),
            environment=str(data.get("environment", "production")),
            criticality=int(data.get("criticality", 3)),
            tags=list(data.get("tags", ())),
            attributes=dict(data.get("attributes", {})),
        )


@dataclass
class SecurityEvent:
    """Normalized defensive telemetry event produced by ingestion parsers."""

    source: str
    event_type: str
    timestamp: datetime = field(default_factory=_utc_now)
    event_id: str = field(default_factory=lambda: _new_id("evt"))
    category: EventCategory = EventCategory.OTHER
    severity: Severity = Severity.INFO
    message: str = ""
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    user: str | None = None
    host: str | None = None
    action: str | None = None
    outcome: str | None = None
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    raw: str | None = None
    ingested_at: datetime = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        if not self.source.strip():
            raise ValueError("source must not be empty")
        if not self.event_type.strip():
            raise ValueError("event_type must not be empty")
        self.timestamp = _parse_dt(self.timestamp)
        self.ingested_at = _parse_dt(self.ingested_at)

    def add_tag(self, tag: str) -> None:
        """Append a tag if it is not already present."""
        normalized = tag.strip().lower()
        if normalized and normalized not in self.tags:
            self.tags.append(normalized)

    def to_dict(self, *, include_raw: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "event_id": self.event_id,
            "timestamp": _iso(self.timestamp),
            "ingested_at": _iso(self.ingested_at),
            "source": self.source,
            "category": self.category.value,
            "event_type": self.event_type,
            "severity": self.severity.value,
            "message": self.message,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "user": self.user,
            "host": self.host,
            "action": self.action,
            "outcome": self.outcome,
            "tags": list(self.tags),
            "metadata": dict(self.metadata),
        }
        if include_raw and self.raw is not None:
            payload["raw"] = self.raw
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityEvent:
        return cls(
            event_id=str(data.get("event_id") or _new_id("evt")),
            timestamp=_parse_dt(data["timestamp"]) if "timestamp" in data else _utc_now(),
            ingested_at=_parse_dt(data["ingested_at"]) if "ingested_at" in data else _utc_now(),
            source=str(data["source"]),
            category=EventCategory(data.get("category", EventCategory.OTHER.value)),
            event_type=str(data["event_type"]),
            severity=Severity(data.get("severity", Severity.INFO.value)),
            message=str(data.get("message", "")),
            src_ip=data.get("src_ip"),
            src_port=data.get("src_port"),
            dst_ip=data.get("dst_ip"),
            dst_port=data.get("dst_port"),
            protocol=data.get("protocol"),
            user=data.get("user"),
            host=data.get("host"),
            action=data.get("action"),
            outcome=data.get("outcome"),
            tags=list(data.get("tags", ())),
            metadata=dict(data.get("metadata", {})),
            raw=data.get("raw"),
        )


@dataclass
class Alert:
    """Actionable security alert produced by detection or correlation rules."""

    rule_id: str
    title: str
    severity: Severity
    description: str = ""
    alert_id: str = field(default_factory=lambda: _new_id("alt"))
    status: AlertStatus = AlertStatus.OPEN
    risk_score: float = 0.0
    event_ids: list[str] = field(default_factory=list)
    asset_ids: list[str] = field(default_factory=list)
    indicators: list[Indicator] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=_utc_now)
    updated_at: datetime = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        if not 0.0 <= self.risk_score <= 100.0:
            raise ValueError("risk_score must be between 0.0 and 100.0")

    def transition(self, new_status: AlertStatus) -> None:
        """Update alert status and timestamp."""
        self.status = new_status
        self.updated_at = _utc_now()

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "status": self.status.value,
            "risk_score": self.risk_score,
            "event_ids": list(self.event_ids),
            "asset_ids": list(self.asset_ids),
            "indicators": [ind.to_dict() for ind in self.indicators],
            "evidence": [ev.to_dict() for ev in self.evidence],
            "mitre_techniques": list(self.mitre_techniques),
            "tags": list(self.tags),
            "created_at": _iso(self.created_at),
            "updated_at": _iso(self.updated_at),
        }


@dataclass
class Incident:
    """Grouped security incident tracking response and remediation."""

    title: str
    severity: Severity
    incident_id: str = field(default_factory=lambda: _new_id("inc"))
    summary: str = ""
    status: IncidentStatus = IncidentStatus.NEW
    owner: str = ""
    alert_ids: list[str] = field(default_factory=list)
    asset_ids: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    timeline: list[dict[str, str]] = field(default_factory=list)
    created_at: datetime = field(default_factory=_utc_now)
    updated_at: datetime = field(default_factory=_utc_now)

    def add_timeline_entry(self, message: str, actor: str = "system") -> None:
        """Record an auditable timeline note on the incident."""
        now = _utc_now()
        self.timeline.append({"timestamp": _iso(now), "actor": actor, "message": message})
        self.updated_at = now

    def attach_alert(self, alert_id: str) -> None:
        """Link an alert ID if not already attached."""
        if alert_id not in self.alert_ids:
            self.alert_ids.append(alert_id)
            self.add_timeline_entry(f"Attached alert {alert_id}")

    def transition(self, new_status: IncidentStatus, actor: str = "system") -> None:
        """Transition incident lifecycle state and log the change."""
        previous = self.status
        self.status = new_status
        self.add_timeline_entry(
            f"Status changed from {previous.value} to {new_status.value}",
            actor=actor,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity.value,
            "status": self.status.value,
            "owner": self.owner,
            "alert_ids": list(self.alert_ids),
            "asset_ids": list(self.asset_ids),
            "evidence": [ev.to_dict() for ev in self.evidence],
            "timeline": list(self.timeline),
            "created_at": _iso(self.created_at),
            "updated_at": _iso(self.updated_at),
        }


__all__ = [
    "Alert",
    "AlertStatus",
    "Asset",
    "AssetType",
    "EventCategory",
    "Evidence",
    "Incident",
    "IncidentStatus",
    "Indicator",
    "SecurityEvent",
    "Severity",
]
