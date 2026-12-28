"""Core IOC models, TLP classification, and multi-factor confidence scoring."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import math
from typing import Any, Mapping


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


class IOCType(str, Enum):
    """Supported indicator of compromise types."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    CIDR = "cidr"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class ThreatLevel(str, Enum):
    """Qualitative threat severity classification."""

    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TLPLevel(str, Enum):
    """Traffic Light Protocol sharing restriction levels."""

    CLEAR = "TLP:CLEAR"
    GREEN = "TLP:GREEN"
    AMBER = "TLP:AMBER"
    RED = "TLP:RED"


def make_ioc_id(ioc_type: IOCType, value: str) -> str:
    """Generate a deterministic identifier for a typed IOC value."""
    normalized = f"{ioc_type.value}:{value.strip().lower()}"
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return f"ioc-{digest}"


@dataclass(frozen=True, slots=True)
class IOC:
    """Immutable threat indicator representation."""

    ioc_type: IOCType
    value: str
    confidence: float = 0.5
    threat_level: ThreatLevel = ThreatLevel.MEDIUM
    tlp: TLPLevel = TLPLevel.AMBER
    sources: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    first_seen: datetime = field(default_factory=utc_now)
    last_seen: datetime = field(default_factory=utc_now)
    expires_at: datetime | None = None
    description: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.value or not self.value.strip():
            raise ValueError("IOC value must be non-empty")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("IOC confidence must be within [0.0, 1.0]")

    @property
    def ioc_id(self) -> str:
        """Deterministic identifier derived from type and value."""
        return make_ioc_id(self.ioc_type, self.value)

    def is_expired(self, at_time: datetime | None = None) -> bool:
        """Return True if the indicator has passed its expiration timestamp."""
        if self.expires_at is None:
            return False
        ref = at_time or utc_now()
        return ref >= self.expires_at

    def to_dict(self) -> dict[str, Any]:
        """Serialize indicator to a JSON-friendly dictionary."""
        return {
            "ioc_id": self.ioc_id,
            "ioc_type": self.ioc_type.value,
            "value": self.value,
            "confidence": round(self.confidence, 4),
            "threat_level": self.threat_level.value,
            "tlp": self.tlp.value,
            "sources": list(self.sources),
            "tags": list(self.tags),
            "first_seen": self.first_seen.astimezone(timezone.utc).isoformat(),
            "last_seen": self.last_seen.astimezone(timezone.utc).isoformat(),
            "expires_at": (
                self.expires_at.astimezone(timezone.utc).isoformat()
                if self.expires_at
                else None
            ),
            "description": self.description,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> IOC:
        """Deserialize an IOC from a plain dictionary."""
        expires_raw = data.get("expires_at")
        return cls(
            ioc_type=IOCType(data["ioc_type"]),
            value=str(data["value"]),
            confidence=float(data.get("confidence", 0.5)),
            threat_level=ThreatLevel(data.get("threat_level", "medium")),
            tlp=TLPLevel(data.get("tlp", TLPLevel.AMBER.value)),
            sources=tuple(str(s) for s in data.get("sources", ())),
            tags=tuple(str(t) for t in data.get("tags", ())),
            first_seen=(
                datetime.fromisoformat(data["first_seen"])
                if "first_seen" in data
                else utc_now()
            ),
            last_seen=(
                datetime.fromisoformat(data["last_seen"])
                if "last_seen" in data
                else utc_now()
            ),
            expires_at=datetime.fromisoformat(expires_raw) if expires_raw else None,
            description=str(data.get("description", "")),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass(slots=True)
class IOCRecord:
    """Mutable enrichment envelope tracking observations for an IOC."""

    ioc: IOC
    sightings: int = 1
    false_positive_reports: int = 0
    notes: list[str] = field(default_factory=list)

    def record_sighting(self, when: datetime | None = None) -> None:
        self.sightings += 1
        ts = when or utc_now()
        if ts > self.ioc.last_seen:
            object.__setattr__(self.ioc, "last_seen", ts)


@dataclass(frozen=True, slots=True)
class ConfidenceInputs:
    """Factors supplied to ConfidenceScorer."""

    source_reliability: float = 0.7
    corroborating_sources: int = 1
    age_days: float = 0.0
    sightings: int = 1
    false_positive_reports: int = 0


class ConfidenceScorer:
    """Computes bounded IOC confidence scores with age decay and corroboration."""

    def __init__(self, *, half_life_days: float = 45.0) -> None:
        if half_life_days <= 0:
            raise ValueError("half_life_days must be positive")
        self.half_life_days = half_life_days

    def score(self, inputs: ConfidenceInputs) -> float:
        """Compute confidence in [0.0, 1.0]."""
        base = max(0.0, min(1.0, inputs.source_reliability))
        source_boost = min(0.25, 0.08 * max(0, inputs.corroborating_sources - 1))
        sighting_boost = min(0.12, 0.03 * math.log1p(max(0, inputs.sightings - 1)))
        decay = math.exp(-math.log(2.0) * max(0.0, inputs.age_days) / self.half_life_days)
        fp_penalty = min(0.5, 0.15 * max(0, inputs.false_positive_reports))
        raw = (base + source_boost + sighting_boost) * decay - fp_penalty
        return round(max(0.0, min(1.0, raw)), 4)

    def classify(self, score: float) -> ThreatLevel:
        """Map a numeric confidence score to a qualitative ThreatLevel."""
        if score >= 0.85:
            return ThreatLevel.CRITICAL
        if score >= 0.65:
            return ThreatLevel.HIGH
        if score >= 0.4:
            return ThreatLevel.MEDIUM
        if score > 0.15:
            return ThreatLevel.LOW
        return ThreatLevel.UNKNOWN
