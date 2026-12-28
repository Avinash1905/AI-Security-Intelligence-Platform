"""Alert deduplication and similarity-based grouping engine."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from aisip.response.base import SeverityLevel

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_VOLATILE_RE = re.compile(r"\b\d{4,}\b|\b[0-9a-f]{12,}\b", re.IGNORECASE)


def _parse_timestamp(value: datetime | str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _tokenize(text: str) -> frozenset[str]:
    cleaned = _VOLATILE_RE.sub("", text.lower())
    return frozenset(tok for tok in _TOKEN_RE.findall(cleaned) if len(tok) > 2)


def _jaccard_similarity(left: frozenset[str], right: frozenset[str]) -> float:
    if not left or not right:
        return 0.0
    intersection = len(left & right)
    union = len(left | right)
    return intersection / union if union else 0.0


@dataclass(frozen=True)
class AlertEvent:
    """Normalized incoming security alert event."""

    rule_id: str
    source: str
    entity: str
    title: str
    category: str = "general"
    severity: SeverityLevel = SeverityLevel.MEDIUM
    alert_id: str = field(default_factory=lambda: f"alt-{uuid4().hex[:12]}")
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "timestamp", _parse_timestamp(self.timestamp))

    def fingerprint(self, include_entity: bool = True, include_title: bool = False) -> str:
        """Compute deterministic SHA-256 deduplication fingerprint."""
        parts = [
            self.rule_id.strip().lower(),
            self.source.strip().lower(),
            self.category.strip().lower(),
        ]
        if include_entity:
            parts.append(self.entity.strip().lower())
        if include_title:
            normalized_title = " ".join(sorted(_tokenize(self.title)))
            parts.append(normalized_title)
        payload = "|".join(parts).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


@dataclass
class AlertGroup:
    """Aggregated group of duplicate or highly similar alerts."""

    group_id: str
    fingerprint: str
    rule_id: str
    category: str
    representative_title: str
    highest_severity: SeverityLevel
    first_seen: datetime
    last_seen: datetime
    entities: set[str] = field(default_factory=set)
    alert_ids: list[str] = field(default_factory=list)
    count: int = 0
    tokens: frozenset[str] = field(default_factory=frozenset)
    suppressed_count: int = 0

    def absorb(self, alert: AlertEvent, *, suppressed: bool) -> None:
        """Add an alert event into this group and refresh bounds."""
        self.count += 1
        if suppressed:
            self.suppressed_count += 1
        self.alert_ids.append(alert.alert_id)
        self.entities.add(alert.entity)
        if alert.timestamp < self.first_seen:
            self.first_seen = alert.timestamp
        if alert.timestamp > self.last_seen:
            self.last_seen = alert.timestamp
        if alert.severity > self.highest_severity:
            self.highest_severity = alert.severity

    def is_burst(self, threshold: int, window_seconds: int) -> bool:
        """Return True if alert volume exceeds threshold within the group span."""
        if self.count < threshold:
            return False
        span = (self.last_seen - self.first_seen).total_seconds()
        return span <= window_seconds

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "category": self.category,
            "representative_title": self.representative_title,
            "highest_severity": self.highest_severity.label,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "entities": sorted(self.entities),
            "alert_ids": list(self.alert_ids),
            "count": self.count,
            "suppressed_count": self.suppressed_count,
        }


@dataclass(frozen=True)
class DeduplicationConfig:
    """Tuning parameters for alert deduplication and grouping."""

    window_seconds: int = 900
    include_entity_in_fingerprint: bool = True
    include_title_in_fingerprint: bool = False
    enable_fuzzy_grouping: bool = True
    similarity_threshold: float = 0.65
    max_active_groups: int = 10_000


@dataclass(frozen=True)
class DedupResult:
    """Outcome of processing a single alert through ``AlertDeduplicator``."""

    group: AlertGroup
    is_duplicate: bool
    match_reason: str


class AlertDeduplicator:
    """Deduplicates exact and similar alerts within a sliding UTC time window."""

    def __init__(self, config: DeduplicationConfig | None = None) -> None:
        self.config = config or DeduplicationConfig()
        self._by_fingerprint: dict[str, AlertGroup] = {}
        self._groups: list[AlertGroup] = []
        self._total_ingested = 0
        self._total_suppressed = 0

    def ingest(self, alert: AlertEvent) -> DedupResult:
        """Ingest an alert, returning its group and deduplication outcome."""
        self.flush_expired(reference_time=alert.timestamp)
        self._total_ingested += 1

        fp = alert.fingerprint(
            include_entity=self.config.include_entity_in_fingerprint,
            include_title=self.config.include_title_in_fingerprint,
        )
        existing = self._by_fingerprint.get(fp)
        if existing is not None:
            existing.absorb(alert, suppressed=True)
            self._total_suppressed += 1
            return DedupResult(group=existing, is_duplicate=True, match_reason="fingerprint")

        alert_tokens = _tokenize(f"{alert.rule_id} {alert.title}")
        if self.config.enable_fuzzy_grouping and alert_tokens:
            best_group: AlertGroup | None = None
            best_score = 0.0
            for candidate in self._groups:
                if candidate.category != alert.category:
                    continue
                score = _jaccard_similarity(alert_tokens, candidate.tokens)
                if score >= self.config.similarity_threshold and score > best_score:
                    best_score = score
                    best_group = candidate
            if best_group is not None:
                best_group.absorb(alert, suppressed=True)
                self._total_suppressed += 1
                return DedupResult(
                    group=best_group,
                    is_duplicate=True,
                    match_reason=f"similarity:{best_score:.2f}",
                )

        if len(self._groups) >= self.config.max_active_groups:
            oldest = self._groups.pop(0)
            self._by_fingerprint.pop(oldest.fingerprint, None)

        group = AlertGroup(
            group_id=f"grp-{uuid4().hex[:12]}",
            fingerprint=fp,
            rule_id=alert.rule_id,
            category=alert.category,
            representative_title=alert.title,
            highest_severity=alert.severity,
            first_seen=alert.timestamp,
            last_seen=alert.timestamp,
            tokens=alert_tokens,
        )
        group.absorb(alert, suppressed=False)
        self._by_fingerprint[fp] = group
        self._groups.append(group)
        return DedupResult(group=group, is_duplicate=False, match_reason="new_group")

    def ingest_batch(self, alerts: list[AlertEvent]) -> list[DedupResult]:
        """Process alerts in chronological order."""
        ordered = sorted(alerts, key=lambda item: item.timestamp)
        return [self.ingest(item) for item in ordered]

    def flush_expired(self, reference_time: datetime | None = None) -> list[AlertGroup]:
        """Evict groups whose last alert falls outside the sliding window."""
        now = _parse_timestamp(reference_time)
        cutoff = now - timedelta(seconds=self.config.window_seconds)
        active: list[AlertGroup] = []
        expired: list[AlertGroup] = []
        for group in self._groups:
            if group.last_seen < cutoff:
                expired.append(group)
                self._by_fingerprint.pop(group.fingerprint, None)
            else:
                active.append(group)
        self._groups = active
        return expired

    def active_groups(self) -> list[AlertGroup]:
        """Return currently tracked groups ordered by highest severity then count."""
        return sorted(
            self._groups,
            key=lambda item: (item.highest_severity, item.count, item.last_seen),
            reverse=True,
        )

    def stats(self) -> dict[str, Any]:
        """Return deduplication efficiency metrics."""
        ratio = (
            self._total_suppressed / self._total_ingested if self._total_ingested else 0.0
        )
        return {
            "total_ingested": self._total_ingested,
            "total_suppressed": self._total_suppressed,
            "active_groups": len(self._groups),
            "suppression_ratio": round(ratio, 4),
        }
