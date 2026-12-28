"""Multi-source threat-feed aggregator with exponential aging decay."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import math
from typing import Iterable, Sequence

from aisip.threat_intel.base import (
    ConfidenceInputs,
    ConfidenceScorer,
    IOC,
    ThreatLevel,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class ThreatFeed:
    """Metadata describing an upstream defensive indicator feed."""

    name: str
    reliability: float = 0.7
    half_life_days: float = 45.0
    enabled: bool = True
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("feed name must be non-empty")
        if not 0.0 <= self.reliability <= 1.0:
            raise ValueError("feed reliability must be within [0.0, 1.0]")
        if self.half_life_days <= 0:
            raise ValueError("half_life_days must be positive")


@dataclass(slots=True)
class _AggregatedEntry:
    ioc: IOC
    feed_names: set[str] = field(default_factory=set)
    sightings: int = 1
    max_reliability: float = 0.5


class FeedAggregator:
    """Merges IOCs from multiple feeds and recomputes time-decayed confidence."""

    def __init__(self, *, default_half_life_days: float = 45.0) -> None:
        self._feeds: dict[str, ThreatFeed] = {}
        self._entries: dict[str, _AggregatedEntry] = {}
        self._scorer = ConfidenceScorer(half_life_days=default_half_life_days)

    def register_feed(self, feed: ThreatFeed) -> None:
        """Register or update a feed configuration."""
        self._feeds[feed.name] = feed

    def ingest(
        self,
        feed_name: str,
        indicators: Iterable[IOC],
        *,
        as_of: datetime | None = None,
    ) -> int:
        """Merge indicators from a registered (or default) feed."""
        feed = self._feeds.get(feed_name)
        if feed is not None and not feed.enabled:
            return 0
        reliability = feed.reliability if feed is not None else 0.6
        feed_tags = feed.tags if feed is not None else ()
        now = as_of or _utc_now()
        ingested = 0

        for ioc in indicators:
            if ioc.is_expired(now):
                continue
            key = ioc.ioc_id
            existing = self._entries.get(key)
            merged_tags = tuple(sorted(set(ioc.tags) | set(feed_tags)))
            merged_sources = tuple(sorted(set(ioc.sources) | {feed_name}))
            if existing is None:
                entry_ioc = replace(
                    ioc,
                    sources=merged_sources,
                    tags=merged_tags,
                    confidence=round(max(ioc.confidence, reliability * 0.8), 4),
                )
                self._entries[key] = _AggregatedEntry(
                    ioc=entry_ioc,
                    feed_names={feed_name},
                    sightings=1,
                    max_reliability=reliability,
                )
            else:
                prev = existing.ioc
                existing.feed_names.add(feed_name)
                existing.sightings += 1
                existing.max_reliability = max(existing.max_reliability, reliability)
                existing.ioc = replace(
                    prev,
                    sources=tuple(sorted(set(prev.sources) | set(merged_sources))),
                    tags=tuple(sorted(set(prev.tags) | set(merged_tags))),
                    first_seen=min(prev.first_seen, ioc.first_seen),
                    last_seen=max(prev.last_seen, ioc.last_seen),
                    expires_at=self._merge_expiry(prev.expires_at, ioc.expires_at),
                    threat_level=self._max_level(prev.threat_level, ioc.threat_level),
                )
            ingested += 1
        return ingested

    def apply_decay(self, *, as_of: datetime | None = None) -> list[IOC]:
        """Recompute decayed confidence scores for all stored indicators."""
        now = as_of or _utc_now()
        updated: list[IOC] = []
        for entry in self._entries.values():
            age_days = max(0.0, (now - entry.ioc.last_seen).total_seconds() / 86400.0)
            score = self._scorer.score(
                ConfidenceInputs(
                    source_reliability=entry.max_reliability,
                    corroborating_sources=len(entry.feed_names),
                    age_days=age_days,
                    sightings=entry.sightings,
                )
            )
            level = self._scorer.classify(score)
            entry.ioc = replace(entry.ioc, confidence=score, threat_level=level)
            updated.append(entry.ioc)
        updated.sort(key=lambda item: (-item.confidence, item.ioc_id))
        return updated

    def prune_stale(
        self,
        *,
        min_confidence: float = 0.2,
        as_of: datetime | None = None,
    ) -> int:
        """Remove expired indicators and those decayed below min_confidence."""
        now = as_of or _utc_now()
        self.apply_decay(as_of=now)
        to_remove = [
            key
            for key, entry in self._entries.items()
            if entry.ioc.is_expired(now) or entry.ioc.confidence < min_confidence
        ]
        for key in to_remove:
            del self._entries[key]
        return len(to_remove)

    def get_active(self, *, min_confidence: float = 0.0, as_of: datetime | None = None) -> Sequence[IOC]:
        """Return active indicators ranked by current decayed confidence."""
        now = as_of or _utc_now()
        items = [
            ioc
            for ioc in self.apply_decay(as_of=now)
            if not ioc.is_expired(now) and ioc.confidence >= min_confidence
        ]
        return items

    @staticmethod
    def decay_factor(age_days: float, half_life_days: float) -> float:
        """Pure helper returning exponential decay multiplier in (0, 1]."""
        if half_life_days <= 0:
            raise ValueError("half_life_days must be positive")
        return math.exp(-math.log(2.0) * max(0.0, age_days) / half_life_days)

    @staticmethod
    def _merge_expiry(a: datetime | None, b: datetime | None) -> datetime | None:
        if a is None or b is None:
            return None
        return max(a, b)

    @staticmethod
    def _max_level(a: ThreatLevel, b: ThreatLevel) -> ThreatLevel:
        order = {
            ThreatLevel.UNKNOWN: 0,
            ThreatLevel.LOW: 1,
            ThreatLevel.MEDIUM: 2,
            ThreatLevel.HIGH: 3,
            ThreatLevel.CRITICAL: 4,
        }
        return a if order[a] >= order[b] else b
