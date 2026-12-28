"""Event deduplication and timestamp skew guard for telemetry ingestion."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence


class SkewStatus(str, Enum):
    """Classification of an event timestamp relative to ingestion time."""

    OK = "ok"
    FUTURE_SKEW = "future_skew"
    STALE = "stale"


class IngestionDecision(str, Enum):
    """Disposition returned by the deduplicator and skew guard."""

    ACCEPT = "accept"
    DUPLICATE = "duplicate"
    REJECT_FUTURE = "reject_future"
    REJECT_STALE = "reject_stale"


@dataclass(frozen=True, slots=True)
class GuardOutcome:
    """Detailed decision record produced for an evaluated event."""

    decision: IngestionDecision
    fingerprint: str
    skew_status: SkewStatus
    skew_seconds: float

    @property
    def accepted(self) -> bool:
        """Return True if the event passed both deduplication and skew checks."""
        return self.decision is IngestionDecision.ACCEPT


@dataclass(slots=True)
class DeduplicationStats:
    """Running counters for accepted, duplicate, and skew-rejected events."""

    evaluated: int = 0
    accepted: int = 0
    duplicates: int = 0
    future_rejected: int = 0
    stale_rejected: int = 0

    def to_dict(self) -> dict[str, int]:
        """Return counters as a plain dictionary."""
        return {
            "evaluated": self.evaluated,
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "future_rejected": self.future_rejected,
            "stale_rejected": self.stale_rejected,
        }


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_fingerprint(
    event: Mapping[str, Any],
    *,
    key_fields: Sequence[str] | None = None,
) -> str:
    """Compute a deterministic SHA-256 hex digest for an event mapping."""
    if key_fields is not None:
        canonical_obj: Mapping[str, Any] = {field: event.get(field) for field in key_fields}
    else:
        canonical_obj = event
    encoded = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class TimestampSkewGuard:
    """Evaluate event timestamps against configurable past and future skew limits."""

    def __init__(
        self,
        *,
        max_future_skew: timedelta = timedelta(minutes=5),
        max_age: timedelta = timedelta(hours=24),
    ) -> None:
        if max_future_skew.total_seconds() < 0:
            raise ValueError("max_future_skew must be non-negative")
        if max_age.total_seconds() < 0:
            raise ValueError("max_age must be non-negative")
        self.max_future_skew = max_future_skew
        self.max_age = max_age

    def check(
        self,
        event_time: datetime,
        *,
        now: datetime | None = None,
    ) -> tuple[SkewStatus, float]:
        """Return skew classification and signed delta (event_time - now) in seconds."""
        reference = _to_utc(now if now is not None else datetime.now(timezone.utc))
        candidate = _to_utc(event_time)
        delta_seconds = (candidate - reference).total_seconds()

        if delta_seconds > self.max_future_skew.total_seconds():
            return SkewStatus.FUTURE_SKEW, delta_seconds
        if -delta_seconds > self.max_age.total_seconds():
            return SkewStatus.STALE, delta_seconds
        return SkewStatus.OK, delta_seconds


class EventDeduplicator:
    """Bounded TTL deduplicator combined with timestamp skew enforcement."""

    def __init__(
        self,
        *,
        window_ttl: timedelta = timedelta(minutes=15),
        max_entries: int = 50_000,
        key_fields: Sequence[str] | None = None,
        skew_guard: TimestampSkewGuard | None = None,
    ) -> None:
        if window_ttl.total_seconds() <= 0:
            raise ValueError("window_ttl must be positive")
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        self.window_ttl = window_ttl
        self.max_entries = max_entries
        self.key_fields = tuple(key_fields) if key_fields is not None else None
        self.skew_guard = skew_guard or TimestampSkewGuard()
        self._seen: OrderedDict[str, datetime] = OrderedDict()
        self.stats = DeduplicationStats()

    def _evict_expired(self, reference: datetime) -> None:
        cutoff = reference - self.window_ttl
        while self._seen:
            oldest_key, oldest_ts = next(iter(self._seen.items()))
            if oldest_ts < cutoff or len(self._seen) > self.max_entries:
                self._seen.popitem(last=False)
            else:
                break

    def _evict_overflow(self) -> None:
        while len(self._seen) >= self.max_entries:
            self._seen.popitem(last=False)

    def evaluate(
        self,
        event: Mapping[str, Any],
        event_time: datetime,
        *,
        now: datetime | None = None,
    ) -> GuardOutcome:
        """Check skew and deduplication state for a single telemetry event."""
        reference = _to_utc(now if now is not None else datetime.now(timezone.utc))
        self.stats.evaluated += 1
        self._evict_expired(reference)

        fingerprint = compute_fingerprint(event, key_fields=self.key_fields)
        skew_status, skew_seconds = self.skew_guard.check(event_time, now=reference)

        if skew_status is SkewStatus.FUTURE_SKEW:
            self.stats.future_rejected += 1
            return GuardOutcome(IngestionDecision.REJECT_FUTURE, fingerprint, skew_status, skew_seconds)
        if skew_status is SkewStatus.STALE:
            self.stats.stale_rejected += 1
            return GuardOutcome(IngestionDecision.REJECT_STALE, fingerprint, skew_status, skew_seconds)

        if fingerprint in self._seen:
            self._seen.move_to_end(fingerprint)
            self._seen[fingerprint] = reference
            self.stats.duplicates += 1
            return GuardOutcome(IngestionDecision.DUPLICATE, fingerprint, skew_status, skew_seconds)

        self._evict_overflow()
        self._seen[fingerprint] = reference
        self.stats.accepted += 1
        return GuardOutcome(IngestionDecision.ACCEPT, fingerprint, skew_status, skew_seconds)

    def filter_batch(
        self,
        items: Iterable[tuple[Mapping[str, Any], datetime]],
        *,
        now: datetime | None = None,
    ) -> list[Mapping[str, Any]]:
        """Filter an iterable of (event, event_time) pairs, returning accepted events."""
        accepted: list[Mapping[str, Any]] = []
        for event, event_time in items:
            if self.evaluate(event, event_time, now=now).accepted:
                accepted.append(event)
        return accepted

    def clear(self) -> None:
        """Reset cached fingerprints and statistics."""
        self._seen.clear()
        self.stats = DeduplicationStats()

    def __len__(self) -> int:
        return len(self._seen)
