"""Time-decayed IP and domain reputation scoring engine."""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Sequence


class ObservableType(str, Enum):
    """Indicator types supported by the reputation scorer."""

    IP = "ip"
    DOMAIN = "domain"


class ReputationVerdict(str, Enum):
    """Qualitative verdict derived from a numeric reputation score."""

    BENIGN = "benign"
    NEUTRAL = "neutral"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


@dataclass(frozen=True, slots=True)
class FeedObservation:
    """Single intelligence feed observation contributing to an observable's score."""

    feed_name: str
    score: float
    confidence: float
    observed_at: datetime
    category: str = "generic"
    feed_weight: float = 1.0

    def __post_init__(self) -> None:
        if not 0.0 <= self.score <= 100.0:
            raise ValueError("Observation score must be within [0, 100]")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("Observation confidence must be within [0, 1]")
        if self.feed_weight <= 0.0:
            raise ValueError("feed_weight must be positive")


@dataclass(frozen=True, slots=True)
class ReputationReport:
    """Aggregated reputation score and explanation for an IP or domain."""

    observable: str
    observable_type: ObservableType
    score: float
    verdict: ReputationVerdict
    effective_confidence: float
    observation_count: int
    contributing_feeds: tuple[str, ...]
    categories: tuple[str, ...]
    rationale: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the reputation report to a dictionary."""
        return {
            "observable": self.observable,
            "observable_type": self.observable_type.value,
            "score": round(self.score, 2),
            "verdict": self.verdict.value,
            "effective_confidence": round(self.effective_confidence, 3),
            "observation_count": self.observation_count,
            "contributing_feeds": list(self.contributing_feeds),
            "categories": list(self.categories),
            "rationale": list(self.rationale),
        }


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _detect_observable_type(observable: str) -> tuple[str, ObservableType]:
    cleaned = observable.strip()
    try:
        return str(ipaddress.ip_address(cleaned)), ObservableType.IP
    except ValueError:
        normalized = cleaned.lower().rstrip(".")
        if not normalized or " " in normalized:
            raise ValueError(f"Invalid IP or domain observable: {observable!r}")
        return normalized, ObservableType.DOMAIN


def classify_verdict(score: float) -> ReputationVerdict:
    """Map a 0-100 risk score into a qualitative reputation verdict."""
    if score >= 75.0:
        return ReputationVerdict.MALICIOUS
    if score >= 45.0:
        return ReputationVerdict.SUSPICIOUS
    if score >= 15.0:
        return ReputationVerdict.NEUTRAL
    return ReputationVerdict.BENIGN


class ReputationScorer:
    """Combine multi-feed threat observations using exponential time decay."""

    def __init__(
        self,
        *,
        half_life_days: float = 14.0,
        consensus_bonus_per_feed: float = 3.0,
        max_consensus_bonus: float = 12.0,
        trusted_feed_weights: dict[str, float] | None = None,
    ) -> None:
        if half_life_days <= 0.0:
            raise ValueError("half_life_days must be positive")
        self.half_life_days = half_life_days
        self.consensus_bonus_per_feed = consensus_bonus_per_feed
        self.max_consensus_bonus = max_consensus_bonus
        self.trusted_feed_weights = {k.lower(): v for k, v in (trusted_feed_weights or {}).items()}

    def _decay_factor(self, observed_at: datetime, reference: datetime) -> float:
        age_days = max(0.0, (reference - _to_utc(observed_at)).total_seconds() / 86_400.0)
        return math.exp(-math.log(2.0) * age_days / self.half_life_days)

    def _check_domain_heuristics(self, domain: str) -> tuple[float, list[str]]:
        adjustment = 0.0
        notes: list[str] = []
        if domain.startswith("xn--") or ".xn--" in domain:
            adjustment += 10.0
            notes.append("punycode_label_present")
        if domain.count(".") >= 4:
            adjustment += 6.0
            notes.append("deep_subdomain_nesting")
        if len(domain) >= 60:
            adjustment += 6.0
            notes.append("unusually_long_domain")
        return adjustment, notes

    def score(
        self,
        observable: str,
        observations: Sequence[FeedObservation],
        *,
        now: datetime | None = None,
    ) -> ReputationReport:
        """Compute a reputation report for a single IP or domain."""
        normalized, obs_type = _detect_observable_type(observable)
        reference = _to_utc(now if now is not None else datetime.now(timezone.utc))

        if obs_type is ObservableType.IP and ipaddress.ip_address(normalized).is_private:
            return ReputationReport(
                observable=normalized,
                observable_type=obs_type,
                score=0.0,
                verdict=ReputationVerdict.BENIGN,
                effective_confidence=1.0,
                observation_count=len(observations),
                contributing_feeds=(),
                categories=("internal",),
                rationale=("private_rfc_address",),
            )

        weighted_sum = 0.0
        total_weight = 0.0
        feeds: set[str] = set()
        categories: set[str] = set()
        rationale: list[str] = []

        for obs in observations:
            decay = self._decay_factor(obs.observed_at, reference)
            override = self.trusted_feed_weights.get(obs.feed_name.lower(), 1.0)
            weight = obs.feed_weight * override * obs.confidence * decay
            if weight <= 0.0:
                continue
            weighted_sum += obs.score * weight
            total_weight += weight
            feeds.add(obs.feed_name)
            categories.add(obs.category)

        base_score = (weighted_sum / total_weight) if total_weight > 0.0 else 0.0
        if len(feeds) > 1 and base_score >= 30.0:
            bonus = min(self.max_consensus_bonus, (len(feeds) - 1) * self.consensus_bonus_per_feed)
            base_score += bonus
            rationale.append(f"multi_feed_consensus:+{bonus:.1f}")

        if obs_type is ObservableType.DOMAIN:
            heuristic_adj, notes = self._check_domain_heuristics(normalized)
            base_score += heuristic_adj
            rationale.extend(notes)

        final_score = max(0.0, min(100.0, base_score))
        effective_confidence = 1.0 - math.exp(-total_weight) if total_weight > 0.0 else 0.0

        return ReputationReport(
            observable=normalized,
            observable_type=obs_type,
            score=final_score,
            verdict=classify_verdict(final_score),
            effective_confidence=effective_confidence,
            observation_count=len(observations),
            contributing_feeds=tuple(sorted(feeds)),
            categories=tuple(sorted(categories)),
            rationale=tuple(rationale),
        )

    def rank(
        self,
        items: Iterable[tuple[str, Sequence[FeedObservation]]],
        *,
        now: datetime | None = None,
    ) -> list[ReputationReport]:
        """Score multiple observables and return reports sorted by risk descending."""
        reports = [self.score(obs, feed_obs, now=now) for obs, feed_obs in items]
        reports.sort(key=lambda report: (-report.score, report.observable))
        return reports
