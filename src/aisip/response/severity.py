"""Composite alert severity and priority scoring engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from aisip.response.base import SeverityLevel

_BASE_SCORES: dict[SeverityLevel, float] = {
    SeverityLevel.INFO: 10.0,
    SeverityLevel.LOW: 28.0,
    SeverityLevel.MEDIUM: 52.0,
    SeverityLevel.HIGH: 76.0,
    SeverityLevel.CRITICAL: 94.0,
}

_CRITICALITY_SCORES: dict[str, float] = {
    "low": 20.0,
    "medium": 50.0,
    "high": 80.0,
    "tier0": 100.0,
    "critical": 100.0,
}

_EXPOSURE_SCORES: dict[str, float] = {
    "isolated": 10.0,
    "internal": 40.0,
    "partner": 65.0,
    "internet": 100.0,
}


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


@dataclass(frozen=True)
class ScoringWeights:
    """Normalized weights applied across severity factors."""

    base_severity: float = 0.30
    asset_criticality: float = 0.22
    confidence: float = 0.14
    exposure: float = 0.14
    threat_intel: float = 0.10
    blast_radius: float = 0.10

    def total(self) -> float:
        return (
            self.base_severity
            + self.asset_criticality
            + self.confidence
            + self.exposure
            + self.threat_intel
            + self.blast_radius
        )

    def validated(self) -> ScoringWeights:
        total = self.total()
        if total <= 0:
            raise ValueError("Scoring weights must sum to a positive value")
        return ScoringWeights(
            base_severity=self.base_severity / total,
            asset_criticality=self.asset_criticality / total,
            confidence=self.confidence / total,
            exposure=self.exposure / total,
            threat_intel=self.threat_intel / total,
            blast_radius=self.blast_radius / total,
        )


@dataclass(frozen=True)
class SeverityContext:
    """Contextual signals used to score a security alert or incident."""

    alert_id: str
    base_severity: SeverityLevel
    asset_criticality: str = "medium"
    confidence: float = 0.75
    exposure: str = "internal"
    threat_intel_match: bool = False
    threat_intel_score: float = 0.0
    affected_entities: int = 1
    recurrence_count: int = 1
    tags: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class SeverityFactor:
    """Explainable contribution of a single scoring dimension."""

    name: str
    raw_score: float
    weight: float
    weighted_score: float
    rationale: str


@dataclass(frozen=True)
class SeverityAssessment:
    """Final composite severity assessment with factor breakdown."""

    alert_id: str
    score: float
    severity: SeverityLevel
    priority: str
    factors: tuple[SeverityFactor, ...]
    recurrence_boost: float
    tag_boost: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "score": round(self.score, 2),
            "severity": self.severity.label,
            "priority": self.priority,
            "recurrence_boost": round(self.recurrence_boost, 2),
            "tag_boost": round(self.tag_boost, 2),
            "factors": [
                {
                    "name": factor.name,
                    "raw_score": round(factor.raw_score, 2),
                    "weight": round(factor.weight, 4),
                    "weighted_score": round(factor.weighted_score, 2),
                    "rationale": factor.rationale,
                }
                for factor in self.factors
            ],
        }


class SeverityScorer:
    """Computes explainable composite severity scores and queue priorities."""

    _DEFAULT_TAG_BOOSTS: dict[str, float] = {
        "pii": 8.0,
        "pci": 9.0,
        "credentials": 10.0,
        "ransomware": 15.0,
        "production": 6.0,
        "privileged": 8.0,
        "active_exploitation": 12.0,
    }

    def __init__(
        self,
        weights: ScoringWeights | None = None,
        tag_boosts: dict[str, float] | None = None,
        max_recurrence_boost: float = 12.0,
    ) -> None:
        self.weights = (weights or ScoringWeights()).validated()
        self.tag_boosts = dict(self._DEFAULT_TAG_BOOSTS if tag_boosts is None else tag_boosts)
        self.max_recurrence_boost = max(0.0, max_recurrence_boost)

    def score(self, context: SeverityContext) -> SeverityAssessment:
        """Evaluate a single alert context and return a detailed assessment."""
        base_raw = _BASE_SCORES[context.base_severity]
        crit_key = context.asset_criticality.strip().lower()
        crit_raw = _CRITICALITY_SCORES.get(crit_key, 50.0)
        conf_raw = _clamp(context.confidence * 100.0)
        exp_key = context.exposure.strip().lower()
        exp_raw = _EXPOSURE_SCORES.get(exp_key, 40.0)

        if context.threat_intel_match:
            ti_raw = _clamp(max(75.0, context.threat_intel_score * 100.0))
            ti_rationale = "Confirmed match in threat intelligence feeds"
        elif context.threat_intel_score > 0:
            ti_raw = _clamp(context.threat_intel_score * 100.0)
            ti_rationale = "Partial threat intelligence reputation signal"
        else:
            ti_raw = 0.0
            ti_rationale = "No threat intelligence indicator hit"

        entities = max(1, context.affected_entities)
        if entities == 1:
            blast_raw = 20.0
        elif entities <= 5:
            blast_raw = 45.0
        elif entities <= 25:
            blast_raw = 75.0
        else:
            blast_raw = 100.0

        factors = (
            SeverityFactor(
                name="base_severity",
                raw_score=base_raw,
                weight=self.weights.base_severity,
                weighted_score=base_raw * self.weights.base_severity,
                rationale=f"Source alert severity is {context.base_severity.label}",
            ),
            SeverityFactor(
                name="asset_criticality",
                raw_score=crit_raw,
                weight=self.weights.asset_criticality,
                weighted_score=crit_raw * self.weights.asset_criticality,
                rationale=f"Asset tier classified as '{crit_key}'",
            ),
            SeverityFactor(
                name="confidence",
                raw_score=conf_raw,
                weight=self.weights.confidence,
                weighted_score=conf_raw * self.weights.confidence,
                rationale=f"Detector confidence at {conf_raw:.0f}%",
            ),
            SeverityFactor(
                name="exposure",
                raw_score=exp_raw,
                weight=self.weights.exposure,
                weighted_score=exp_raw * self.weights.exposure,
                rationale=f"Network exposure scope is '{exp_key}'",
            ),
            SeverityFactor(
                name="threat_intel",
                raw_score=ti_raw,
                weight=self.weights.threat_intel,
                weighted_score=ti_raw * self.weights.threat_intel,
                rationale=ti_rationale,
            ),
            SeverityFactor(
                name="blast_radius",
                raw_score=blast_raw,
                weight=self.weights.blast_radius,
                weighted_score=blast_raw * self.weights.blast_radius,
                rationale=f"{entities} affected entity(ies)",
            ),
        )

        subtotal = sum(factor.weighted_score for factor in factors)
        extra_hits = max(0, context.recurrence_count - 1)
        recurrence_boost = min(self.max_recurrence_boost, extra_hits * 2.5)
        tag_boost = min(
            20.0,
            sum(self.tag_boosts.get(tag.lower(), 0.0) for tag in context.tags),
        )
        final_score = _clamp(subtotal + recurrence_boost + tag_boost)
        severity = self.map_severity(final_score)
        priority = self.map_priority(final_score)
        return SeverityAssessment(
            alert_id=context.alert_id,
            score=final_score,
            severity=severity,
            priority=priority,
            factors=factors,
            recurrence_boost=recurrence_boost,
            tag_boost=tag_boost,
        )

    def rank(self, contexts: list[SeverityContext]) -> list[SeverityAssessment]:
        """Score and sort multiple alert contexts from highest to lowest risk."""
        assessments = [self.score(ctx) for ctx in contexts]
        return sorted(assessments, key=lambda item: item.score, reverse=True)

    @staticmethod
    def map_severity(score: float) -> SeverityLevel:
        """Translate a 0-100 score into a discrete ``SeverityLevel``."""
        if score >= 85.0:
            return SeverityLevel.CRITICAL
        if score >= 68.0:
            return SeverityLevel.HIGH
        if score >= 45.0:
            return SeverityLevel.MEDIUM
        if score >= 20.0:
            return SeverityLevel.LOW
        return SeverityLevel.INFO

    @staticmethod
    def map_priority(score: float) -> str:
        """Translate a 0-100 score into an operational queue priority."""
        if score >= 85.0:
            return "P1"
        if score >= 65.0:
            return "P2"
        if score >= 40.0:
            return "P3"
        return "P4"
