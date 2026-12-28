"""Weighted identity risk-score aggregator across security domains."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Mapping


class RiskBand(str, Enum):
    """Categorical risk tier mapped from a 0-100 composite identity score."""

    LOW = "low"
    MODERATE = "moderate"
    ELEVATED = "elevated"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class IdentityComponentScores:
    """Normalized component risk scores (0-100) for a single identity."""

    identity_id: str
    display_name: str
    hygiene_score: float = 0.0
    session_score: float = 0.0
    key_rotation_score: float = 0.0
    oauth_score: float = 0.0
    is_privileged: bool = False
    is_external: bool = False
    active_alerts: int = 0

    def __post_init__(self) -> None:
        for name, value in (
            ("hygiene_score", self.hygiene_score),
            ("session_score", self.session_score),
            ("key_rotation_score", self.key_rotation_score),
            ("oauth_score", self.oauth_score),
        ):
            if not 0.0 <= value <= 100.0:
                raise ValueError(f"{name} must be within [0, 100]")
        if self.active_alerts < 0:
            raise ValueError("active_alerts must be non-negative")


@dataclass(frozen=True, slots=True)
class IdentityRiskProfile:
    """Final aggregated risk score and explainable breakdown for an identity."""

    identity_id: str
    display_name: str
    composite_score: float
    risk_band: RiskBand
    component_contributions: dict[str, float]
    drivers: tuple[str, ...]
    priority_rank: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize the identity risk profile to a JSON-compatible dictionary."""
        return {
            "identity_id": self.identity_id,
            "display_name": self.display_name,
            "composite_score": round(self.composite_score, 2),
            "risk_band": self.risk_band.value,
            "component_contributions": {k: round(v, 2) for k, v in self.component_contributions.items()},
            "drivers": list(self.drivers),
            "priority_rank": self.priority_rank,
        }


@dataclass(frozen=True, slots=True)
class PopulationRiskSummary:
    """Aggregate posture summary across a population of evaluated identities."""

    total_identities: int
    average_score: float
    max_score: float
    counts_by_band: dict[str, int]
    top_risk_identities: tuple[IdentityRiskProfile, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the population risk summary to a dictionary."""
        return {
            "total_identities": self.total_identities,
            "average_score": round(self.average_score, 2),
            "max_score": round(self.max_score, 2),
            "counts_by_band": dict(self.counts_by_band),
            "top_risk_identities": [p.to_dict() for p in self.top_risk_identities],
        }


DEFAULT_WEIGHTS: dict[str, float] = {
    "hygiene": 0.25,
    "session": 0.35,
    "key_rotation": 0.20,
    "oauth": 0.20,
}


def classify_risk_band(score: float) -> RiskBand:
    """Map a 0-100 composite identity risk score to a qualitative band."""
    if score >= 80.0:
        return RiskBand.CRITICAL
    if score >= 55.0:
        return RiskBand.ELEVATED
    if score >= 25.0:
        return RiskBand.MODERATE
    return RiskBand.LOW


class IdentityRiskAggregator:
    """Combine per-domain risk signals into a prioritized identity risk score."""

    def __init__(
        self,
        *,
        weights: Mapping[str, float] | None = None,
        privileged_multiplier: float = 1.2,
        external_bonus: float = 5.0,
        alert_bonus_each: float = 4.0,
        max_alert_bonus: float = 16.0,
    ) -> None:
        raw_weights = dict(weights if weights is not None else DEFAULT_WEIGHTS)
        required = set(DEFAULT_WEIGHTS)
        if set(raw_weights) != required:
            raise ValueError(f"weights must define exactly: {sorted(required)}")
        total = sum(raw_weights.values())
        if total <= 0.0 or any(v < 0.0 for v in raw_weights.values()):
            raise ValueError("weights must be non-negative and sum to a positive value")
        self.weights = {k: v / total for k, v in raw_weights.items()}
        self.privileged_multiplier = privileged_multiplier
        self.external_bonus = external_bonus
        self.alert_bonus_each = alert_bonus_each
        self.max_alert_bonus = max_alert_bonus

    def score_identity(self, scores: IdentityComponentScores) -> IdentityRiskProfile:
        """Compute an explainable composite risk profile for a single identity."""
        components = {
            "hygiene": scores.hygiene_score,
            "session": scores.session_score,
            "key_rotation": scores.key_rotation_score,
            "oauth": scores.oauth_score,
        }
        contributions = {name: value * self.weights[name] for name, value in components.items()}
        base_score = sum(contributions.values())

        drivers: list[str] = [
            f"{name}_risk={value:.0f}"
            for name, value in sorted(components.items(), key=lambda item: -item[1])
            if value >= 40.0
        ]

        adjusted = base_score
        if scores.is_external and base_score > 0.0:
            adjusted += self.external_bonus
            drivers.append("external_identity")

        if scores.active_alerts > 0:
            bonus = min(self.max_alert_bonus, scores.active_alerts * self.alert_bonus_each)
            adjusted += bonus
            drivers.append(f"active_alerts={scores.active_alerts}")

        if scores.is_privileged and adjusted > 0.0:
            adjusted *= self.privileged_multiplier
            drivers.append("privileged_account")

        final_score = max(0.0, min(100.0, adjusted))
        return IdentityRiskProfile(
            identity_id=scores.identity_id,
            display_name=scores.display_name,
            composite_score=final_score,
            risk_band=classify_risk_band(final_score),
            component_contributions=contributions,
            drivers=tuple(drivers),
        )

    def summarize(
        self,
        items: Iterable[IdentityComponentScores],
        *,
        top_n: int = 10,
    ) -> PopulationRiskSummary:
        """Score a population of identities, rank them, and return posture metrics."""
        scored = [self.score_identity(item) for item in items]
        scored.sort(key=lambda profile: (-profile.composite_score, profile.identity_id))

        ranked = [
            IdentityRiskProfile(
                identity_id=profile.identity_id,
                display_name=profile.display_name,
                composite_score=profile.composite_score,
                risk_band=profile.risk_band,
                component_contributions=profile.component_contributions,
                drivers=profile.drivers,
                priority_rank=idx,
            )
            for idx, profile in enumerate(scored, start=1)
        ]

        counts: Counter[str] = Counter(p.risk_band.value for p in ranked)
        band_map = {band.value: counts.get(band.value, 0) for band in RiskBand}
        total = len(ranked)
        avg = (sum(p.composite_score for p in ranked) / total) if total else 0.0
        peak = max((p.composite_score for p in ranked), default=0.0)

        return PopulationRiskSummary(
            total_identities=total,
            average_score=avg,
            max_score=peak,
            counts_by_band=band_map,
            top_risk_identities=tuple(ranked[: max(1, top_n)]),
        )
