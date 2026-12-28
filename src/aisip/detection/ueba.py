"""UEBA baseline profiling and peer-group behavioral deviation engine."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import math
from typing import Mapping, Sequence

from aisip.detection.base import (
    DetectionContext,
    SecurityEvent,
    Severity,
    Signal,
    make_signal_id,
)


@dataclass(slots=True)
class EntityProfile:
    """Learned behavioral baseline for a single user or host entity."""

    entity_id: str
    peer_group: str = "default"
    event_count: int = 0
    active_hours: Counter[int] = field(default_factory=Counter)
    event_types: Counter[str] = field(default_factory=Counter)
    resources: Counter[str] = field(default_factory=Counter)
    volume_sum: float = 0.0
    volume_sq_sum: float = 0.0
    volume_samples: int = 0

    def observe(self, event: SecurityEvent) -> None:
        """Update profile counters from a benign/baseline event."""
        self.event_count += 1
        self.active_hours[event.timestamp.hour] += 1
        self.event_types[event.event_type] += 1
        resource = event.attributes.get("resource")
        if isinstance(resource, str) and resource:
            self.resources[resource] += 1
        volume = event.attributes.get("bytes_out")
        if isinstance(volume, (int, float)) and not isinstance(volume, bool):
            val = float(volume)
            self.volume_samples += 1
            self.volume_sum += val
            self.volume_sq_sum += val * val

    @property
    def mean_volume(self) -> float:
        return self.volume_sum / self.volume_samples if self.volume_samples else 0.0

    @property
    def std_volume(self) -> float:
        if self.volume_samples < 2:
            return 0.0
        mean = self.mean_volume
        variance = max(0.0, (self.volume_sq_sum / self.volume_samples) - mean * mean)
        return math.sqrt(variance)

    def hour_probability(self, hour: int) -> float:
        if self.event_count == 0:
            return 1.0
        return self.active_hours.get(hour, 0) / self.event_count


@dataclass(frozen=True, slots=True)
class UEBAConfig:
    """Risk weighting and threshold parameters for UEBA scoring."""

    min_profile_events: int = 10
    risk_threshold: float = 0.65
    unusual_hour_weight: float = 0.3
    new_resource_weight: float = 0.35
    peer_deviation_weight: float = 0.35


class UEBADetector:
    """Profiles entities and scores behavioral drift against self and peer group."""

    name = "ueba_detector"

    def __init__(
        self,
        config: UEBAConfig | None = None,
        peer_assignments: Mapping[str, str] | None = None,
    ) -> None:
        self.config = config or UEBAConfig()
        self._peer_assignments: dict[str, str] = dict(peer_assignments or {})
        self._profiles: dict[str, EntityProfile] = {}

    def assign_peer_group(self, entity_id: str, peer_group: str) -> None:
        """Assign an entity to a named peer group."""
        self._peer_assignments[entity_id] = peer_group
        if entity_id in self._profiles:
            self._profiles[entity_id].peer_group = peer_group

    def get_profile(self, entity_id: str) -> EntityProfile | None:
        """Return the learned baseline profile for an entity."""
        return self._profiles.get(entity_id)

    def train(self, events: Sequence[SecurityEvent]) -> int:
        """Fit baseline profiles from historical telemetry events."""
        count = 0
        for event in events:
            entity_id = event.entity or event.user or event.src_ip
            if not entity_id:
                continue
            profile = self._ensure_profile(entity_id)
            profile.observe(event)
            count += 1
        return count

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        peer_stats = self._compute_peer_stats()
        signals: list[Signal] = []

        for event in events:
            entity_id = event.entity or event.user or event.src_ip
            if not entity_id:
                continue
            profile = self._ensure_profile(entity_id)
            if profile.event_count < self.config.min_profile_events:
                profile.observe(event)
                continue

            risk, reasons = self._score_event(event, profile, peer_stats)
            if risk >= self.config.risk_threshold:
                signals.append(self._build_signal(event, profile, risk, reasons))
            profile.observe(event)
        return signals

    def _ensure_profile(self, entity_id: str) -> EntityProfile:
        if entity_id not in self._profiles:
            group = self._peer_assignments.get(entity_id, "default")
            self._profiles[entity_id] = EntityProfile(entity_id=entity_id, peer_group=group)
        return self._profiles[entity_id]

    def _compute_peer_stats(self) -> dict[str, tuple[float, float, set[str]]]:
        grouped: dict[str, list[EntityProfile]] = defaultdict(list)
        for profile in self._profiles.values():
            grouped[profile.peer_group].append(profile)

        stats: dict[str, tuple[float, float, set[str]]] = {}
        for group, members in grouped.items():
            vols = [m.mean_volume for m in members if m.volume_samples > 0]
            mean = sum(vols) / len(vols) if vols else 0.0
            if len(vols) > 1:
                var = sum((v - mean) ** 2 for v in vols) / len(vols)
                sd = math.sqrt(var)
            else:
                sd = 0.0
            common_resources: set[str] = set()
            for member in members:
                common_resources.update(member.resources.keys())
            stats[group] = (mean, sd, common_resources)
        return stats

    def _score_event(
        self,
        event: SecurityEvent,
        profile: EntityProfile,
        peer_stats: Mapping[str, tuple[float, float, set[str]]],
    ) -> tuple[float, list[str]]:
        risk = 0.0
        reasons: list[str] = []

        if profile.hour_probability(event.timestamp.hour) < 0.02:
            risk += self.config.unusual_hour_weight
            reasons.append(f"unusual_hour:{event.timestamp.hour}")

        resource = event.attributes.get("resource")
        if isinstance(resource, str) and resource and resource not in profile.resources:
            risk += self.config.new_resource_weight
            reasons.append(f"new_resource:{resource}")

        peer_mean, peer_sd, peer_resources = peer_stats.get(
            profile.peer_group, (0.0, 0.0, set())
        )
        volume = event.attributes.get("bytes_out")
        if isinstance(volume, (int, float)) and not isinstance(volume, bool) and peer_sd > 0:
            z = (float(volume) - peer_mean) / peer_sd
            if z >= 2.5:
                risk += self.config.peer_deviation_weight
                reasons.append(f"peer_volume_z:{z:.2f}")
        elif isinstance(resource, str) and resource and peer_resources and resource not in peer_resources:
            risk += self.config.peer_deviation_weight * 0.7
            reasons.append("rare_peer_resource")

        return min(1.0, risk), reasons

    def _build_signal(
        self,
        event: SecurityEvent,
        profile: EntityProfile,
        risk: float,
        reasons: Sequence[str],
    ) -> Signal:
        if risk >= 0.85:
            severity = Severity.HIGH
        elif risk >= 0.7:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
        return Signal(
            signal_id=make_signal_id(self.name, f"{profile.entity_id}:{event.event_id}"),
            detector=self.name,
            title="Entity behavioral deviation detected",
            summary=(
                f"Entity '{profile.entity_id}' (peer group '{profile.peer_group}') "
                f"reached risk score {risk:.2f}: {', '.join(reasons)}."
            ),
            severity=severity,
            confidence=round(min(0.95, risk), 3),
            timestamp=event.timestamp,
            category="behavioral_anomaly",
            entity=profile.entity_id,
            event_ids=(event.event_id,),
            tags=("ueba", profile.peer_group),
            evidence={"risk_score": round(risk, 3), "reasons": list(reasons)},
        )
