"""Multi-stage signal correlator linking alerts across high-level lifecycle stages."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Mapping, Sequence

from aisip.detection.base import Severity, Signal, make_signal_id

DEFAULT_STAGE_ORDER: tuple[str, ...] = (
    "initial_access",
    "credential_access",
    "discovery",
    "exfiltration",
)

_TACTIC_STAGE_ALIAS: Mapping[str, str] = {
    "reconnaissance": "initial_access",
    "initial_access": "initial_access",
    "execution": "initial_access",
    "credential_access": "credential_access",
    "authentication_abuse": "credential_access",
    "discovery": "discovery",
    "lateral_movement": "discovery",
    "collection": "exfiltration",
    "exfiltration": "exfiltration",
    "impact": "exfiltration",
}


@dataclass(frozen=True, slots=True)
class CorrelatorConfig:
    """Correlation window and escalation thresholds."""

    window_seconds: int = 3600
    min_distinct_stages: int = 2
    min_signals: int = 2
    stage_order: tuple[str, ...] = DEFAULT_STAGE_ORDER


@dataclass(slots=True)
class CorrelatedIncident:
    """Grouped sequence of signals exhibiting multi-stage progression."""

    incident_id: str
    entity: str
    stages: tuple[str, ...]
    signals: tuple[Signal, ...]
    start_time: datetime
    end_time: datetime
    severity: Severity
    confidence: float
    ordered_progression: bool = False
    metadata: dict[str, object] = field(default_factory=dict)

    def to_signal(self, detector_name: str = "kill_chain_correlator") -> Signal:
        """Convert this correlated incident into a high-level composite Signal."""
        event_ids: list[str] = []
        seen_events: set[str] = set()
        for sig in self.signals:
            for eid in sig.event_ids:
                if eid not in seen_events:
                    seen_events.add(eid)
                    event_ids.append(eid)
        return Signal(
            signal_id=make_signal_id(detector_name, self.incident_id),
            detector=detector_name,
            title="Multi-stage correlated activity detected",
            summary=(
                f"Entity '{self.entity}' triggered {len(self.signals)} signals "
                f"across {len(self.stages)} stages: {' -> '.join(self.stages)}."
            ),
            severity=self.severity,
            confidence=self.confidence,
            timestamp=self.end_time,
            category="correlated_incident",
            tactic=self.stages[-1] if self.stages else None,
            entity=self.entity,
            event_ids=tuple(event_ids[:40]),
            tags=("correlated", "multi_stage") + self.stages,
            evidence={
                "incident_id": self.incident_id,
                "signal_count": len(self.signals),
                "stages": list(self.stages),
                "ordered_progression": self.ordered_progression,
                "source_signal_ids": [s.signal_id for s in self.signals],
            },
        )


class KillChainCorrelator:
    """Links individual detector signals into multi-stage incident timelines."""

    name = "kill_chain_correlator"

    def __init__(self, config: CorrelatorConfig | None = None) -> None:
        self.config = config or CorrelatorConfig()
        self._stage_rank = {stage: idx for idx, stage in enumerate(self.config.stage_order)}

    def map_stage(self, signal: Signal) -> str | None:
        """Map a signal's tactic or category onto a high-level lifecycle stage."""
        for candidate in (signal.tactic, signal.category):
            if candidate:
                normalized = candidate.lower().replace("-", "_").replace(" ", "_")
                if normalized in self._stage_rank:
                    return normalized
                mapped = _TACTIC_STAGE_ALIAS.get(normalized)
                if mapped and mapped in self._stage_rank:
                    return mapped
        return None

    def correlate(self, signals: Sequence[Signal]) -> list[CorrelatedIncident]:
        """Group related signals by entity and sliding time window."""
        by_entity: dict[str, list[Signal]] = defaultdict(list)
        for signal in signals:
            if not signal.entity:
                continue
            by_entity[signal.entity].append(signal)

        window = timedelta(seconds=self.config.window_seconds)
        incidents: list[CorrelatedIncident] = []

        for entity, entity_signals in by_entity.items():
            ordered = sorted(entity_signals, key=lambda s: s.timestamp)
            for cluster in self._partition_clusters(ordered, window):
                incident = self._evaluate_cluster(entity, cluster)
                if incident is not None:
                    incidents.append(incident)

        return sorted(incidents, key=lambda inc: (-inc.severity.rank, inc.end_time))

    def correlate_to_signals(self, signals: Sequence[Signal]) -> list[Signal]:
        """Run correlation and return composite Signal objects."""
        return [incident.to_signal(self.name) for incident in self.correlate(signals)]

    @staticmethod
    def _partition_clusters(
        ordered: Sequence[Signal],
        window: timedelta,
    ) -> list[list[Signal]]:
        clusters: list[list[Signal]] = []
        current: list[Signal] = []
        for signal in ordered:
            if not current or signal.timestamp - current[0].timestamp <= window:
                current.append(signal)
            else:
                clusters.append(current)
                current = [signal]
        if current:
            clusters.append(current)
        return clusters

    def _evaluate_cluster(
        self,
        entity: str,
        cluster: Sequence[Signal],
    ) -> CorrelatedIncident | None:
        if len(cluster) < self.config.min_signals:
            return None

        stage_sequence: list[str] = []
        for sig in cluster:
            stage = self.map_stage(sig)
            if stage and (not stage_sequence or stage_sequence[-1] != stage):
                stage_sequence.append(stage)

        distinct_stages = tuple(dict.fromkeys(stage_sequence))
        if len(distinct_stages) < self.config.min_distinct_stages:
            return None

        ranks = [self._stage_rank[s] for s in distinct_stages]
        ordered_progression = all(a < b for a, b in zip(ranks, ranks[1:]))

        max_sev = max(sig.severity for sig in cluster)
        if len(distinct_stages) >= 3 or ordered_progression:
            severity = Severity.CRITICAL if max_sev >= Severity.HIGH else Severity.HIGH
        else:
            severity = max(max_sev, Severity.MEDIUM)

        avg_conf = sum(sig.confidence for sig in cluster) / len(cluster)
        bonus = 0.08 * (len(distinct_stages) - 1) + (0.07 if ordered_progression else 0.0)
        confidence = min(0.98, round(avg_conf + bonus, 3))

        start_time = cluster[0].timestamp
        end_time = cluster[-1].timestamp
        inc_id = make_signal_id(self.name, f"{entity}:{start_time.isoformat()}:{len(cluster)}")
        return CorrelatedIncident(
            incident_id=inc_id.replace("sig-", "inc-"),
            entity=entity,
            stages=distinct_stages,
            signals=tuple(cluster),
            start_time=start_time,
            end_time=end_time,
            severity=severity,
            confidence=confidence,
            ordered_progression=ordered_progression,
        )
