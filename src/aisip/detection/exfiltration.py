"""Outbound data exfiltration volume and asymmetry anomaly detector."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Sequence

from aisip.detection.base import (
    DetectionContext,
    SecurityEvent,
    Severity,
    Signal,
    make_signal_id,
)

_EGRESS_EVENT_TYPES = frozenset({"network", "netflow", "egress", "proxy", "firewall", "http"})


@dataclass(frozen=True, slots=True)
class ExfiltrationConfig:
    """Configuration controlling outbound volume anomaly detection."""

    absolute_bytes_threshold: int = 100 * 1024 * 1024  # 100 MiB
    baseline_multiplier: float = 4.0
    min_egress_ratio: float = 0.75
    min_events: int = 1
    allowlisted_destinations: frozenset[str] = frozenset()


@dataclass(slots=True)
class _TransferSummary:
    bytes_out: int = 0
    bytes_in: int = 0
    destinations: set[str] = field(default_factory=set)
    event_ids: list[str] = field(default_factory=list)
    latest: datetime | None = None

    @property
    def egress_ratio(self) -> float:
        total = self.bytes_out + self.bytes_in
        return self.bytes_out / total if total > 0 else 0.0


class ExfiltrationDetector:
    """Flags anomalous outbound transfer volume relative to thresholds or baselines."""

    name = "exfiltration_detector"

    def __init__(
        self,
        config: ExfiltrationConfig | None = None,
        entity_baselines: Mapping[str, float] | None = None,
    ) -> None:
        self.config = config or ExfiltrationConfig()
        self._baselines: dict[str, float] = dict(entity_baselines or {})

    def set_baseline(self, entity: str, expected_bytes_out: float) -> None:
        """Register or update the expected outbound byte baseline for an entity."""
        if expected_bytes_out < 0:
            raise ValueError("baseline bytes must be non-negative")
        self._baselines[entity] = expected_bytes_out

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        summaries: dict[str, _TransferSummary] = defaultdict(_TransferSummary)
        for event in events:
            if event.event_type.lower() not in _EGRESS_EVENT_TYPES:
                continue
            dst = event.dst_ip or str(event.attributes.get("destination", ""))
            if dst and dst in self.config.allowlisted_destinations:
                continue
            entity = event.entity or event.src_ip or event.user
            if not entity:
                continue
            bytes_out = self._safe_int(event.attributes.get("bytes_out", 0))
            bytes_in = self._safe_int(event.attributes.get("bytes_in", 0))
            if bytes_out <= 0 and bytes_in <= 0:
                continue

            summary = summaries[entity]
            summary.bytes_out += bytes_out
            summary.bytes_in += bytes_in
            if dst:
                summary.destinations.add(dst)
            summary.event_ids.append(event.event_id)
            if summary.latest is None or event.timestamp > summary.latest:
                summary.latest = event.timestamp

        signals: list[Signal] = []
        for entity, summary in summaries.items():
            signal = self._evaluate_summary(entity, summary)
            if signal is not None:
                signals.append(signal)
        return signals

    def _evaluate_summary(self, entity: str, summary: _TransferSummary) -> Signal | None:
        if len(summary.event_ids) < self.config.min_events or summary.latest is None:
            return None

        baseline = self._baselines.get(entity)
        exceeds_absolute = summary.bytes_out >= self.config.absolute_bytes_threshold
        exceeds_baseline = (
            baseline is not None
            and baseline > 0
            and summary.bytes_out >= baseline * self.config.baseline_multiplier
        )
        asymmetric = summary.egress_ratio >= self.config.min_egress_ratio

        if not (exceeds_absolute or exceeds_baseline):
            return None
        if not asymmetric and not exceeds_absolute:
            return None

        ratio_to_baseline = round(summary.bytes_out / baseline, 2) if baseline else None
        if exceeds_absolute and exceeds_baseline:
            severity = Severity.CRITICAL
            confidence = 0.92
        elif exceeds_baseline:
            severity = Severity.HIGH
            confidence = 0.84
        else:
            severity = Severity.HIGH if asymmetric else Severity.MEDIUM
            confidence = 0.78

        mb_out = summary.bytes_out / (1024 * 1024)
        reason = (
            f"{ratio_to_baseline}x baseline"
            if ratio_to_baseline is not None
            else f"exceeded threshold"
        )
        return Signal(
            signal_id=make_signal_id(self.name, f"{entity}:{summary.event_ids[-1]}"),
            detector=self.name,
            title="Anomalous outbound data volume",
            summary=(
                f"Entity '{entity}' transferred {mb_out:.2f} MiB outbound ({reason}, "
                f"egress ratio {summary.egress_ratio:.2f})."
            ),
            severity=severity,
            confidence=confidence,
            timestamp=summary.latest,
            category="data_exfiltration",
            tactic="exfiltration",
            entity=entity,
            event_ids=tuple(summary.event_ids[-20:]),
            tags=("exfiltration", "volume_anomaly"),
            evidence={
                "bytes_out": summary.bytes_out,
                "bytes_in": summary.bytes_in,
                "egress_ratio": round(summary.egress_ratio, 3),
                "baseline_bytes_out": baseline,
                "ratio_to_baseline": ratio_to_baseline,
                "destination_count": len(summary.destinations),
            },
        )

    @staticmethod
    def _safe_int(value: object) -> int:
        try:
            parsed = int(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 0
        return max(0, parsed)
