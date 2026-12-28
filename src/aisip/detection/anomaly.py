"""Statistical z-score and EWMA anomaly detector for numeric telemetry."""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Sequence

from aisip.detection.base import (
    DetectionContext,
    SecurityEvent,
    Severity,
    Signal,
    make_signal_id,
)


@dataclass(slots=True)
class RollingStats:
    """Welford online estimator for mean, variance, and EWMA."""

    alpha: float = 0.2
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    ewma: float | None = None
    ewma_var: float = 0.0

    @property
    def variance(self) -> float:
        return self.m2 / (self.count - 1) if self.count > 1 else 0.0

    @property
    def std_dev(self) -> float:
        return math.sqrt(self.variance)

    def z_score(self, value: float) -> float:
        """Compute classical z-score against observations seen so far."""
        sd = self.std_dev
        if sd <= 1e-12:
            return 0.0
        return (value - self.mean) / sd

    def ewma_score(self, value: float) -> float:
        """Compute deviation score relative to the current EWMA estimate."""
        if self.ewma is None:
            return 0.0
        ewma_sd = math.sqrt(self.ewma_var)
        if ewma_sd <= 1e-12:
            return 0.0
        return (value - self.ewma) / ewma_sd

    def update(self, value: float) -> None:
        """Incorporate a new numeric observation."""
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2

        if self.ewma is None:
            self.ewma = value
            self.ewma_var = 0.0
        else:
            diff = value - self.ewma
            self.ewma = (1.0 - self.alpha) * self.ewma + self.alpha * value
            self.ewma_var = (1.0 - self.alpha) * (self.ewma_var + self.alpha * diff * diff)


@dataclass(frozen=True, slots=True)
class AnomalyConfig:
    """Configuration for z-score and EWMA telemetry alerting."""

    metric_fields: tuple[str, ...] = ("value", "count", "bytes_out", "latency_ms")
    z_threshold: float = 3.0
    ewma_threshold: float = 3.2
    ewma_alpha: float = 0.2
    min_warmup: int = 10
    update_on_anomaly: bool = False


class StatisticalAnomalyDetector:
    """Detects numeric log spikes or drops via z-score and EWMA tracking."""

    name = "statistical_anomaly_detector"

    def __init__(self, config: AnomalyConfig | None = None) -> None:
        self.config = config or AnomalyConfig()
        self._series: dict[tuple[str, str], RollingStats] = {}

    def get_stats(self, series_key: str, metric: str) -> RollingStats | None:
        """Return rolling statistics tracked for a series/metric pair."""
        return self._series.get((series_key, metric))

    def evaluate(
        self,
        events: Sequence[SecurityEvent],
        context: DetectionContext | None = None,
    ) -> list[Signal]:
        ordered = sorted(events, key=lambda e: e.timestamp)
        signals: list[Signal] = []

        for event in ordered:
            series_key = event.entity or event.source or "global"
            for metric in self.config.metric_fields:
                raw = event.attributes.get(metric)
                if not isinstance(raw, (int, float)) or isinstance(raw, bool):
                    continue
                val = float(raw)
                key = (series_key, metric)
                stats = self._series.setdefault(key, RollingStats(alpha=self.config.ewma_alpha))

                is_ready = stats.count >= self.config.min_warmup
                z = stats.z_score(val) if is_ready else 0.0
                ewma_z = stats.ewma_score(val) if is_ready else 0.0
                triggered = is_ready and (
                    abs(z) >= self.config.z_threshold
                    or abs(ewma_z) >= self.config.ewma_threshold
                )

                if triggered:
                    signals.append(
                        self._build_signal(event, series_key, metric, val, z, ewma_z, stats)
                    )
                    if self.config.update_on_anomaly:
                        stats.update(val)
                else:
                    stats.update(val)
        return signals

    def _build_signal(
        self,
        event: SecurityEvent,
        series_key: str,
        metric: str,
        value: float,
        z: float,
        ewma_z: float,
        stats: RollingStats,
    ) -> Signal:
        peak = max(abs(z), abs(ewma_z))
        direction = "spike" if (z if abs(z) >= abs(ewma_z) else ewma_z) > 0 else "drop"
        if peak >= 5.0:
            severity = Severity.HIGH
        elif peak >= 4.0:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
        confidence = min(0.95, 0.45 + 0.08 * peak)
        return Signal(
            signal_id=make_signal_id(self.name, f"{series_key}:{metric}:{event.event_id}"),
            detector=self.name,
            title=f"Statistical {direction} in {metric}",
            summary=(
                f"Metric '{metric}' on '{series_key}' recorded {value:.2f} "
                f"(mean={stats.mean:.2f}, z={z:.2f}, ewma_z={ewma_z:.2f})."
            ),
            severity=severity,
            confidence=confidence,
            timestamp=event.timestamp,
            category="statistical_anomaly",
            entity=series_key,
            event_ids=(event.event_id,),
            tags=("anomaly", "zscore", "ewma", direction),
            evidence={
                "metric": metric,
                "value": value,
                "mean": round(stats.mean, 4),
                "std_dev": round(stats.std_dev, 4),
                "z_score": round(z, 3),
                "ewma_score": round(ewma_z, 3),
                "sample_count": stats.count,
            },
        )
