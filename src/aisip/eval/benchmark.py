"""Deterministic synthetic SOC alert dataset and detector benchmark harness."""

from __future__ import annotations

import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from aisip.eval.metrics import (
    ClassificationMetrics,
    compute_classification_metrics,
    compute_roc_auc,
    per_category_metrics,
)


@dataclass(frozen=True)
class SyntheticAlertSample:
    """Labeled synthetic SOC telemetry sample for detector benchmarking."""

    sample_id: str
    scenario: str
    is_malicious: bool
    severity_hint: str
    source_ip: str
    message: str
    features: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class BenchmarkReport:
    """Aggregated evaluation result produced by ``run_benchmark``."""

    detector_name: str
    sample_count: int
    threshold: float
    elapsed_ms: float
    throughput_eps: float
    roc_auc: float
    metrics: ClassificationMetrics
    by_scenario: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector_name": self.detector_name,
            "sample_count": self.sample_count,
            "threshold": self.threshold,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "throughput_eps": round(self.throughput_eps, 1),
            "roc_auc": round(self.roc_auc, 4),
            "metrics": self.metrics.to_dict(),
            "by_scenario": dict(self.by_scenario),
        }


def generate_synthetic_soc_dataset(
    total_samples: int = 200,
    *,
    malicious_ratio: float = 0.35,
    seed: int = 42,
) -> list[SyntheticAlertSample]:
    """Generate a reproducible labeled SOC benchmark dataset using RFC 5737 test IPs."""
    if total_samples <= 0:
        raise ValueError("total_samples must be positive")
    if not 0.0 < malicious_ratio < 1.0:
        raise ValueError("malicious_ratio must be strictly between 0 and 1")

    rng = random.Random(seed)  # noqa: S311 - deterministic synthetic eval data
    malicious_count = max(1, int(round(total_samples * malicious_ratio)))
    scenarios = ("ssh_brute_force", "dns_tunneling", "impossible_travel", "sqli_probe")
    samples: list[SyntheticAlertSample] = []

    for idx in range(total_samples):
        is_bad = idx < malicious_count
        if is_bad:
            scenario = scenarios[idx % len(scenarios)]
            octet = rng.randint(1, 250)
            if scenario == "ssh_brute_force":
                failed = float(rng.randint(18, 95))
                samples.append(
                    SyntheticAlertSample(
                        sample_id=f"syn-{idx:04d}",
                        scenario=scenario,
                        is_malicious=True,
                        severity_hint="high",
                        source_ip=f"198.51.100.{octet}",
                        message=f"Failed password for admin ({int(failed)} attempts)",
                        features={"failed_logins": failed, "entropy": rng.uniform(2.1, 3.2), "geo_kmh": 0.0},
                    )
                )
            elif scenario == "dns_tunneling":
                entropy = rng.uniform(4.1, 5.2)
                samples.append(
                    SyntheticAlertSample(
                        sample_id=f"syn-{idx:04d}",
                        scenario=scenario,
                        is_malicious=True,
                        severity_hint="medium",
                        source_ip=f"192.0.2.{octet}",
                        message="High-entropy DNS TXT query burst detected",
                        features={"failed_logins": 0.0, "entropy": entropy, "geo_kmh": 0.0},
                    )
                )
            elif scenario == "impossible_travel":
                speed = rng.uniform(950.0, 2600.0)
                samples.append(
                    SyntheticAlertSample(
                        sample_id=f"syn-{idx:04d}",
                        scenario=scenario,
                        is_malicious=True,
                        severity_hint="critical",
                        source_ip=f"203.0.113.{octet}",
                        message=f"SSO login anomaly implied velocity {speed:.0f} km/h",
                        features={"failed_logins": 1.0, "entropy": rng.uniform(2.0, 3.0), "geo_kmh": speed},
                    )
                )
            else:
                samples.append(
                    SyntheticAlertSample(
                        sample_id=f"syn-{idx:04d}",
                        scenario=scenario,
                        is_malicious=True,
                        severity_hint="high",
                        source_ip=f"198.51.100.{octet}",
                        message="HTTP request matched UNION SELECT signature",
                        features={"failed_logins": 0.0, "entropy": rng.uniform(3.3, 4.3), "geo_kmh": 0.0},
                    )
                )
        else:
            octet = rng.randint(10, 240)
            samples.append(
                SyntheticAlertSample(
                    sample_id=f"syn-{idx:04d}",
                    scenario="benign",
                    is_malicious=False,
                    severity_hint="info",
                    source_ip=f"10.0.1.{octet}",
                    message="Successful routine service authentication and health check",
                    features={
                        "failed_logins": float(rng.randint(0, 3)),
                        "entropy": rng.uniform(1.8, 3.4),
                        "geo_kmh": rng.uniform(0.0, 120.0),
                    },
                )
            )

    rng.shuffle(samples)
    return samples


def heuristic_soc_scorer(sample: SyntheticAlertSample) -> float:
    """Reference defensive heuristic scorer emitting a normalized [0, 1] risk score."""
    score = 0.05
    msg = sample.message.lower()
    if sample.features.get("failed_logins", 0.0) >= 12.0 or "failed password" in msg:
        score = max(score, 0.88)
    if sample.features.get("entropy", 0.0) >= 3.9:
        score = max(score, 0.82)
    if sample.features.get("geo_kmh", 0.0) >= 850.0:
        score = max(score, 0.93)
    if "union select" in msg:
        score = max(score, 0.9)
    return min(1.0, score)


def run_benchmark(
    samples: list[SyntheticAlertSample],
    scorer: Callable[[SyntheticAlertSample], float] = heuristic_soc_scorer,
    *,
    detector_name: str = "heuristic-soc-baseline",
    threshold: float = 0.5,
) -> BenchmarkReport:
    """Run ``scorer`` over ``samples`` and emit quality and throughput metrics."""
    if not samples:
        raise ValueError("samples must not be empty")

    y_true: list[bool] = []
    scores: list[float] = []
    preds: list[bool] = []
    scenarios: list[str] = []
    latencies_ms: list[float] = []

    t_start = time.perf_counter()
    for sample in samples:
        s0 = time.perf_counter()
        raw_score = float(scorer(sample))
        latencies_ms.append((time.perf_counter() - s0) * 1000.0)
        y_true.append(sample.is_malicious)
        scores.append(raw_score)
        preds.append(raw_score >= threshold)
        scenarios.append(sample.scenario)
    elapsed_s = max(time.perf_counter() - t_start, 1e-9)

    metrics = compute_classification_metrics(y_true, preds, latencies_ms=latencies_ms)
    roc_auc = compute_roc_auc(y_true, scores)
    breakdown = per_category_metrics(scenarios, y_true, preds)
    return BenchmarkReport(
        detector_name=detector_name,
        sample_count=len(samples),
        threshold=threshold,
        elapsed_ms=elapsed_s * 1000.0,
        throughput_eps=len(samples) / elapsed_s,
        roc_auc=roc_auc,
        metrics=metrics,
        by_scenario=breakdown,
    )
