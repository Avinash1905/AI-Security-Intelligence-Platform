"""CVSS v3.1 base-score calculation engine for defensive vulnerability triage."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping

from aisip.appsec.base import Severity

_METRIC_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"N": 0.0, "L": 0.22, "H": 0.56},
    "I": {"N": 0.0, "L": 0.22, "H": 0.56},
    "A": {"N": 0.0, "L": 0.22, "H": 0.56},
}

_PR_WEIGHTS_UNCHANGED: dict[str, float] = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_WEIGHTS_CHANGED: dict[str, float] = {"N": 0.85, "L": 0.68, "H": 0.50}
_VALID_SCOPES: frozenset[str] = frozenset({"U", "C"})
_REQUIRED_KEYS: tuple[str, ...] = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def roundup_one_decimal(value: float) -> float:
    """Apply the CVSS v3.1 Roundup function to one decimal place."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def score_to_severity(score: float) -> Severity:
    """Map a numeric base score (0.0 to 10.0) to a normalized Severity level."""
    if score <= 0.0:
        return Severity.INFO
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL


@dataclass(frozen=True)
class CVSSMetrics:
    """Structured base metrics for a CVSS v3.1 assessment."""

    attack_vector: str
    attack_complexity: str
    privileges_required: str
    user_interaction: str
    scope: str
    confidentiality: str
    integrity: str
    availability: str

    def as_mapping(self) -> dict[str, str]:
        return {
            "AV": self.attack_vector.upper(),
            "AC": self.attack_complexity.upper(),
            "PR": self.privileges_required.upper(),
            "UI": self.user_interaction.upper(),
            "S": self.scope.upper(),
            "C": self.confidentiality.upper(),
            "I": self.integrity.upper(),
            "A": self.availability.upper(),
        }

    def validate(self) -> None:
        mapping = self.as_mapping()
        if mapping["S"] not in _VALID_SCOPES:
            raise ValueError(f"Invalid scope metric value: {mapping['S']!r}")
        for key, allowed in _METRIC_WEIGHTS.items():
            if mapping[key] not in allowed:
                raise ValueError(f"Invalid metric {key} value: {mapping[key]!r}")
        pr_table = _PR_WEIGHTS_CHANGED if mapping["S"] == "C" else _PR_WEIGHTS_UNCHANGED
        if mapping["PR"] not in pr_table:
            raise ValueError(f"Invalid metric PR value: {mapping['PR']!r}")

    def format_string(self) -> str:
        """Serialize structured metrics into slash-delimited notation."""
        self.validate()
        mapping = self.as_mapping()
        parts = ["CVSS:3.1"] + [f"{key}:{mapping[key]}" for key in _REQUIRED_KEYS]
        return "/".join(parts)


@dataclass(frozen=True)
class CVSSResult:
    """Output of a CVSS v3.1 base-score calculation."""

    base_score: float
    impact_subscore: float
    exploitability_subscore: float
    severity: Severity
    metrics: CVSSMetrics

    def to_dict(self) -> dict[str, object]:
        return {
            "base_score": self.base_score,
            "impact_subscore": self.impact_subscore,
            "exploitability_subscore": self.exploitability_subscore,
            "severity": self.severity.value,
            "metrics": self.metrics.as_mapping(),
        }


def parse_metrics(notation: str) -> CVSSMetrics:
    """Parse a slash-delimited CVSS v3.1 base metric string into CVSSMetrics."""
    parts = [segment.strip() for segment in notation.strip().split("/") if segment.strip()]
    if not parts or parts[0] not in {"CVSS:3.0", "CVSS:3.1"}:
        raise ValueError("Unsupported or missing CVSS v3 header prefix.")
    parsed: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"Malformed metric pair: {part!r}")
        key, val = part.split(":", 1)
        parsed[key.upper()] = val.upper()
    missing = [key for key in _REQUIRED_KEYS if key not in parsed]
    if missing:
        raise ValueError(f"Missing required base metrics: {', '.join(missing)}")
    metrics = CVSSMetrics(
        attack_vector=parsed["AV"],
        attack_complexity=parsed["AC"],
        privileges_required=parsed["PR"],
        user_interaction=parsed["UI"],
        scope=parsed["S"],
        confidentiality=parsed["C"],
        integrity=parsed["I"],
        availability=parsed["A"],
    )
    metrics.validate()
    return metrics


def calculate_base_score(metrics: CVSSMetrics) -> CVSSResult:
    """Compute CVSS v3.1 base, impact, and exploitability scores."""
    metrics.validate()
    m = metrics.as_mapping()
    scope_changed = m["S"] == "C"

    iss = 1.0 - (
        (1.0 - _METRIC_WEIGHTS["C"][m["C"]])
        * (1.0 - _METRIC_WEIGHTS["I"][m["I"]])
        * (1.0 - _METRIC_WEIGHTS["A"][m["A"]])
    )

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
        pr_weight = _PR_WEIGHTS_CHANGED[m["PR"]]
    else:
        impact = 6.42 * iss
        pr_weight = _PR_WEIGHTS_UNCHANGED[m["PR"]]

    exploitability = (
        8.22
        * _METRIC_WEIGHTS["AV"][m["AV"]]
        * _METRIC_WEIGHTS["AC"][m["AC"]]
        * pr_weight
        * _METRIC_WEIGHTS["UI"][m["UI"]]
    )

    if impact <= 0.0:
        base_score = 0.0
    elif scope_changed:
        base_score = roundup_one_decimal(min(1.08 * (impact + exploitability), 10.0))
    else:
        base_score = roundup_one_decimal(min(impact + exploitability, 10.0))

    return CVSSResult(
        base_score=base_score,
        impact_subscore=round(max(impact, 0.0), 2),
        exploitability_subscore=round(exploitability, 2),
        severity=score_to_severity(base_score),
        metrics=metrics,
    )


def score_from_mapping(values: Mapping[str, str]) -> CVSSResult:
    """Convenience helper to score a dictionary of base metric codes."""
    metrics = CVSSMetrics(
        attack_vector=values["AV"],
        attack_complexity=values["AC"],
        privileges_required=values["PR"],
        user_interaction=values["UI"],
        scope=values["S"],
        confidentiality=values["C"],
        integrity=values["I"],
        availability=values["A"],
    )
    return calculate_base_score(metrics)
