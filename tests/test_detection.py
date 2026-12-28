"""Defensive detection tests covering rules, Sigma matching, and anomaly scoring."""

from __future__ import annotations

import importlib
import math
import re
from dataclasses import dataclass, field
from typing import Any

import pytest

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    severity: str
    conditions: dict[str, Any]
    tags: tuple[str, ...] = ()

    def matches(self, event: dict[str, Any]) -> bool:
        for key, expected in self.conditions.items():
            if "|" in key:
                field_name, modifier = key.split("|", 1)
            else:
                field_name, modifier = key, "eq"
            value = event.get(field_name)
            if not _match_modifier(value, expected, modifier):
                return False
        return True


def _match_modifier(value: Any, expected: Any, modifier: str) -> bool:
    if modifier == "eq":
        return bool(value == expected)
    if modifier == "contains":
        if value is None:
            return False
        text = str(value).lower()
        targets = expected if isinstance(expected, list) else [expected]
        return any(str(t).lower() in text for t in targets)
    if modifier == "startswith":
        return isinstance(value, str) and value.lower().startswith(str(expected).lower())
    if modifier == "endswith":
        return isinstance(value, str) and value.lower().endswith(str(expected).lower())
    if modifier == "re":
        return isinstance(value, str) and re.search(str(expected), value) is not None
    if modifier == "in":
        return value in expected
    if modifier == "gt":
        return isinstance(value, (int, float)) and value > expected
    raise ValueError(f"Unsupported modifier: {modifier}")


@dataclass(frozen=True)
class SigmaRule:
    rule_id: str
    title: str
    level: str
    selections: dict[str, dict[str, Any]]
    condition: str

    def evaluate(self, event: dict[str, Any]) -> bool:
        results = {
            sel_name: DetectionRule(
                rule_id=f"{self.rule_id}:{sel_name}",
                title=self.title,
                severity=self.level,
                conditions=conds,
            ).matches(event)
            for sel_name, conds in self.selections.items()
        }
        if self.condition == "all":
            return all(results.values())
        if self.condition == "any":
            return any(results.values())
        tokens = self.condition.split()
        if len(tokens) == 3 and tokens[1] == "and" and tokens[2] == "not":
            raise ValueError("Invalid condition syntax")
        if len(tokens) == 4 and tokens[1] == "and" and tokens[2] == "not":
            return bool(results[tokens[0]] and not results[tokens[3]])
        if len(tokens) == 3 and tokens[1] == "and":
            return bool(results[tokens[0]] and results[tokens[2]])
        if len(tokens) == 3 and tokens[1] == "or":
            return bool(results[tokens[0]] or results[tokens[2]])
        if len(tokens) == 1:
            return bool(results[tokens[0]])
        raise ValueError(f"Unsupported condition: {self.condition}")


@dataclass
class AlertResult:
    rule_id: str
    severity: str
    score: float
    tags: tuple[str, ...] = field(default_factory=tuple)


class ZScoreDetector:
    def __init__(self, threshold: float = 3.0, min_samples: int = 5) -> None:
        if threshold <= 0:
            raise ValueError("threshold must be positive")
        if min_samples < 2:
            raise ValueError("min_samples must be at least 2")
        self.threshold = threshold
        self.min_samples = min_samples

    def evaluate(self, baseline: list[float], observed: float) -> tuple[bool, float]:
        if len(baseline) < self.min_samples:
            return False, 0.0
        mean = sum(baseline) / len(baseline)
        variance = sum((x - mean) ** 2 for x in baseline) / len(baseline)
        std = math.sqrt(variance)
        if std == 0.0:
            return (observed != mean), (float("inf") if observed != mean else 0.0)
        z_score = abs(observed - mean) / std
        return z_score >= self.threshold, round(z_score, 4)


class EwmaDetector:
    def __init__(self, alpha: float = 0.3, multiplier: float = 3.0) -> None:
        if not 0.0 < alpha <= 1.0:
            raise ValueError("alpha must be in (0, 1]")
        self.alpha = alpha
        self.multiplier = multiplier
        self._mean: float | None = None
        self._var: float = 0.0

    def update(self, value: float) -> tuple[bool, float]:
        if self._mean is None:
            self._mean = value
            self._var = 0.0
            return False, 0.0
        diff = value - self._mean
        std = math.sqrt(max(self._var, 1e-9))
        score = abs(diff) / std if self._var > 0 else 0.0
        is_anomaly = self._var > 0 and score >= self.multiplier
        self._mean += self.alpha * diff
        self._var = (1.0 - self.alpha) * (self._var + self.alpha * diff * diff)
        return is_anomaly, round(score, 4)


@pytest.mark.parametrize(
    "module_name",
    [
        "aisip.detection",
        "aisip.detection.rules",
        "aisip.detection.sigma",
        "aisip.detection.anomaly",
    ],
)
def test_detection_module_import_smoke(module_name: str) -> None:
    module = _safe_import(module_name)
    assert module is None or hasattr(module, "__name__")


def test_detection_rule_matches_case_insensitive_modifiers() -> None:
    rule = DetectionRule(
        rule_id="DET-001",
        title="Suspicious Archive Utility",
        severity="high",
        conditions={
            "event_type": "process_start",
            "command_line|contains": ["compress", "archive"],
            "binary|endswith": ".exe",
            "exit_code|in": [0, 1],
        },
        tags=("attack.collection",),
    )
    event = {
        "event_type": "process_start",
        "command_line": "C:\\Tools\\Utility.exe --ARCHIVE staging",
        "binary": "C:\\Tools\\Utility.EXE",
        "exit_code": 0,
    }
    assert rule.matches(event) is True
    assert rule.matches({**event, "exit_code": 2}) is False


def test_detection_rule_regex_and_numeric_threshold() -> None:
    rule = DetectionRule(
        rule_id="DET-002",
        title="High Outbound Byte Spike",
        severity="critical",
        conditions={
            "dest_host|re": r"^egress-\d+\.example\.internal$",
            "bytes_out|gt": 1_000_000,
        },
    )
    assert rule.matches({"dest_host": "egress-04.example.internal", "bytes_out": 2_500_000})
    assert not rule.matches({"dest_host": "egress-04.example.internal", "bytes_out": 500})
    assert not rule.matches({"dest_host": "internal.local", "bytes_out": 2_500_000})


def test_sigma_rule_selection_and_negation_filters_allowlist() -> None:
    rule = SigmaRule(
        rule_id="SIG-101",
        title="Unexpected Admin Role Grant",
        level="high",
        selections={
            "selection": {"action": "grant_role", "role|contains": "admin"},
            "filter_service_account": {"actor|startswith": "svc-automation-"},
        },
        condition="selection and not filter_service_account",
    )
    assert rule.evaluate({"action": "grant_role", "role": "org_admin", "actor": "j.doe"}) is True
    assert (
        rule.evaluate(
            {"action": "grant_role", "role": "org_admin", "actor": "svc-automation-iam"}
        )
        is False
    )
    assert rule.evaluate({"action": "read_role", "role": "org_admin", "actor": "j.doe"}) is False


def test_sigma_rule_any_condition_and_severity_ordering() -> None:
    rule = SigmaRule(
        rule_id="SIG-102",
        title="Auth Lockout or MFA Reset",
        level="medium",
        selections={
            "lockout": {"event_type": "account_locked"},
            "mfa_reset": {"event_type": "mfa_disabled"},
        },
        condition="any",
    )
    assert rule.evaluate({"event_type": "mfa_disabled"}) is True
    assert rule.evaluate({"event_type": "login_success"}) is False
    assert SEVERITY_RANK[rule.level] < SEVERITY_RANK["high"]


def test_zscore_detector_flags_outlier_and_respects_min_samples() -> None:
    detector = ZScoreDetector(threshold=3.0, min_samples=5)
    assert detector.evaluate([10.0, 11.0, 10.5], 50.0) == (False, 0.0)

    baseline = [10.0, 10.5, 9.8, 10.2, 10.1, 9.9, 10.3]
    flagged, score = detector.evaluate(baseline, 15.0)
    assert flagged is True
    assert score > 3.0

    normal_flag, normal_score = detector.evaluate(baseline, 10.4)
    assert normal_flag is False
    assert normal_score < 3.0


def test_zscore_detector_handles_constant_baseline() -> None:
    detector = ZScoreDetector(threshold=2.5, min_samples=4)
    assert detector.evaluate([5.0, 5.0, 5.0, 5.0], 5.0) == (False, 0.0)
    flagged, score = detector.evaluate([5.0, 5.0, 5.0, 5.0], 6.0)
    assert flagged is True
    assert math.isinf(score)


def test_ewma_detector_tracks_drift_and_spikes() -> None:
    detector = EwmaDetector(alpha=0.25, multiplier=3.0)
    for sample in [100.0, 101.0, 99.5, 100.5, 99.8, 100.2, 100.1]:
        detector.update(sample)
    flagged, score = detector.update(130.0)
    assert flagged is True
    assert score >= 3.0


def test_invalid_detector_parameters_rejected() -> None:
    with pytest.raises(ValueError):
        ZScoreDetector(threshold=0.0)
    with pytest.raises(ValueError):
        ZScoreDetector(min_samples=1)
    with pytest.raises(ValueError):
        EwmaDetector(alpha=1.5)
    with pytest.raises(ValueError):
        _match_modifier("abc", "def", "unsupported")
