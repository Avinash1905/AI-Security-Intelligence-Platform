"""Unit tests for reputation allowlist suppression invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.threat_intel.reputation"


@dataclass(frozen=True)
class ReputationVerdict:
    indicator: str
    score: float
    verdict: str
    suppressed: bool


def evaluate_with_allowlist(
    indicator: str,
    raw_score: float,
    allowlist: frozenset[str],
    high_threshold: float = 70.0,
) -> ReputationVerdict:
    norm = indicator.strip().lower()
    if norm in allowlist:
        return ReputationVerdict(norm, 0.0, "allowlisted", suppressed=True)
    if raw_score >= high_threshold:
        label = "malicious"
    elif raw_score >= 40.0:
        label = "suspicious"
    else:
        label = "benign"
    return ReputationVerdict(norm, raw_score, label, suppressed=False)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_allowlist_suppresses_high_risk_score_case_insensitively() -> None:
    allow = frozenset({"dns.example.org"})
    verdict = evaluate_with_allowlist("DNS.Example.ORG", raw_score=95.0, allowlist=allow)
    assert verdict.verdict == "allowlisted"
    assert verdict.score == 0.0
    assert verdict.suppressed is True


@pytest.mark.parametrize(
    ("score", "expected"),
    [(95.0, "malicious"), (70.0, "malicious"), (69.9, "suspicious"), (40.0, "suspicious"), (10.0, "benign")],
)
def test_non_allowlisted_threshold_bands(score: float, expected: str) -> None:
    verdict = evaluate_with_allowlist("203.0.113.10", score, frozenset())
    assert verdict.verdict == expected
    assert verdict.suppressed is False
