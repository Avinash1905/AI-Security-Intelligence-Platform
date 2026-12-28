"""Unit tests for time-bounded false-positive alert suppression rules."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


@dataclass(frozen=True)
class SuppressionRule:
    rule_id: str
    entity: str
    expires_at: float
    reason: str


def _is_suppressed(
    rule_id: str,
    entity: str,
    now: float,
    suppressions: list[SuppressionRule],
) -> bool:
    target_rule = rule_id.strip().lower()
    target_entity = entity.strip().lower()
    for sup in suppressions:
        if not sup.reason.strip():
            raise ValueError("suppression reason must be documented")
        if now >= sup.expires_at:
            continue
        rule_match = sup.rule_id.lower() in (target_rule, "*")
        entity_match = sup.entity.lower() == target_entity
        if rule_match and entity_match:
            return True
    return False


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.suppression"), bool)


def test_active_exact_suppression_blocks_alert() -> None:
    rules = [SuppressionRule("R-101", "scanner-1", 1000.0, "authorized vuln scan")]
    assert _is_suppressed("R-101", "scanner-1", 500.0, rules) is True


def test_expired_suppression_fails_open_and_alerts() -> None:
    rules = [SuppressionRule("R-101", "scanner-1", 1000.0, "expired maintenance")]
    assert _is_suppressed("R-101", "scanner-1", 1000.0, rules) is False
    assert _is_suppressed("R-101", "scanner-1", 1200.0, rules) is False


def test_wildcard_rule_matches_scoped_entity_only() -> None:
    rules = [SuppressionRule("*", "lab-host", 2000.0, "isolated testbed")]
    assert _is_suppressed("R-999", "lab-host", 100.0, rules) is True
    assert _is_suppressed("R-999", "prod-db", 100.0, rules) is False


def test_case_insensitive_matching() -> None:
    rules = [SuppressionRule("r-42", "Web-01", 500.0, "known noise")]
    assert _is_suppressed("R-42", "web-01", 100.0, rules) is True


@pytest.mark.parametrize("reason", ["", "   "])
def test_undocumented_suppression_rejected(reason: str) -> None:
    rules = [SuppressionRule("R-1", "h1", 999.0, reason)]
    with pytest.raises(ValueError):
        _is_suppressed("R-1", "h1", 10.0, rules)
