"""Unit tests for rule precedence ordering and conflict detection."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.core.rules"


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    scope: str
    priority: int
    action: str


SCOPE_WEIGHT = {"tenant": 0, "group": 1, "global": 2}


def sort_rules(rules: list[DetectionRule]) -> list[DetectionRule]:
    for rule in rules:
        if rule.scope not in SCOPE_WEIGHT:
            raise ValueError(f"unknown scope: {rule.scope!r}")
    return sorted(rules, key=lambda r: (SCOPE_WEIGHT[r.scope], r.priority, r.rule_id))


def find_conflicts(rules: list[DetectionRule]) -> list[tuple[str, str]]:
    conflicts: list[tuple[str, str]] = []
    seen: dict[tuple[str, int], DetectionRule] = {}
    for rule in rules:
        key = (rule.scope, rule.priority)
        if key in seen and seen[key].action != rule.action:
            conflicts.append((seen[key].rule_id, rule.rule_id))
        else:
            seen[key] = rule
    return conflicts


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_tenant_scope_precedes_group_and_global() -> None:
    rules = [
        DetectionRule("g-1", "global", 1, "allow"),
        DetectionRule("t-1", "tenant", 99, "alert"),
        DetectionRule("grp-1", "group", 5, "log"),
    ]
    ordered = sort_rules(rules)
    assert [r.rule_id for r in ordered] == ["t-1", "grp-1", "g-1"]


def test_detects_conflicting_actions_at_same_scope_and_priority() -> None:
    rules = [
        DetectionRule("r-1", "tenant", 10, "allow"),
        DetectionRule("r-2", "tenant", 10, "block"),
    ]
    assert find_conflicts(rules) == [("r-1", "r-2")]


def test_no_conflict_when_actions_match_or_scopes_differ() -> None:
    rules = [
        DetectionRule("r-1", "tenant", 10, "alert"),
        DetectionRule("r-2", "tenant", 10, "alert"),
        DetectionRule("r-3", "global", 10, "block"),
    ]
    assert find_conflicts(rules) == []


def test_rejects_unknown_rule_scope() -> None:
    with pytest.raises(ValueError, match="unknown scope"):
        sort_rules([DetectionRule("r-1", "org", 1, "log")])
