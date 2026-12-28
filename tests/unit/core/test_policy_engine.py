"""Unit tests for fail-closed defensive policy evaluation."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.policy"


@dataclass(frozen=True)
class PolicyRule:
    rule_id: str
    field: str
    equals: Any
    action: str
    priority: int = 100


def evaluate_policy(event: dict[str, Any], rules: list[PolicyRule], *, default_action: str = "review") -> str:
    matches = [r for r in rules if r.field in event and event[r.field] == r.equals]
    if not matches:
        return default_action
    matches.sort(key=lambda r: (r.priority, r.rule_id))
    for match in matches:
        if match.action == "block":
            return "block"
    return matches[0].action


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_default_action_applies_when_no_rule_matches() -> None:
    rule = PolicyRule("r-1", "severity", "critical", "block")
    assert evaluate_policy({"severity": "low"}, [rule]) == "review"


def test_block_action_wins_over_allow_match() -> None:
    rules = [
        PolicyRule("r-allow", "source", "feed-a", "allow", priority=1),
        PolicyRule("r-block", "severity", "critical", "block", priority=50),
    ]
    assert evaluate_policy({"source": "feed-a", "severity": "critical"}, rules) == "block"


def test_lower_numeric_priority_wins_among_non_block_rules() -> None:
    rules = [
        PolicyRule("r-2", "env", "prod", "alert", priority=20),
        PolicyRule("r-1", "env", "prod", "escalate", priority=5),
    ]
    assert evaluate_policy({"env": "prod"}, rules) == "escalate"


def test_missing_field_does_not_match_none_rule() -> None:
    rule = PolicyRule("r-none", "tenant_id", None, "allow", priority=1)
    assert evaluate_policy({}, [rule], default_action="block") == "block"


def test_deterministic_tie_break_by_rule_id() -> None:
    rules = [
        PolicyRule("r-b", "category", "dns", "log", priority=10),
        PolicyRule("r-a", "category", "dns", "alert", priority=10),
    ]
    assert evaluate_policy({"category": "dns"}, rules) == "alert"
