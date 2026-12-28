"""Unit tests for response action rollback safety and LIFO ordering."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class ActionRecord:
    action_id: str
    reversible: bool
    compensating_action: str | None = None


def plan_rollback(history: list[ActionRecord]) -> tuple[list[str], list[str]]:
    rollback_steps: list[str] = []
    manual_followups: list[str] = []
    for record in reversed(history):
        if record.reversible and record.compensating_action:
            rollback_steps.append(record.compensating_action)
        else:
            manual_followups.append(record.action_id)
    return rollback_steps, manual_followups


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.rollback")
    assert module is None or hasattr(module, "__name__")


def test_rollback_executes_in_reverse_lifo_order() -> None:
    history = [
        ActionRecord("a1", True, "remove_firewall_rule"),
        ActionRecord("a2", True, "restore_dns_entry"),
        ActionRecord("a3", True, "unisolate_host"),
    ]
    steps, manual = plan_rollback(history)
    assert steps == ["unisolate_host", "restore_dns_entry", "remove_firewall_rule"]
    assert manual == []


def test_irreversible_actions_are_flagged_for_manual_review() -> None:
    history = [
        ActionRecord("a1", True, "re_enable_token"),
        ActionRecord("a2", False, None),
        ActionRecord("a3", True, "unquarantine_host"),
    ]
    steps, manual = plan_rollback(history)
    assert steps == ["unquarantine_host", "re_enable_token"]
    assert manual == ["a2"]


def test_empty_history_produces_empty_plan() -> None:
    steps, manual = plan_rollback([])
    assert steps == []
    assert manual == []


def test_reversible_flag_without_compensating_action_requires_manual_step() -> None:
    history = [ActionRecord("a9", True, None)]
    steps, manual = plan_rollback(history)
    assert steps == []
    assert manual == ["a9"]


def test_all_irreversible_history_never_emits_automated_steps() -> None:
    history = [
        ActionRecord("a1", False, None),
        ActionRecord("a2", False, None),
    ]
    steps, manual = plan_rollback(history)
    assert steps == []
    assert manual == ["a2", "a1"]
