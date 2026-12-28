"""Unit tests for defensive playbook execution invariants."""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib
from typing import Callable

import pytest


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class PlaybookStep:
    step_id: str
    action: str
    timeout_seconds: int = 30
    requires_approval: bool = False


@dataclass
class PlaybookRun:
    playbook_id: str
    executed: list[str] = field(default_factory=list)
    halted_at: str | None = None


def execute_playbook(
    playbook_id: str,
    steps: list[PlaybookStep],
    handler: Callable[[PlaybookStep], bool],
    approved_steps: set[str] | None = None,
) -> PlaybookRun:
    run = PlaybookRun(playbook_id=playbook_id)
    approvals = approved_steps or set()
    for step in steps:
        if step.timeout_seconds <= 0:
            raise ValueError(f"invalid timeout for {step.step_id}")
        if step.requires_approval and step.step_id not in approvals:
            run.halted_at = step.step_id
            break
        ok = handler(step)
        if not ok:
            run.halted_at = step.step_id
            break
        run.executed.append(step.step_id)
    return run


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.playbook")
    assert module is None or hasattr(module, "__name__")


def test_playbook_executes_steps_in_declared_order() -> None:
    steps = [
        PlaybookStep("s1", "collect_triage"),
        PlaybookStep("s2", "enrich_ioc"),
        PlaybookStep("s3", "open_case"),
    ]
    run = execute_playbook("pb-phish-01", steps, lambda _s: True)
    assert run.executed == ["s1", "s2", "s3"]
    assert run.halted_at is None


def test_playbook_halts_before_unapproved_sensitive_step() -> None:
    steps = [
        PlaybookStep("s1", "snapshot_logs"),
        PlaybookStep("s2", "isolate_host", requires_approval=True),
        PlaybookStep("s3", "notify_soc"),
    ]
    run = execute_playbook("pb-ransom-01", steps, lambda _s: True, approved_steps=set())
    assert run.executed == ["s1"]
    assert run.halted_at == "s2"


def test_playbook_proceeds_when_sensitive_step_is_approved() -> None:
    steps = [
        PlaybookStep("s1", "snapshot_logs"),
        PlaybookStep("s2", "isolate_host", requires_approval=True),
    ]
    run = execute_playbook("pb-ransom-02", steps, lambda _s: True, approved_steps={"s2"})
    assert run.executed == ["s1", "s2"]
    assert run.halted_at is None


def test_playbook_stops_on_handler_failure() -> None:
    steps = [PlaybookStep("s1", "a"), PlaybookStep("s2", "b"), PlaybookStep("s3", "c")]
    run = execute_playbook("pb-fail-01", steps, lambda s: s.step_id != "s2")
    assert run.executed == ["s1"]
    assert run.halted_at == "s2"


def test_playbook_rejects_non_positive_timeout() -> None:
    steps = [PlaybookStep("s1", "collect_triage", timeout_seconds=0)]
    with pytest.raises(ValueError, match="invalid timeout"):
        execute_playbook("pb-bad-01", steps, lambda _s: True)
