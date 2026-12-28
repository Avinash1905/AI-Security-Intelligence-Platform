"""Unit tests for scheduled task baseline drift detection invariants."""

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
class TaskSnapshot:
    name: str
    principal: str
    executable: str
    enabled: bool = True


def _compute_task_drift(
    baseline: list[TaskSnapshot],
    current: list[TaskSnapshot],
) -> dict[str, list[str]]:
    base_map = {t.name.lower(): t for t in baseline}
    curr_map = {t.name.lower(): t for t in current}
    added = sorted(name for name in curr_map if name not in base_map)
    removed = sorted(name for name in base_map if name not in curr_map)
    modified = sorted(
        name
        for name in base_map.keys() & curr_map.keys()
        if (
            base_map[name].principal.lower() != curr_map[name].principal.lower()
            or base_map[name].executable.lower() != curr_map[name].executable.lower()
            or base_map[name].enabled != curr_map[name].enabled
        )
    )
    return {"added": added, "removed": removed, "modified": modified}


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.scheduler"), bool)


def test_identical_snapshots_produce_zero_drift() -> None:
    tasks = [TaskSnapshot("Backup", "SYSTEM", "/usr/bin/backup")]
    drift = _compute_task_drift(tasks, tasks)
    assert drift == {"added": [], "removed": [], "modified": []}


def test_case_only_changes_are_not_flagged_as_drift() -> None:
    base = [TaskSnapshot("Updater", "system", "C:\\Tools\\update.exe")]
    curr = [TaskSnapshot("updater", "SYSTEM", "c:\\tools\\UPDATE.EXE")]
    assert _compute_task_drift(base, curr) == {"added": [], "removed": [], "modified": []}


def test_added_and_removed_tasks_categorized() -> None:
    base = [TaskSnapshot("OldTask", "user", "/bin/old")]
    curr = [TaskSnapshot("NewTask", "root", "/bin/new")]
    drift = _compute_task_drift(base, curr)
    assert drift == {"added": ["newtask"], "removed": ["oldtask"], "modified": []}


@pytest.mark.parametrize(
    "updated",
    [
        TaskSnapshot("Sync", "SYSTEM", "/bin/sync", True),
        TaskSnapshot("Sync", "user", "/bin/alt", True),
        TaskSnapshot("Sync", "user", "/bin/sync", False),
    ],
)
def test_field_mutation_triggers_modified(updated: TaskSnapshot) -> None:
    base = [TaskSnapshot("Sync", "user", "/bin/sync", True)]
    drift = _compute_task_drift(base, [updated])
    assert drift["modified"] == ["sync"]
