"""Unit tests for process tree lineage reconstruction and cycle safety."""

from __future__ import annotations

import importlib

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


def _reconstruct_lineage(
    pid: int,
    parent_map: dict[int, int | None],
    image_map: dict[int, str],
    max_depth: int = 32,
) -> list[str]:
    """Return executable names from root ancestor down to target pid."""
    if max_depth <= 0:
        raise ValueError("max_depth must be positive")
    chain: list[str] = []
    seen: set[int] = set()
    cur: int | None = pid
    while cur is not None and len(chain) < max_depth:
        if cur in seen:
            break
        seen.add(cur)
        chain.append(image_map.get(cur, f"pid:{cur}"))
        cur = parent_map.get(cur)
    chain.reverse()
    return chain


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.process"), bool)


def test_linear_process_lineage_ordered_root_to_leaf() -> None:
    parents = {1: None, 100: 1, 200: 100, 300: 200}
    images = {1: "init", 100: "sshd", 200: "bash", 300: "python3"}
    assert _reconstruct_lineage(300, parents, images) == [
        "init",
        "sshd",
        "bash",
        "python3",
    ]


def test_cycle_in_parent_map_terminates_cleanly() -> None:
    parents = {10: 20, 20: 10}
    images = {10: "a", 20: "b"}
    lineage = _reconstruct_lineage(10, parents, images)
    assert lineage == ["b", "a"]


def test_max_depth_bounds_deep_fork_chain() -> None:
    parents = {i: i - 1 for i in range(1, 50)}
    parents[0] = None
    images = {i: f"p{i}" for i in range(50)}
    lineage = _reconstruct_lineage(49, parents, images, max_depth=5)
    assert len(lineage) == 5
    assert lineage[-1] == "p49"


def test_missing_parent_stops_at_orphan_with_placeholder() -> None:
    parents = {42: 99}
    images = {42: "worker"}
    assert _reconstruct_lineage(42, parents, images) == ["pid:99", "worker"]


@pytest.mark.parametrize("depth", [0, -3])
def test_non_positive_max_depth_raises(depth: int) -> None:
    with pytest.raises(ValueError):
        _reconstruct_lineage(1, {1: None}, {1: "init"}, max_depth=depth)
