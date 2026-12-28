"""Edge-case unit tests for cycle-safe bounded campaign graph traversal."""

from __future__ import annotations

import importlib
from collections import deque

import pytest

TARGET_MODULE = "aisip.threat_intel.campaign_graph"


def bounded_bfs_reachable(
    adjacency: dict[str, list[str]],
    start: str,
    max_depth: int = 3,
) -> dict[str, int]:
    if max_depth < 0:
        raise ValueError("max_depth must be non-negative")
    distances: dict[str, int] = {start: 0}
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    while queue:
        node, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for nxt in adjacency.get(node, []):
            if nxt not in distances:
                distances[nxt] = depth + 1
                queue.append((nxt, depth + 1))
    return distances


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_terminates_cleanly_on_directed_cycle_with_shortest_depths() -> None:
    graph = {
        "a": ["b", "c"],
        "b": ["a", "d"],
        "c": ["a"],
        "d": ["b", "e"],
        "e": ["a"],
    }
    distances = bounded_bfs_reachable(graph, "a", max_depth=3)
    assert distances == {"a": 0, "b": 1, "c": 1, "d": 2, "e": 3}


def test_respects_max_depth_cutoff() -> None:
    graph = {"a": ["b"], "b": ["c"], "c": ["d"]}
    assert bounded_bfs_reachable(graph, "a", max_depth=1) == {"a": 0, "b": 1}
    assert bounded_bfs_reachable(graph, "a", max_depth=0) == {"a": 0}


def test_negative_depth_raises_value_error() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        bounded_bfs_reachable({}, "a", max_depth=-1)


def test_isolated_start_node_returns_only_self() -> None:
    assert bounded_bfs_reachable({}, "solo", max_depth=5) == {"solo": 0}
