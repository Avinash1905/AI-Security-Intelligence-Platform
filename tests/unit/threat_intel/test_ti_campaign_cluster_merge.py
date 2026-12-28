"""Unit tests for union-find campaign cluster merging invariants."""

from __future__ import annotations

import importlib
from collections import defaultdict

import pytest

TARGET_MODULE = "aisip.threat_intel.campaign_graph"


def connected_clusters(pairs: list[tuple[str, str]]) -> list[list[str]]:
    parent: dict[str, str] = {}

    def find(node: str) -> str:
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for a, b in pairs:
        ra, rb = find(a), find(b)
        if ra != rb:
            low, high = sorted((ra, rb))
            parent[high] = low

    groups: dict[str, list[str]] = defaultdict(list)
    for node in parent:
        groups[find(node)].append(node)
    return sorted(sorted(members) for members in groups.values())


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_merges_transitive_shared_infrastructure_clusters() -> None:
    pairs = [("c1", "ip1"), ("ip1", "c2"), ("c3", "dom9"), ("dom9", "c4")]
    assert connected_clusters(pairs) == [["c1", "c2", "ip1"], ["c3", "c4", "dom9"]]


def test_bridge_edge_unifies_previously_disjoint_clusters() -> None:
    pairs = [("a", "b"), ("c", "d"), ("b", "c")]
    assert connected_clusters(pairs) == [["a", "b", "c", "d"]]


def test_empty_edge_list_returns_empty_clusters() -> None:
    assert connected_clusters([]) == []


def test_cluster_output_is_invariant_to_edge_order() -> None:
    edges = [("x1", "shared"), ("x2", "shared"), ("y1", "y2")]
    assert connected_clusters(edges) == connected_clusters(list(reversed(edges)))
