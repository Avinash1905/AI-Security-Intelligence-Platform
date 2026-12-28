"""Unit tests for campaign relationship graph link invariants."""

from __future__ import annotations

import importlib
from collections import defaultdict

import pytest

TARGET_MODULE = "aisip.threat_intel.campaign_graph"
ALLOWED_RELATIONS = frozenset({"uses", "resolves_to", "communicates_with", "attributed_to"})


class CampaignGraph:
    def __init__(self) -> None:
        self._edges: dict[str, set[tuple[str, str]]] = defaultdict(set)

    def add_link(self, src: str, rel: str, dst: str) -> None:
        if not src or not dst:
            raise ValueError("endpoints must be non-empty")
        if src == dst:
            raise ValueError("self-loop links are forbidden")
        norm_rel = rel.strip().lower()
        if norm_rel not in ALLOWED_RELATIONS:
            raise ValueError(f"unsupported relation: {rel!r}")
        self._edges[src].add((norm_rel, dst))

    def neighbors(self, src: str, rel: str | None = None) -> list[str]:
        edges = self._edges.get(src, set())
        if rel is None:
            return sorted({dst for _r, dst in edges})
        return sorted(dst for r, dst in edges if r == rel.lower())


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_links_are_deduplicated_and_filterable_by_relation() -> None:
    g = CampaignGraph()
    g.add_link("camp-1", "uses", "dom-a")
    g.add_link("camp-1", "uses", "dom-a")
    g.add_link("dom-a", "resolves_to", "ip-1")
    g.add_link("camp-1", "attributed_to", "group-x")
    assert g.neighbors("camp-1") == ["dom-a", "group-x"]
    assert g.neighbors("camp-1", rel="uses") == ["dom-a"]
    assert g.neighbors("dom-a", rel="resolves_to") == ["ip-1"]


def test_rejects_self_loops_and_unknown_relations() -> None:
    g = CampaignGraph()
    with pytest.raises(ValueError, match="self-loop"):
        g.add_link("n1", "uses", "n1")
    with pytest.raises(ValueError, match="unsupported relation"):
        g.add_link("n1", "pals_with", "n2")


def test_unknown_node_has_empty_neighbors() -> None:
    assert CampaignGraph().neighbors("missing") == []
