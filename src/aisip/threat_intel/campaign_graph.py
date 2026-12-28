"""Campaign and IOC relationship graph linker for threat intelligence pivoting."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class NodeKind(str, Enum):
    """Supported entity types in the campaign graph."""

    CAMPAIGN = "campaign"
    INDICATOR = "indicator"
    INFRASTRUCTURE = "infrastructure"
    MALWARE_FAMILY = "malware_family"
    ACTOR_GROUP = "actor_group"


@dataclass(frozen=True, slots=True)
class GraphNode:
    """Entity vertex stored inside a CampaignGraph."""

    node_id: str
    kind: NodeKind
    label: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the node to a JSON-compatible dictionary."""
        return {
            "node_id": self.node_id,
            "kind": self.kind.value,
            "label": self.label,
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True, slots=True)
class GraphEdge:
    """Undirected weighted relationship connecting two graph nodes."""

    source: str
    target: str
    relation: str
    confidence: float = 0.8

    def to_dict(self) -> dict[str, Any]:
        """Serialize the edge to a JSON-compatible dictionary."""
        return {
            "source": self.source,
            "target": self.target,
            "relation": self.relation,
            "confidence": round(self.confidence, 3),
        }


@dataclass(frozen=True, slots=True)
class CampaignCluster:
    """Connected component summary returned by cluster discovery."""

    cluster_id: str
    campaigns: tuple[str, ...]
    indicators: tuple[str, ...]
    node_count: int
    edge_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the cluster summary to a dictionary."""
        return {
            "cluster_id": self.cluster_id,
            "campaigns": list(self.campaigns),
            "indicators": list(self.indicators),
            "node_count": self.node_count,
            "edge_count": self.edge_count,
        }


class CampaignGraph:
    """In-memory undirected graph for linking campaigns, infrastructure, and IOCs."""

    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._adjacency: dict[str, list[GraphEdge]] = {}
        self._edge_keys: set[tuple[str, str, str]] = set()

    def add_node(
        self,
        node_id: str,
        kind: NodeKind,
        label: str | None = None,
        *,
        attributes: dict[str, Any] | None = None,
    ) -> GraphNode:
        """Insert or update a node in the campaign graph."""
        normalized_id = node_id.strip()
        if not normalized_id:
            raise ValueError("node_id cannot be empty")
        node = GraphNode(
            node_id=normalized_id,
            kind=kind,
            label=label or normalized_id,
            attributes=dict(attributes or {}),
        )
        self._nodes[normalized_id] = node
        self._adjacency.setdefault(normalized_id, [])
        return node

    def link(
        self,
        source_id: str,
        target_id: str,
        relation: str,
        *,
        confidence: float = 0.8,
    ) -> GraphEdge:
        """Add an undirected relationship between two existing nodes."""
        if source_id not in self._nodes or target_id not in self._nodes:
            raise KeyError("Both source_id and target_id must exist before linking")
        if source_id == target_id:
            raise ValueError("Self-loops are not permitted in CampaignGraph")

        a, b = sorted((source_id, target_id))
        key = (a, b, relation)
        clamped = max(0.0, min(1.0, float(confidence)))
        edge = GraphEdge(source=source_id, target=target_id, relation=relation, confidence=clamped)
        if key not in self._edge_keys:
            self._edge_keys.add(key)
            self._adjacency[source_id].append(edge)
            self._adjacency[target_id].append(GraphEdge(source=target_id, target=source_id, relation=relation, confidence=clamped))
        return edge

    def neighbors(self, node_id: str, *, min_confidence: float = 0.0) -> list[GraphNode]:
        """Return directly linked neighbor nodes above the confidence threshold."""
        if node_id not in self._nodes:
            return []
        result: list[GraphNode] = []
        seen: set[str] = set()
        for edge in self._adjacency[node_id]:
            if edge.confidence >= min_confidence and edge.target not in seen:
                seen.add(edge.target)
                result.append(self._nodes[edge.target])
        return result

    def find_shared_indicators(self, campaign_a: str, campaign_b: str) -> list[GraphNode]:
        """Return indicator nodes directly linked to both specified campaigns."""
        a_neighbors = {node.node_id for node in self.neighbors(campaign_a)}
        b_neighbors = {node.node_id for node in self.neighbors(campaign_b)}
        shared_ids = sorted(a_neighbors & b_neighbors)
        return [
            self._nodes[nid]
            for nid in shared_ids
            if self._nodes[nid].kind is NodeKind.INDICATOR
        ]

    def shortest_path(self, start_id: str, end_id: str) -> list[str]:
        """Return the shortest path of node IDs connecting two entities."""
        if start_id not in self._nodes or end_id not in self._nodes:
            return []
        if start_id == end_id:
            return [start_id]

        queue: deque[list[str]] = deque([[start_id]])
        visited: set[str] = {start_id}
        while queue:
            path = queue.popleft()
            current = path[-1]
            for edge in self._adjacency[current]:
                nxt = edge.target
                if nxt == end_id:
                    return [*path, nxt]
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append([*path, nxt])
        return []

    def discover_clusters(self, *, min_confidence: float = 0.0) -> list[CampaignCluster]:
        """Partition the graph into connected campaign/IOC clusters."""
        visited: set[str] = set()
        clusters: list[CampaignCluster] = []

        for node_id in sorted(self._nodes):
            if node_id in visited:
                continue
            component: list[str] = []
            queue: deque[str] = deque([node_id])
            visited.add(node_id)
            while queue:
                current = queue.popleft()
                component.append(current)
                for edge in self._adjacency[current]:
                    if edge.confidence >= min_confidence and edge.target not in visited:
                        visited.add(edge.target)
                        queue.append(edge.target)

            comp_set = set(component)
            edge_pairs: set[tuple[str, str, str]] = set()
            for nid in component:
                for edge in self._adjacency[nid]:
                    if edge.confidence >= min_confidence and edge.target in comp_set:
                        a, b = sorted((edge.source, edge.target))
                        edge_pairs.add((a, b, edge.relation))

            campaigns = tuple(sorted(n for n in component if self._nodes[n].kind is NodeKind.CAMPAIGN))
            indicators = tuple(sorted(n for n in component if self._nodes[n].kind is NodeKind.INDICATOR))
            clusters.append(
                CampaignCluster(
                    cluster_id=f"cluster-{len(clusters) + 1:03d}",
                    campaigns=campaigns,
                    indicators=indicators,
                    node_count=len(component),
                    edge_count=len(edge_pairs),
                )
            )
        clusters.sort(key=lambda c: (-c.node_count, c.cluster_id))
        return clusters

    def degree_centrality(self, *, top_n: int = 10) -> list[tuple[str, float]]:
        """Rank nodes by normalized degree centrality."""
        total = len(self._nodes)
        if total <= 1:
            return [(nid, 0.0) for nid in self._nodes]
        scores = [
            (nid, len({edge.target for edge in self._adjacency[nid]}) / (total - 1))
            for nid in self._nodes
        ]
        scores.sort(key=lambda item: (-item[1], item[0]))
        return scores[: max(1, top_n)]
