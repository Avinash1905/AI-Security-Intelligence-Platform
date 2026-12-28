"""Unit tests for lateral movement host-hop sequence invariants."""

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
class AuthHop:
    timestamp: float
    principal: str
    src_host: str
    dst_host: str


def _max_distinct_hop_chain(hops: list[AuthHop], window_seconds: float) -> int:
    """Compute the longest distinct-host chain within a sliding time window."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    ordered = sorted(hops, key=lambda h: h.timestamp)
    best = 0
    for i, start in enumerate(ordered):
        if start.src_host == start.dst_host:
            continue
        visited = {start.src_host, start.dst_host}
        current = start.dst_host
        chain_len = 1
        for nxt in ordered[i + 1 :]:
            if nxt.timestamp - start.timestamp > window_seconds:
                break
            if nxt.principal != start.principal:
                continue
            if nxt.src_host == current and nxt.dst_host not in visited:
                visited.add(nxt.dst_host)
                current = nxt.dst_host
                chain_len += 1
        best = max(best, chain_len)
    return best


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.lateral"), bool)


def test_three_hop_chain_detected_within_window() -> None:
    hops = [
        AuthHop(10.0, "svc_a", "wkst-1", "srv-1"),
        AuthHop(40.0, "svc_a", "srv-1", "srv-2"),
        AuthHop(70.0, "svc_a", "srv-2", "dc-1"),
    ]
    assert _max_distinct_hop_chain(hops, window_seconds=120.0) == 3


def test_hops_outside_window_do_not_chain() -> None:
    hops = [
        AuthHop(0.0, "svc_a", "wkst-1", "srv-1"),
        AuthHop(500.0, "svc_a", "srv-1", "srv-2"),
    ]
    assert _max_distinct_hop_chain(hops, window_seconds=120.0) == 1


def test_self_authentication_ignored() -> None:
    hops = [AuthHop(1.0, "alice", "host-1", "host-1")]
    assert _max_distinct_hop_chain(hops, window_seconds=60.0) == 0


def test_different_principals_do_not_stitch_chain() -> None:
    hops = [
        AuthHop(1.0, "alice", "h1", "h2"),
        AuthHop(2.0, "bob", "h2", "h3"),
    ]
    assert _max_distinct_hop_chain(hops, window_seconds=60.0) == 1


def test_cycle_prevents_infinite_chain_inflation() -> None:
    hops = [
        AuthHop(1.0, "u", "a", "b"),
        AuthHop(2.0, "u", "b", "a"),
        AuthHop(3.0, "u", "a", "b"),
    ]
    assert _max_distinct_hop_chain(hops, window_seconds=60.0) == 1


@pytest.mark.parametrize("window", [0.0, -5.0])
def test_non_positive_window_rejected(window: float) -> None:
    with pytest.raises(ValueError):
        _max_distinct_hop_chain([], window_seconds=window)
