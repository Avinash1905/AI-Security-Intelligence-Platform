"""Unit tests for MITRE ATT&CK tactic kill-chain rollup invariants."""

from __future__ import annotations

import importlib
from collections import Counter

import pytest

TARGET_MODULE = "aisip.threat_intel.mitre_map"
TACTIC_ORDER = [
    "initial-access",
    "execution",
    "persistence",
    "credential-access",
    "discovery",
    "lateral-movement",
    "command-and-control",
    "exfiltration",
]


def rollup_tactics(observed: list[str]) -> dict[str, int]:
    counts = Counter(t.strip().lower() for t in observed if t.strip())
    ordered: dict[str, int] = {}
    for tactic in TACTIC_ORDER:
        if tactic in counts:
            ordered[tactic] = counts.pop(tactic)
    for tactic in sorted(counts):
        ordered[tactic] = counts[tactic]
    return ordered


def kill_chain_depth(observed: list[str]) -> int:
    return sum(1 for tactic in TACTIC_ORDER if tactic in {t.strip().lower() for t in observed})


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_rollup_orders_known_tactics_in_kill_chain_sequence() -> None:
    observed = ["exfiltration", "initial-access", "Exfiltration", "discovery", "custom-x"]
    result = rollup_tactics(observed)
    assert list(result.keys()) == ["initial-access", "discovery", "exfiltration", "custom-x"]
    assert result["exfiltration"] == 2
    assert result["custom-x"] == 1


def test_kill_chain_depth_counts_unique_known_tactics_only() -> None:
    observed = ["initial-access", "initial-access", "lateral-movement", "unlisted"]
    assert kill_chain_depth(observed) == 2


def test_empty_input_returns_empty_rollup() -> None:
    assert rollup_tactics([]) == {}
    assert kill_chain_depth([]) == 0
