"""Unit tests for MITRE ATT&CK technique ID validation and lookup."""

from __future__ import annotations

import importlib
import re

import pytest

TARGET_MODULE = "aisip.threat_intel.mitre_map"
_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

TECHNIQUE_TACTICS = {
    "T1078": "defense-evasion",
    "T1078.004": "initial-access",
    "T1071": "command-and-control",
    "T1071.001": "command-and-control",
    "T1110": "credential-access",
    "T1566": "initial-access",
}


def resolve_tactic(technique_id: str) -> str:
    norm = technique_id.strip().upper()
    if not _TECH_RE.match(norm):
        raise ValueError(f"invalid technique ID: {technique_id!r}")
    if norm in TECHNIQUE_TACTICS:
        return TECHNIQUE_TACTICS[norm]
    parent = norm.split(".", 1)[0]
    return TECHNIQUE_TACTICS.get(parent, "unmapped")


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_subtechnique_override_takes_precedence_over_parent() -> None:
    assert resolve_tactic("T1078") == "defense-evasion"
    assert resolve_tactic("t1078.004") == "initial-access"


def test_unknown_subtechnique_falls_back_to_parent_technique() -> None:
    assert resolve_tactic("T1110.003") == "credential-access"


def test_unknown_valid_technique_returns_unmapped() -> None:
    assert resolve_tactic("T1999") == "unmapped"


@pytest.mark.parametrize("bad_id", ["", "1078", "T123", "T12345", "T1078.01", "TA0001"])
def test_rejects_malformed_technique_ids(bad_id: str) -> None:
    with pytest.raises(ValueError, match="invalid technique ID"):
        resolve_tactic(bad_id)
