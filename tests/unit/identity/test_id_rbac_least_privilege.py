"""Unit tests for RBAC least-privilege evaluation and unused permission drift."""

from __future__ import annotations

import importlib

import pytest


def compute_excess_permissions(
    granted: set[str] | frozenset[str],
    used: set[str] | frozenset[str],
) -> frozenset[str]:
    """Identify permissions granted to a principal that were never exercised."""
    return frozenset(p.strip().lower() for p in granted) - frozenset(
        p.strip().lower() for p in used
    )


def least_privilege_ratio(
    granted: set[str] | frozenset[str],
    used: set[str] | frozenset[str],
) -> float:
    """Return fraction of granted permissions actually used (1.0 when none granted)."""
    norm_granted = {p.strip().lower() for p in granted if p.strip()}
    if not norm_granted:
        return 1.0
    norm_used = {p.strip().lower() for p in used if p.strip()}
    return round(len(norm_granted & norm_used) / len(norm_granted), 4)


def detect_sod_conflicts(
    roles: set[str] | frozenset[str],
    conflict_pairs: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Return sorted separation-of-duties role pairs simultaneously assigned."""
    norm = {r.strip().lower() for r in roles}
    hits: list[tuple[str, str]] = []
    for a, b in conflict_pairs:
        la, lb = a.lower(), b.lower()
        if la in norm and lb in norm:
            hits.append((min(la, lb), max(la, lb)))
    return sorted(set(hits))


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.rbac")
    except ImportError:
        pytest.skip("aisip.identity.rbac not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_excess_permissions_and_ratio() -> None:
    granted = {"logs:read", "logs:write", "iam:delete", "metrics:read"}
    used = {"logs:read", "metrics:read"}
    assert compute_excess_permissions(granted, used) == frozenset({"logs:write", "iam:delete"})
    assert least_privilege_ratio(granted, used) == 0.5


def test_case_insensitive_normalization() -> None:
    assert compute_excess_permissions({"IAM:Read"}, {"iam:read"}) == frozenset()
    assert least_privilege_ratio({"IAM:Read"}, {"iam:read"}) == 1.0


def test_unused_action_outside_granted_does_not_inflate_ratio() -> None:
    ratio = least_privilege_ratio({"a:read", "b:read"}, {"a:read", "c:write"})
    assert ratio == 0.5


def test_separation_of_duties_conflict_detection() -> None:
    pairs = [("approver", "requester"), ("deploy_prod", "audit_writer")]
    assert detect_sod_conflicts({"requester", "approver", "viewer"}, pairs) == [
        ("approver", "requester")
    ]
    assert detect_sod_conflicts({"requester", "viewer"}, pairs) == []
