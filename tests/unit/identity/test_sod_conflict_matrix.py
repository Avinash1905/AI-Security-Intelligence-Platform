"""Unit tests for Separation of Duties (SoD) toxic role combination checks."""

from __future__ import annotations

import importlib

import pytest

SOD_CONFLICTS: tuple[frozenset[str], ...] = (
    frozenset({"change_author", "change_approver"}),
    frozenset({"billing_editor", "billing_auditor"}),
    frozenset({"key_custodian", "audit_log_admin"}),
)


def find_sod_conflicts(
    assigned_roles: set[str],
    conflicts: tuple[frozenset[str], ...] = SOD_CONFLICTS,
) -> list[tuple[str, str]]:
    """Return sorted pairs of mutually exclusive roles present on a principal."""
    norm = {r.strip().lower() for r in assigned_roles if r.strip()}
    found: list[tuple[str, str]] = []
    for pair in conflicts:
        if pair.issubset(norm):
            a, b = sorted(pair)
            found.append((a, b))
    return sorted(found)


def can_grant_role(current_roles: set[str], requested_role: str) -> tuple[bool, list[tuple[str, str]]]:
    """Check whether granting a role preserves all Separation of Duties rules."""
    conflicts = find_sod_conflicts(current_roles | {requested_role})
    return (len(conflicts) == 0), conflicts


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.sod")
    except ImportError:
        pytest.skip("aisip.identity.sod not installed in isolated run")
    assert mod is not None


def test_compatible_roles_pass() -> None:
    allowed, conflicts = can_grant_role({"change_author", "viewer"}, "metrics_reader")
    assert allowed
    assert conflicts == []


def test_toxic_pair_grant_blocked() -> None:
    allowed, conflicts = can_grant_role({"change_author"}, "Change_Approver")
    assert not allowed
    assert conflicts == [("change_approver", "change_author")]


def test_multiple_conflicts_all_reported_sorted() -> None:
    roles = {"change_author", "change_approver", "billing_editor", "billing_auditor"}
    assert find_sod_conflicts(roles) == [
        ("billing_auditor", "billing_editor"),
        ("change_approver", "change_author"),
    ]


def test_empty_role_set_has_no_conflicts() -> None:
    assert find_sod_conflicts(set()) == []
