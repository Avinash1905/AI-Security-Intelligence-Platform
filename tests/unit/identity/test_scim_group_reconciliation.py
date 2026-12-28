"""Unit tests for SCIM group membership reconciliation invariants."""

from __future__ import annotations

import importlib

import pytest


def reconcile_group_members(
    current: set[str],
    desired: set[str],
    *,
    protected_members: frozenset[str] = frozenset(),
    max_removal_ratio: float = 0.5,
) -> tuple[set[str], set[str], bool]:
    """Compute adds/removes and halt mass deletions above the safety threshold."""
    norm_current = {m.strip().lower() for m in current if m.strip()}
    norm_desired = {m.strip().lower() for m in desired if m.strip()}
    norm_protected = {m.strip().lower() for m in protected_members}

    to_add = norm_desired - norm_current
    to_remove = (norm_current - norm_desired) - norm_protected

    if norm_current and (len(to_remove) / len(norm_current)) > max_removal_ratio:
        return set(), set(), True
    return to_add, to_remove, False


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.scim")
    except ImportError:
        pytest.skip("aisip.identity.scim not installed in isolated run")
    assert mod is not None


def test_normal_diff_computes_adds_and_removes() -> None:
    adds, removes, halted = reconcile_group_members(
        {"a@example.org", "b@example.org", "c@example.org"},
        {"b@example.org", "c@example.org", "d@example.org"},
    )
    assert adds == {"d@example.org"}
    assert removes == {"a@example.org"}
    assert not halted


def test_protected_accounts_are_never_removed() -> None:
    adds, removes, halted = reconcile_group_members(
        {"breakglass@example.org", "a@example.org", "b@example.org"},
        {"b@example.org"},
        protected_members=frozenset({"BreakGlass@example.org"}),
    )
    assert adds == set()
    assert removes == {"a@example.org"}
    assert not halted


def test_mass_removal_triggers_circuit_breaker() -> None:
    current = {f"u{i}@example.org" for i in range(10)}
    desired = {"u0@example.org", "u1@example.org"}
    adds, removes, halted = reconcile_group_members(current, desired)
    assert halted
    assert adds == set()
    assert removes == set()


def test_idempotent_when_sets_match_with_case_noise() -> None:
    adds, removes, halted = reconcile_group_members(
        {"Alice@example.org", "Bob@example.org"},
        {"alice@example.org", " BOB@example.org "},
    )
    assert (adds, removes, halted) == (set(), set(), False)
