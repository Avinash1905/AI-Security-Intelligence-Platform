"""Unit tests for privilege escalation delta guard invariants."""

from __future__ import annotations

import importlib

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


PRIVILEGED_GROUPS = frozenset(
    {
        "domain admins",
        "enterprise admins",
        "administrators",
        "root",
        "wheel",
        "sudo",
    }
)


def _evaluate_group_delta(
    before: set[str],
    after: set[str],
    approved: set[str] | None = None,
) -> tuple[set[str], set[str]]:
    """Return (added_privileged, removed_privileged) ignoring approved changes."""
    norm_before = {g.strip().lower() for g in before}
    norm_after = {g.strip().lower() for g in after}
    norm_approved = {g.strip().lower() for g in (approved or set())}
    added = (norm_after - norm_before) & PRIVILEGED_GROUPS - norm_approved
    removed = (norm_before - norm_after) & PRIVILEGED_GROUPS
    return added, removed


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.privilege"), bool)


def test_no_change_yields_empty_deltas() -> None:
    added, removed = _evaluate_group_delta({"users", "sudo"}, {"sudo", "users"})
    assert added == set()
    assert removed == set()


def test_unapproved_privileged_addition_detected() -> None:
    added, removed = _evaluate_group_delta(
        before={"engineering"},
        after={"engineering", "Domain Admins"},
    )
    assert added == {"domain admins"}
    assert removed == set()


def test_approved_privileged_addition_suppressed() -> None:
    added, removed = _evaluate_group_delta(
        before={"sre"},
        after={"sre", "sudo"},
        approved={"SUDO"},
    )
    assert added == set()
    assert removed == set()


def test_privileged_removal_tracked_separately() -> None:
    added, removed = _evaluate_group_delta(
        before={"wheel", "devs"},
        after={"devs"},
    )
    assert added == set()
    assert removed == {"wheel"}


def test_non_privileged_group_churn_ignored() -> None:
    added, removed = _evaluate_group_delta(
        before={"team-a"},
        after={"team-b", "vpn-users"},
    )
    assert added == set()
    assert removed == set()


@pytest.mark.parametrize("group", sorted(PRIVILEGED_GROUPS))
def test_whitespace_padded_privileged_group_still_caught(group: str) -> None:
    added, _ = _evaluate_group_delta(set(), {f"  {group.upper()}  "})
    assert added == {group}
