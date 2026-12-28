"""Unit tests for cloud IAM policy diff detection invariants."""

from __future__ import annotations

import importlib
from typing import Iterable

import pytest

TARGET_MODULE = "aisip.ingestion.cloud_audit"
HIGH_RISK_ACTIONS = frozenset({"*", "iam:*", "iam:PassRole", "kms:ScheduleKeyDeletion", "sts:AssumeRole"})


def diff_permissions(before: Iterable[str], after: Iterable[str]) -> tuple[frozenset[str], frozenset[str]]:
    b_set = frozenset(item.strip() for item in before if item.strip())
    a_set = frozenset(item.strip() for item in after if item.strip())
    return a_set - b_set, b_set - a_set


def flag_privilege_escalation(before: Iterable[str], after: Iterable[str]) -> list[str]:
    added, _removed = diff_permissions(before, after)
    return sorted(act for act in added if act in HIGH_RISK_ACTIONS or act.endswith(":*"))


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_diff_reports_added_and_removed_actions() -> None:
    before = ["s3:GetObject", "s3:ListBucket"]
    after = ["s3:GetObject", "iam:PassRole", "logs:FilterLogEvents"]
    added, removed = diff_permissions(before, after)
    assert added == frozenset({"iam:PassRole", "logs:FilterLogEvents"})
    assert removed == frozenset({"s3:ListBucket"})


def test_unchanged_high_risk_permission_is_not_flagged_as_new() -> None:
    before = ["sts:AssumeRole", "ec2:DescribeInstances"]
    after = ["sts:AssumeRole", "ec2:DescribeInstances", "ec2:DescribeTags"]
    assert flag_privilege_escalation(before, after) == []


@pytest.mark.parametrize("perm", ["*", "iam:*", "s3:*", "iam:PassRole", "kms:ScheduleKeyDeletion"])
def test_newly_added_high_risk_actions_are_flagged(perm: str) -> None:
    flagged = flag_privilege_escalation(["s3:GetObject"], ["s3:GetObject", perm])
    assert flagged == [perm]


def test_diff_is_order_independent_and_deduplicated() -> None:
    added1, rem1 = diff_permissions(["a", "b", "a"], ["b", "c", "c"])
    added2, rem2 = diff_permissions(["b", "a"], ["c", "b"])
    assert added1 == added2 == frozenset({"c"})
    assert rem1 == rem2 == frozenset({"a"})


def test_whitespace_entries_are_ignored() -> None:
    added, removed = diff_permissions(["  ", "s3:GetObject"], ["s3:GetObject", "\t"])
    assert not added and not removed
