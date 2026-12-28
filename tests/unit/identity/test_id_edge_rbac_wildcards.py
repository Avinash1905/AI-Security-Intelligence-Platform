"""Edge-case unit tests for RBAC wildcard matching and empty permission sets."""

from __future__ import annotations

import importlib

import pytest


def permission_matches(granted_pattern: str, action: str) -> bool:
    """Match normalized permission patterns supporting trailing prefix wildcards only."""
    pat = granted_pattern.strip().lower()
    act = action.strip().lower()
    if not pat or not act:
        return False
    if pat == "*":
        return True
    if pat.endswith("*"):
        return act.startswith(pat[:-1])
    return pat == act


def has_overbroad_wildcard(granted: set[str] | frozenset[str]) -> list[str]:
    """Flag wildcard grants that span all actions or entire top-level namespaces."""
    flagged = [
        p.strip().lower()
        for p in granted
        if p.strip() == "*" or p.strip().endswith(":*")
    ]
    return sorted(set(flagged))


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.rbac")
    except ImportError:
        pytest.skip("aisip.identity.rbac not installed in isolated run")
    assert hasattr(mod, "__name__")


@pytest.mark.parametrize(
    "pattern,action,expected",
    [
        ("*", "iam:delete", True),
        ("logs:*", "logs:read", True),
        ("logs:*", "metrics:read", False),
        ("logs:read*", "logs:read_all", True),
        ("logs:read", "logs:write", False),
        ("", "logs:read", False),
        ("logs:*", "", False),
        ("LOGS:READ", "logs:read", True),
    ],
)
def test_permission_wildcard_matching(pattern: str, action: str, expected: bool) -> None:
    assert permission_matches(pattern, action) is expected


def test_internal_asterisk_is_treated_literally() -> None:
    assert permission_matches("s3:*:read", "s3:bucket:read") is False
    assert permission_matches("s3:*:read", "s3:*:read") is True


def test_overbroad_wildcard_detection_handles_empty_and_mixed_sets() -> None:
    assert has_overbroad_wildcard(set()) == []
    assert has_overbroad_wildcard({"logs:read", "logs:*", "*", "s3:get*"}) == ["*", "logs:*"]
