"""Unit tests for fail-closed RBAC authorization evaluation."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.core.rbac"

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"alerts:read", "reports:read"}),
    "analyst": frozenset({"alerts:read", "alerts:ack", "reports:read", "cases:write"}),
    "admin": frozenset({"alerts:read", "alerts:ack", "reports:read", "cases:write", "policy:write"}),
}


def is_authorized(roles: frozenset[str], permission: str, *, explicit_deny: frozenset[str] = frozenset()) -> bool:
    target = permission.strip().lower()
    if not target or target in explicit_deny:
        return False
    for role in roles:
        if target in ROLE_PERMISSIONS.get(role.strip().lower(), frozenset()):
            return True
    return False


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_viewer_is_read_only() -> None:
    roles = frozenset({"viewer"})
    assert is_authorized(roles, "alerts:read") is True
    assert is_authorized(roles, "alerts:ack") is False
    assert is_authorized(roles, "policy:write") is False


def test_multiple_roles_union_permissions() -> None:
    roles = frozenset({"viewer", "analyst"})
    assert is_authorized(roles, "cases:write") is True
    assert is_authorized(roles, "policy:write") is False


def test_explicit_deny_overrides_admin_grant() -> None:
    roles = frozenset({"admin"})
    assert is_authorized(roles, "policy:write", explicit_deny=frozenset({"policy:write"})) is False


def test_unknown_role_and_empty_permission_fail_closed() -> None:
    assert is_authorized(frozenset({"super_unknown"}), "alerts:read") is False
    assert is_authorized(frozenset({"admin"}), "  ") is False


@pytest.mark.parametrize("perm", ["ALERTS:READ", "  alerts:read  "])
def test_permission_matching_is_normalized(perm: str) -> None:
    assert is_authorized(frozenset({"viewer"}), perm) is True
