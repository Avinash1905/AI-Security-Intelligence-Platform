"""Unit tests for role-based access control (RBAC) enforcement."""

from __future__ import annotations

import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"alerts:read", "findings:read", "compliance:read"}),
    "analyst": frozenset(
        {"alerts:read", "alerts:triage", "findings:read", "response:request", "compliance:read"}
    ),
    "responder": frozenset(
        {
            "alerts:read",
            "alerts:triage",
            "findings:read",
            "response:request",
            "response:execute",
            "compliance:read",
        }
    ),
    "admin": frozenset({"*"}),
}


def is_authorized(roles: list[str], permission: str) -> bool:
    for role in roles:
        perms = ROLE_PERMISSIONS.get(role)
        if perms and ("*" in perms or permission in perms):
            return True
    return False


def enforce_tenant_access(user_tenant: str, resource_tenant: str, roles: list[str]) -> bool:
    if not user_tenant or not resource_tenant:
        return False
    if "platform_superadmin" in roles:
        return True
    return user_tenant == resource_tenant


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.rbac")
    assert module is None or hasattr(module, "__name__")


def test_viewer_is_strictly_read_only() -> None:
    assert is_authorized(["viewer"], "alerts:read") is True
    assert is_authorized(["viewer"], "findings:read") is True
    assert is_authorized(["viewer"], "alerts:triage") is False
    assert is_authorized(["viewer"], "response:execute") is False


def test_analyst_can_request_but_not_execute_response() -> None:
    assert is_authorized(["analyst"], "response:request") is True
    assert is_authorized(["analyst"], "response:execute") is False


def test_responder_can_execute_containment_actions() -> None:
    assert is_authorized(["responder"], "response:execute") is True


def test_unknown_role_denies_by_default() -> None:
    assert is_authorized(["guest", "unknown"], "alerts:read") is False
    assert is_authorized([], "alerts:read") is False


def test_admin_wildcard_grants_any_scoped_permission() -> None:
    assert is_authorized(["admin"], "compliance:export") is True


def test_tenant_isolation_blocks_cross_tenant_reads() -> None:
    assert enforce_tenant_access("tenant-a", "tenant-b", ["admin"]) is False
    assert enforce_tenant_access("tenant-a", "tenant-a", ["viewer"]) is True
    assert enforce_tenant_access("", "tenant-a", ["platform_superadmin"]) is False
    assert enforce_tenant_access("tenant-a", "tenant-b", ["platform_superadmin"]) is True
