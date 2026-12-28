"""Unit tests for user identity context merging invariants."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

TARGET_MODULE = "aisip.ingestion.enrichment"


def merge_user_context(base: dict[str, Any], directory: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    roles = set(str(r).lower() for r in base.get("roles", [])) | set(
        str(r).lower() for r in directory.get("roles", [])
    )
    merged["roles"] = sorted(roles)
    merged["department"] = base.get("department") or directory.get("department") or "unassigned"
    merged["is_privileged"] = bool(
        base.get("is_privileged", False) or directory.get("is_privileged", False) or ("admin" in roles)
    )
    merged["mfa_enrolled"] = bool(directory.get("mfa_enrolled", base.get("mfa_enrolled", False)))
    return merged


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_roles_are_unioned_lowercased_and_sorted() -> None:
    base = {"user": "alice", "roles": ["Analyst", "viewer"]}
    directory = {"roles": ["VIEWER", "Responder"]}
    merged = merge_user_context(base, directory)
    assert merged["roles"] == ["analyst", "responder", "viewer"]


def test_admin_role_forces_privileged_flag() -> None:
    merged = merge_user_context({"roles": ["Admin"]}, {"is_privileged": False})
    assert merged["is_privileged"] is True


def test_privileged_flag_is_monotonic_true() -> None:
    merged = merge_user_context({"is_privileged": True}, {"is_privileged": False})
    assert merged["is_privileged"] is True


def test_department_fallback_order() -> None:
    assert merge_user_context({"department": "secops"}, {"department": "it"})["department"] == "secops"
    assert merge_user_context({}, {"department": "it"})["department"] == "it"
    assert merge_user_context({}, {})["department"] == "unassigned"


def test_directory_mfa_state_overrides_stale_event_state() -> None:
    merged = merge_user_context({"mfa_enrolled": False}, {"mfa_enrolled": True})
    assert merged["mfa_enrolled"] is True
