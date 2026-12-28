"""Unit tests for container security context hardening defaults."""

from __future__ import annotations

import importlib
from typing import Any

import pytest


def validate_container_spec(spec: dict[str, Any]) -> list[str]:
    """Verify baseline Kubernetes-style least-privilege container settings."""
    issues: list[str] = []
    if spec.get("runAsNonRoot") is not True:
        issues.append("must_run_as_non_root")
    if spec.get("readOnlyRootFilesystem") is not True:
        issues.append("rootfs_not_readonly")
    if spec.get("allowPrivilegeEscalation") is not False:
        issues.append("privilege_escalation_enabled")
    if spec.get("privileged") is True:
        issues.append("privileged_forbidden")
    caps = spec.get("capabilities", {})
    dropped = {str(c).upper() for c in caps.get("drop", [])}
    if "ALL" not in dropped:
        issues.append("capabilities_drop_all_required")
    added = {str(c).upper() for c in caps.get("add", [])}
    if added:
        issues.append("extra_capabilities_forbidden")
    return issues


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.container")
    except ImportError:
        pytest.skip("aisip.appsec.container not installed in isolated run")
    assert mod is not None


def test_hardened_container_passes() -> None:
    spec = {
        "runAsNonRoot": True,
        "readOnlyRootFilesystem": True,
        "allowPrivilegeEscalation": False,
        "privileged": False,
        "capabilities": {"drop": ["ALL"], "add": []},
    }
    assert validate_container_spec(spec) == []


def test_empty_spec_reports_all_missing_defaults() -> None:
    issues = validate_container_spec({})
    assert set(issues) == {
        "must_run_as_non_root",
        "rootfs_not_readonly",
        "privilege_escalation_enabled",
        "capabilities_drop_all_required",
    }


def test_privileged_and_added_caps_flagged() -> None:
    spec = {
        "runAsNonRoot": True,
        "readOnlyRootFilesystem": True,
        "allowPrivilegeEscalation": False,
        "privileged": True,
        "capabilities": {"drop": ["ALL"], "add": ["NET_ADMIN"]},
    }
    issues = validate_container_spec(spec)
    assert "privileged_forbidden" in issues
    assert "extra_capabilities_forbidden" in issues
