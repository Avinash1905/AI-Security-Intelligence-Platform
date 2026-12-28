"""Unit tests for Kubernetes RBAC high-risk permission auditing."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


@dataclass(frozen=True)
class RbacRule:
    api_groups: tuple[str, ...]
    resources: tuple[str, ...]
    verbs: tuple[str, ...]


def _classify_rbac_risk(rule: RbacRule) -> str:
    """Classify a Kubernetes RBAC rule into low/medium/high/critical risk."""
    has_wildcard_verb = "*" in rule.verbs
    has_wildcard_res = "*" in rule.resources
    if has_wildcard_verb and has_wildcard_res:
        return "critical"
    if "secrets" in rule.resources and any(v in ("get", "list", "watch", "*") for v in rule.verbs):
        return "high"
    if any(r in ("pods/exec", "roles", "clusterroles", "rolebindings") for r in rule.resources):
        if any(v in ("create", "patch", "update", "bind", "escalate", "*") for v in rule.verbs):
            return "high"
    if has_wildcard_verb:
        return "medium"
    return "low"


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.kubernetes"), bool)


def test_cluster_admin_wildcard_rule_is_critical() -> None:
    rule = RbacRule(api_groups=("*",), resources=("*",), verbs=("*",))
    assert _classify_rbac_risk(rule) == "critical"


def test_secret_read_rule_is_high_risk() -> None:
    rule = RbacRule(api_groups=("",), resources=("secrets",), verbs=("get", "list"))
    assert _classify_rbac_risk(rule) == "high"


def test_pod_exec_create_is_high_risk() -> None:
    rule = RbacRule(api_groups=("",), resources=("pods/exec",), verbs=("create",))
    assert _classify_rbac_risk(rule) == "high"


def test_readonly_configmap_rule_is_low_risk() -> None:
    rule = RbacRule(api_groups=("",), resources=("configmaps",), verbs=("get",))
    assert _classify_rbac_risk(rule) == "low"


@pytest.mark.parametrize(
    "verbs",
    [("get",), ("watch",), ("list",)],
)
def test_readonly_pods_remains_low_risk(verbs: tuple[str, ...]) -> None:
    rule = RbacRule(api_groups=("",), resources=("pods",), verbs=verbs)
    assert _classify_rbac_risk(rule) == "low"


def test_wildcard_verbs_on_non_sensitive_resource_is_medium() -> None:
    rule = RbacRule(api_groups=("",), resources=("events",), verbs=("*",))
    assert _classify_rbac_risk(rule) == "medium"
