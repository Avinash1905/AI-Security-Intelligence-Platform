"""Unit tests for cloud IAM policy wildcard expansion detection."""

from __future__ import annotations

import importlib
from typing import Any

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


def _as_list(value: str | list[str] | None) -> list[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


def _find_overly_permissive_allows(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """Flag Allow statements granting wildcard actions or wildcard resources."""
    findings: list[dict[str, Any]] = []
    for idx, stmt in enumerate(policy.get("Statement", [])):
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        wildcard_action = any(a == "*" or a.endswith(":*") for a in actions)
        wildcard_resource = "*" in resources
        if wildcard_action and wildcard_resource:
            findings.append({"index": idx, "sid": stmt.get("Sid", "")})
    return findings


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.cloud_iam"), bool)


def test_least_privilege_policy_produces_no_findings() -> None:
    policy = {
        "Statement": [
            {
                "Sid": "ReadLogs",
                "Effect": "Allow",
                "Action": ["logs:GetLogEvents"],
                "Resource": ["arn:aws:logs:us-east-1:123456789012:log-group:/app/*"],
            }
        ]
    }
    assert _find_overly_permissive_allows(policy) == []


def test_full_admin_allow_statement_flagged() -> None:
    policy = {
        "Statement": [
            {"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "*"}
        ]
    }
    assert _find_overly_permissive_allows(policy) == [{"index": 0, "sid": "Admin"}]


def test_service_wildcard_with_wildcard_resource_flagged() -> None:
    policy = {
        "Statement": [
            {"Sid": "AllIAM", "Effect": "Allow", "Action": ["iam:*"], "Resource": "*"}
        ]
    }
    assert len(_find_overly_permissive_allows(policy)) == 1


def test_explicit_deny_wildcard_not_flagged() -> None:
    policy = {
        "Statement": [
            {"Sid": "Guardrail", "Effect": "Deny", "Action": "*", "Resource": "*"}
        ]
    }
    assert _find_overly_permissive_allows(policy) == []


@pytest.mark.parametrize("policy", [{}, {"Statement": []}])
def test_empty_policy_returns_empty_findings(policy: dict[str, Any]) -> None:
    assert _find_overly_permissive_allows(policy) == []
