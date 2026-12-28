"""Unit tests verifying OpenAPI endpoint authentication scheme coverage."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete"})


def find_unprotected_operations(
    spec: dict[str, Any],
    *,
    public_paths: frozenset[str] = frozenset({"/healthz", "/readyz"}),
) -> list[str]:
    """Return 'METHOD /path' entries lacking effective security requirements."""
    global_security = spec.get("security") or []
    unprotected: list[str] = []
    for path, path_item in sorted(spec.get("paths", {}).items()):
        if path in public_paths:
            continue
        for method, operation in sorted(path_item.items()):
            if method.lower() not in HTTP_METHODS:
                continue
            op_security = operation.get("security", global_security)
            if not op_security or all(not req for req in op_security):
                unprotected.append(f"{method.upper()} {path}")
    return unprotected


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.openapi")
    except ImportError:
        pytest.skip("aisip.appsec.openapi not installed in isolated run")
    assert mod is not None


def test_global_security_protects_operations_by_default() -> None:
    spec = {
        "security": [{"bearerAuth": []}],
        "paths": {"/v1/findings": {"get": {}, "post": {}}},
    }
    assert find_unprotected_operations(spec) == []


def test_explicit_empty_security_override_is_flagged() -> None:
    spec = {
        "security": [{"bearerAuth": []}],
        "paths": {"/v1/admin/export": {"get": {"security": []}}},
    }
    assert find_unprotected_operations(spec) == ["GET /v1/admin/export"]


def test_allowlisted_health_endpoints_exempt() -> None:
    spec = {
        "paths": {
            "/healthz": {"get": {}},
            "/readyz": {"get": {}},
            "/v1/alerts": {"get": {}},
        }
    }
    assert find_unprotected_operations(spec) == ["GET /v1/alerts"]


def test_empty_object_requirement_treated_as_unprotected() -> None:
    spec = {"paths": {"/v1/tokens": {"post": {"security": [{}]}}}}
    assert find_unprotected_operations(spec) == ["POST /v1/tokens"]
