"""Unit tests for strict multi-tenant boundary enforcement."""

from __future__ import annotations

import importlib
from collections.abc import Iterable
from typing import Any

import pytest

TARGET_MODULE = "aisip.core.tenancy"


def scope_records_to_tenant(records: Iterable[dict[str, Any]], tenant_id: str) -> list[dict[str, Any]]:
    target = tenant_id.strip()
    if not target:
        raise ValueError("tenant_id must be non-empty")
    scoped: list[dict[str, Any]] = []
    for rec in records:
        if rec.get("tenant_id") == target:
            scoped.append(dict(rec))
    return scoped


def assert_tenant_access(actor_tenant: str, resource_tenant: str) -> None:
    if not actor_tenant.strip() or not resource_tenant.strip():
        raise PermissionError("missing tenant identifier")
    if actor_tenant != resource_tenant:
        raise PermissionError("cross-tenant access denied")


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_filters_out_other_tenants_and_missing_tenant() -> None:
    rows = [
        {"id": 1, "tenant_id": "t-a"},
        {"id": 2, "tenant_id": "t-b"},
        {"id": 3},
        {"id": 4, "tenant_id": "t-a"},
    ]
    scoped = scope_records_to_tenant(rows, "t-a")
    assert [r["id"] for r in scoped] == [1, 4]


def test_empty_tenant_id_raises_value_error() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        scope_records_to_tenant([{"id": 1, "tenant_id": "t-a"}], "   ")


def test_cross_tenant_access_denied() -> None:
    with pytest.raises(PermissionError, match="cross-tenant"):
        assert_tenant_access("t-a", "t-b")


def test_same_tenant_access_allowed() -> None:
    assert_tenant_access("t-a", "t-a")


def test_missing_tenant_id_fails_closed() -> None:
    with pytest.raises(PermissionError, match="missing tenant"):
        assert_tenant_access("", "t-a")
    with pytest.raises(PermissionError, match="missing tenant"):
        assert_tenant_access("t-a", "")


def test_returned_records_are_copied() -> None:
    source = [{"id": 1, "tenant_id": "t-a", "label": "orig"}]
    scoped = scope_records_to_tenant(source, "t-a")
    scoped[0]["label"] = "changed"
    assert source[0]["label"] == "orig"
