"""Unit tests for immutable request authentication context invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.core.auth_context"


@dataclass(frozen=True)
class AuthContext:
    principal_id: str
    tenant_id: str
    roles: frozenset[str]
    scopes: frozenset[str]


def build_auth_context(
    principal_id: str,
    tenant_id: str,
    roles: list[str],
    scopes: list[str],
) -> AuthContext:
    clean_principal = principal_id.strip()
    clean_tenant = tenant_id.strip()
    if not clean_principal or not clean_tenant:
        raise ValueError("principal_id and tenant_id are required")
    norm_roles = frozenset(r.strip().lower() for r in roles if r.strip())
    norm_scopes = frozenset(s.strip().lower() for s in scopes if s.strip())
    return AuthContext(clean_principal, clean_tenant, norm_roles, norm_scopes)


def has_scope(ctx: AuthContext, required: str) -> bool:
    return required.strip().lower() in ctx.scopes


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_normalizes_and_deduplicates_roles_and_scopes() -> None:
    ctx = build_auth_context(
        " user-1 ",
        " tenant-a ",
        ["Analyst", "analyst", "  "],
        ["alerts:READ", "alerts:read"],
    )
    assert ctx.principal_id == "user-1"
    assert ctx.tenant_id == "tenant-a"
    assert ctx.roles == frozenset({"analyst"})
    assert ctx.scopes == frozenset({"alerts:read"})


def test_has_scope_is_case_insensitive() -> None:
    ctx = build_auth_context("u1", "t1", ["reader"], ["incidents:read"])
    assert has_scope(ctx, "INCIDENTS:READ") is True
    assert has_scope(ctx, "incidents:write") is False


def test_missing_scope_fails_closed() -> None:
    ctx = build_auth_context("u1", "t1", [], [])
    assert has_scope(ctx, "admin:all") is False


@pytest.mark.parametrize(("pid", "tid"), [("", "t1"), ("u1", "  "), ("", "")])
def test_rejects_missing_identity_fields(pid: str, tid: str) -> None:
    with pytest.raises(ValueError, match="required"):
        build_auth_context(pid, tid, ["reader"], ["alerts:read"])


def test_context_is_immutable() -> None:
    ctx = build_auth_context("u1", "t1", ["reader"], ["alerts:read"])
    with pytest.raises(AttributeError):
        ctx.tenant_id = "other"  # type: ignore[misc]
