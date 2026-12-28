"""Unit tests for OIDC identity claim normalization and verification rules."""

from __future__ import annotations

import importlib
from typing import Any

import pytest


def map_oidc_claims(
    claims: dict[str, Any],
    *,
    allowed_tenants: frozenset[str],
    require_verified_email: bool = True,
) -> tuple[dict[str, Any] | None, str]:
    """Validate and project OIDC ID token claims into an internal principal."""
    sub = str(claims.get("sub", "")).strip()
    if not sub:
        return None, "missing_subject"
    tenant = str(claims.get("tid", "")).strip()
    if tenant not in allowed_tenants:
        return None, "untrusted_tenant"
    email = str(claims.get("email", "")).strip().lower()
    if require_verified_email and (not email or claims.get("email_verified") is not True):
        return None, "unverified_email"
    raw_roles = claims.get("roles", [])
    roles = (
        tuple(sorted({str(r).strip().lower() for r in raw_roles if str(r).strip()}))
        if isinstance(raw_roles, list)
        else ()
    )
    return {"subject": sub, "tenant_id": tenant, "email": email, "roles": roles}, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.oidc")
    except ImportError:
        pytest.skip("aisip.identity.oidc not installed in isolated run")
    assert mod is not None


def test_valid_claims_mapped_cleanly() -> None:
    principal, status = map_oidc_claims(
        {
            "sub": "u-123",
            "tid": "org-alpha",
            "email": "Analyst@Example.org",
            "email_verified": True,
            "roles": ["Viewer", "analyst", "viewer"],
        },
        allowed_tenants=frozenset({"org-alpha"}),
    )
    assert status == "ok"
    assert principal == {
        "subject": "u-123",
        "tenant_id": "org-alpha",
        "email": "analyst@example.org",
        "roles": ("analyst", "viewer"),
    }


def test_unverified_email_string_true_rejected() -> None:
    principal, status = map_oidc_claims(
        {"sub": "u-1", "tid": "org-alpha", "email": "a@example.org", "email_verified": "true"},
        allowed_tenants=frozenset({"org-alpha"}),
    )
    assert principal is None
    assert status == "unverified_email"


def test_unknown_tenant_and_missing_subject_rejected() -> None:
    assert map_oidc_claims(
        {"sub": "u-1", "tid": "org-other", "email": "a@example.org", "email_verified": True},
        allowed_tenants=frozenset({"org-alpha"}),
    ) == (None, "untrusted_tenant")
    assert map_oidc_claims(
        {"tid": "org-alpha", "email": "a@example.org", "email_verified": True},
        allowed_tenants=frozenset({"org-alpha"}),
    ) == (None, "missing_subject")


def test_non_list_roles_defaults_to_empty_tuple() -> None:
    principal, status = map_oidc_claims(
        {"sub": "u-2", "tid": "org-alpha", "email": "b@example.org", "email_verified": True, "roles": "admin"},
        allowed_tenants=frozenset({"org-alpha"}),
    )
    assert status == "ok"
    assert principal is not None and principal["roles"] == ()
