"""Unit tests for OAuth scope allowlisting and over-broad consent detection."""

from __future__ import annotations

import importlib

import pytest

BROAD_SCOPES = frozenset({"admin", "all", "*", "directory:write_all", "offline_access"})


def parse_scopes(scope_header: str) -> frozenset[str]:
    """Normalize a space-delimited OAuth scope string into a canonical set."""
    return frozenset(tok.strip().lower() for tok in scope_header.split() if tok.strip())


def audit_oauth_consent(
    requested: str,
    allowed: set[str] | frozenset[str],
) -> dict[str, object]:
    """Evaluate requested OAuth scopes against client allowlist and broad-scope flags."""
    req = parse_scopes(requested)
    allow = {s.strip().lower() for s in allowed}
    disallowed = sorted(req - allow)
    broad = sorted(req & BROAD_SCOPES)
    return {
        "approved": len(disallowed) == 0,
        "disallowed": disallowed,
        "broad_scopes": broad,
        "requires_review": bool(broad),
    }


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.oauth")
    except ImportError:
        pytest.skip("aisip.identity.oauth not installed in isolated run")
    assert mod is not None


def test_minimal_allowed_scopes_approve_without_review() -> None:
    res = audit_oauth_consent("openid profile email", {"openid", "profile", "email"})
    assert res == {
        "approved": True,
        "disallowed": [],
        "broad_scopes": [],
        "requires_review": False,
    }


def test_disallowed_and_broad_scopes_flagged() -> None:
    res = audit_oauth_consent("OpenID offline_access  admin", {"openid", "offline_access"})
    assert res == {
        "approved": False,
        "disallowed": ["admin"],
        "broad_scopes": ["admin", "offline_access"],
        "requires_review": True,
    }


def test_empty_scope_string_yields_empty_set() -> None:
    assert parse_scopes("   \t  ") == frozenset()
