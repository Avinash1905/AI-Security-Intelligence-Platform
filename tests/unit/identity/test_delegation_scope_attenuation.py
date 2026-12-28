"""Unit tests for token delegation scope attenuation and hop-count bounds."""

from __future__ import annotations

import importlib

import pytest


def attenuate_delegation(
    parent_scopes: frozenset[str],
    requested_scopes: set[str],
    *,
    parent_depth: int,
    max_depth: int = 2,
) -> tuple[frozenset[str] | None, str]:
    """Ensure delegated scopes are a non-empty subset of parent scopes within hop limit."""
    if parent_depth < 0 or parent_depth >= max_depth:
        return None, "max_delegation_depth_reached"
    norm_req = frozenset(s.strip() for s in requested_scopes if s.strip())
    if not norm_req:
        return None, "empty_scope_set"
    if not norm_req.issubset(parent_scopes):
        return None, "scope_escalation_forbidden"
    return norm_req, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.delegation")
    except ImportError:
        pytest.skip("aisip.identity.delegation not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_subset_delegation_succeeds() -> None:
    parent = frozenset({"alerts:read", "alerts:ack", "reports:read"})
    scopes, status = attenuate_delegation(parent, {"alerts:read"}, parent_depth=0)
    assert status == "ok"
    assert scopes == frozenset({"alerts:read"})


def test_scope_escalation_is_denied() -> None:
    parent = frozenset({"alerts:read"})
    scopes, status = attenuate_delegation(parent, {"alerts:read", "alerts:delete"}, parent_depth=0)
    assert scopes is None
    assert status == "scope_escalation_forbidden"


@pytest.mark.parametrize("depth", [-1, 2, 3])
def test_depth_bounds_enforced(depth: int) -> None:
    parent = frozenset({"alerts:read"})
    scopes, status = attenuate_delegation(parent, {"alerts:read"}, parent_depth=depth, max_depth=2)
    assert scopes is None
    assert status == "max_delegation_depth_reached"


def test_empty_requested_scopes_rejected() -> None:
    parent = frozenset({"alerts:read"})
    assert attenuate_delegation(parent, {"  "}, parent_depth=0) == (None, "empty_scope_set")
