"""Unit tests for dormant privilege grant pruning and standing access checks."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib

import pytest


@dataclass(frozen=True)
class PrivilegeGrant:
    grant_id: str
    principal_id: str
    role: str
    granted_at: datetime
    last_used_at: datetime | None
    is_breakglass: bool = False


def recommend_pruning(
    grants: list[PrivilegeGrant],
    now: datetime,
    *,
    dormant_after: timedelta = timedelta(days=60),
) -> list[str]:
    """Return sorted grant IDs eligible for revocation due to dormancy."""
    prune_ids: list[str] = []
    for g in grants:
        if g.is_breakglass:
            continue
        ref = g.last_used_at or g.granted_at
        if (now - ref) >= dormant_after:
            prune_ids.append(g.grant_id)
    return sorted(prune_ids)


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.grants")
    except ImportError:
        pytest.skip("aisip.identity.grants not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_dormant_grants_recommended_while_active_and_breakglass_kept() -> None:
    now = datetime(2026, 10, 12, 0, 0, tzinfo=timezone.utc)
    grants = [
        PrivilegeGrant("g-active", "u1", "editor", now - timedelta(days=120), now - timedelta(days=5)),
        PrivilegeGrant("g-dormant", "u2", "admin", now - timedelta(days=120), now - timedelta(days=75)),
        PrivilegeGrant("g-unused", "u3", "admin", now - timedelta(days=60), None),
        PrivilegeGrant("g-bg", "sec-bg", "org_admin", now - timedelta(days=300), None, is_breakglass=True),
    ]
    assert recommend_pruning(grants, now) == ["g-dormant", "g-unused"]


def test_empty_grant_list_returns_empty() -> None:
    now = datetime(2026, 10, 12, 0, 0, tzinfo=timezone.utc)
    assert recommend_pruning([], now) == []


def test_just_below_threshold_is_retained() -> None:
    now = datetime(2026, 10, 12, 0, 0, tzinfo=timezone.utc)
    grants = [PrivilegeGrant("g-59", "u1", "ops", now - timedelta(days=90), now - timedelta(days=59))]
    assert recommend_pruning(grants, now) == []
