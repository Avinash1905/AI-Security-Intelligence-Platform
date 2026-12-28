"""Unit tests for service account credential rotation and overlap windows."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib

import pytest


@dataclass(frozen=True)
class CredentialVersion:
    version_id: str
    created_at: datetime
    expires_at: datetime
    revoked: bool = False


def rotation_status(
    versions: list[CredentialVersion],
    now: datetime,
    *,
    max_active_versions: int = 2,
    warn_before: timedelta = timedelta(days=14),
) -> dict[str, object]:
    """Summarize active credential versions, overlap compliance, and renewal warnings."""
    active = [
        v for v in versions if not v.revoked and v.created_at <= now < v.expires_at
    ]
    expiring_soon = [v.version_id for v in active if (v.expires_at - now) <= warn_before]
    return {
        "active_count": len(active),
        "overlap_violation": len(active) > max_active_versions,
        "missing_active": len(active) == 0,
        "expiring_soon": sorted(expiring_soon),
    }


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.service_accounts")
    except ImportError:
        pytest.skip("aisip.identity.service_accounts not installed in isolated run")
    assert mod is not None


def test_healthy_dual_key_rotation_overlap() -> None:
    now = datetime(2026, 9, 1, 0, 0, tzinfo=timezone.utc)
    versions = [
        CredentialVersion("v1", now - timedelta(days=80), now + timedelta(days=10)),
        CredentialVersion("v2", now - timedelta(days=1), now + timedelta(days=89)),
    ]
    status = rotation_status(versions, now)
    assert status == {
        "active_count": 2,
        "overlap_violation": False,
        "missing_active": False,
        "expiring_soon": ["v1"],
    }


def test_three_active_versions_triggers_overlap_violation() -> None:
    now = datetime(2026, 9, 1, 0, 0, tzinfo=timezone.utc)
    versions = [
        CredentialVersion(f"v{i}", now - timedelta(days=5), now + timedelta(days=30))
        for i in range(3)
    ]
    assert rotation_status(versions, now)["overlap_violation"] is True


def test_revoked_and_expired_versions_ignored() -> None:
    now = datetime(2026, 9, 1, 0, 0, tzinfo=timezone.utc)
    versions = [
        CredentialVersion("v1", now - timedelta(days=100), now - timedelta(days=1)),
        CredentialVersion("v2", now - timedelta(days=10), now + timedelta(days=50), revoked=True),
    ]
    status = rotation_status(versions, now)
    assert status["active_count"] == 0
    assert status["missing_active"] is True
