"""Unit tests for signing key rotation schedule and grace-period invariants."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib

import pytest


@dataclass(frozen=True)
class SigningKey:
    kid: str
    status: str  # "active", "verify_only", "retired"
    activated_at: datetime
    max_age_days: int = 90


def evaluate_key_ring(keys: list[SigningKey], now: datetime) -> dict[str, object]:
    """Ensure exactly one active signing key and flag overdue rotation."""
    active = [k for k in keys if k.status == "active"]
    overdue = [
        k.kid
        for k in active
        if (now - k.activated_at) >= timedelta(days=k.max_age_days)
    ]
    verify_capable = [k.kid for k in keys if k.status in {"active", "verify_only"}]
    return {
        "valid_primary_count": len(active) == 1,
        "active_count": len(active),
        "overdue_kids": sorted(overdue),
        "verify_capable_count": len(verify_capable),
    }


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.key_rotation")
    except ImportError:
        pytest.skip("aisip.identity.key_rotation not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_healthy_ring_with_verify_only_previous_key() -> None:
    now = datetime(2026, 10, 15, 0, 0, tzinfo=timezone.utc)
    keys = [
        SigningKey("k-old", "verify_only", now - timedelta(days=95)),
        SigningKey("k-new", "active", now - timedelta(days=5)),
        SigningKey("k-retired", "retired", now - timedelta(days=200)),
    ]
    res = evaluate_key_ring(keys, now)
    assert res == {
        "valid_primary_count": True,
        "active_count": 1,
        "overdue_kids": [],
        "verify_capable_count": 2,
    }


def test_overdue_active_key_is_flagged() -> None:
    now = datetime(2026, 10, 15, 0, 0, tzinfo=timezone.utc)
    keys = [SigningKey("k-stale", "active", now - timedelta(days=91))]
    assert evaluate_key_ring(keys, now)["overdue_kids"] == ["k-stale"]


def test_dual_active_keys_fails_single_primary_invariant() -> None:
    now = datetime(2026, 10, 15, 0, 0, tzinfo=timezone.utc)
    keys = [
        SigningKey("k-1", "active", now - timedelta(days=10)),
        SigningKey("k-2", "active", now - timedelta(days=1)),
    ]
    res = evaluate_key_ring(keys, now)
    assert res["valid_primary_count"] is False
    assert res["active_count"] == 2
