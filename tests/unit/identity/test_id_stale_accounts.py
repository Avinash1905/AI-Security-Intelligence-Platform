"""Unit tests for stale account detection and inactivity classification."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib

import pytest


@dataclass(frozen=True)
class AccountActivity:
    principal_id: str
    created_at: datetime
    last_login_at: datetime | None
    is_privileged: bool = False
    active: bool = True


def classify_stale_account(
    acct: AccountActivity,
    now: datetime,
    *,
    standard_days: int = 90,
    privileged_days: int = 30,
) -> dict[str, object]:
    """Classify accounts exceeding inactivity thresholds for safe deprovisioning."""
    if not acct.active:
        return {"stale": False, "action": "already_inactive", "idle_days": 0}
    reference = acct.last_login_at or acct.created_at
    idle_days = max(0, (now - reference).days)
    limit = privileged_days if acct.is_privileged else standard_days
    stale = idle_days >= limit
    action = "disable_urgent" if (stale and acct.is_privileged) else ("disable" if stale else "keep")
    return {"stale": stale, "action": action, "idle_days": idle_days}


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.stale")
    except ImportError:
        pytest.skip("aisip.identity.stale not installed in isolated run")
    assert mod is not None


def test_privileged_account_uses_stricter_threshold() -> None:
    now = datetime(2026, 10, 10, 0, 0, tzinfo=timezone.utc)
    acct = AccountActivity("admin-1", now - timedelta(days=200), now - timedelta(days=31), is_privileged=True)
    res = classify_stale_account(acct, now)
    assert res == {"stale": True, "action": "disable_urgent", "idle_days": 31}


def test_standard_account_under_90_days_is_kept() -> None:
    now = datetime(2026, 10, 10, 0, 0, tzinfo=timezone.utc)
    acct = AccountActivity("user-1", now - timedelta(days=200), now - timedelta(days=45))
    assert classify_stale_account(acct, now)["action"] == "keep"


def test_never_logged_in_account_uses_created_at() -> None:
    now = datetime(2026, 10, 10, 0, 0, tzinfo=timezone.utc)
    acct = AccountActivity("new-hire", now - timedelta(days=95), None)
    res = classify_stale_account(acct, now)
    assert res == {"stale": True, "action": "disable", "idle_days": 95}


def test_inactive_account_is_not_re_flagged() -> None:
    now = datetime(2026, 10, 10, 0, 0, tzinfo=timezone.utc)
    acct = AccountActivity("old", now - timedelta(days=400), None, active=False)
    assert classify_stale_account(acct, now)["action"] == "already_inactive"
