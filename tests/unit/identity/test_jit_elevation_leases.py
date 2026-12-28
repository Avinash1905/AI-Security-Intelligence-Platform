"""Unit tests for just-in-time (JIT) privileged elevation lease invariants."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib

import pytest


@dataclass(frozen=True)
class ElevationLease:
    lease_id: str
    principal: str
    role: str
    ticket_id: str
    approver: str
    starts_at: datetime
    ends_at: datetime
    revoked: bool = False


def can_activate_lease(
    lease: ElevationLease,
    now: datetime,
    *,
    max_duration: timedelta = timedelta(hours=4),
) -> tuple[bool, str]:
    """Ensure JIT elevation leases forbid self-approval, excessive TTL, and revocation."""
    if lease.revoked:
        return False, "lease_revoked"
    if not lease.ticket_id.strip():
        return False, "missing_ticket"
    if lease.principal.strip().lower() == lease.approver.strip().lower():
        return False, "self_approval_forbidden"
    if lease.ends_at <= lease.starts_at:
        return False, "invalid_window"
    if (lease.ends_at - lease.starts_at) > max_duration:
        return False, "duration_exceeds_cap"
    if now < lease.starts_at or now >= lease.ends_at:
        return False, "outside_lease_window"
    return True, "ok"


def _lease(**overrides: object) -> ElevationLease:
    start = datetime(2026, 8, 10, 9, 0, tzinfo=timezone.utc)
    data: dict[str, object] = {
        "lease_id": "jit-001",
        "principal": "alice@example.org",
        "role": "prod-reader",
        "ticket_id": "INC-4012",
        "approver": "bob@example.org",
        "starts_at": start,
        "ends_at": start + timedelta(hours=2),
        "revoked": False,
    }
    data.update(overrides)
    return ElevationLease(**data)  # type: ignore[arg-type]


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.jit")
    except ImportError:
        pytest.skip("aisip.identity.jit not installed in isolated run")
    assert mod is not None


def test_valid_lease_active_within_bounds() -> None:
    lease = _lease()
    assert can_activate_lease(lease, lease.starts_at) == (True, "ok")
    assert can_activate_lease(lease, lease.ends_at - timedelta(seconds=1)) == (True, "ok")


def test_self_approval_rejected_case_insensitive() -> None:
    lease = _lease(principal="Alice@example.org", approver="alice@example.org")
    assert can_activate_lease(lease, lease.starts_at) == (False, "self_approval_forbidden")


def test_revoked_and_missing_ticket_rejected() -> None:
    lease = _lease(revoked=True)
    assert can_activate_lease(lease, lease.starts_at) == (False, "lease_revoked")
    no_ticket = _lease(ticket_id="   ")
    assert can_activate_lease(no_ticket, no_ticket.starts_at) == (False, "missing_ticket")


def test_excessive_duration_and_expiry_rejected() -> None:
    lease = _lease()
    too_long = _lease(ends_at=lease.starts_at + timedelta(hours=5))
    assert can_activate_lease(too_long, lease.starts_at) == (False, "duration_exceeds_cap")
    assert can_activate_lease(lease, lease.ends_at) == (False, "outside_lease_window")
