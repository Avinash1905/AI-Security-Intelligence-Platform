"""Unit tests for SAST suppression expiration and approval invariants."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib

import pytest


@dataclass(frozen=True)
class SuppressionRule:
    rule_id: str
    fingerprint: str
    approver: str
    justification: str
    created_at: datetime
    expires_at: datetime
    max_severity: str = "medium"


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def is_suppression_active(
    rule: SuppressionRule,
    finding_severity: str,
    now: datetime,
    *,
    max_window_days: int = 90,
) -> bool:
    """Return True only when a suppression rule is valid, scoped, and unexpired."""
    if not rule.approver.strip() or len(rule.justification.strip()) < 10:
        return False
    if rule.expires_at <= rule.created_at:
        return False
    if (rule.expires_at - rule.created_at) > timedelta(days=max_window_days):
        return False
    if now < rule.created_at or now >= rule.expires_at:
        return False
    return SEVERITY_ORDER.get(finding_severity, 4) <= SEVERITY_ORDER.get(
        rule.max_severity, 0
    )


def _make_rule(**overrides: object) -> SuppressionRule:
    base_time = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    defaults: dict[str, object] = {
        "rule_id": "SAST-042",
        "fingerprint": "fp-abc123",
        "approver": "sec-lead@example.org",
        "justification": "Mitigated at gateway validation layer",
        "created_at": base_time,
        "expires_at": base_time + timedelta(days=30),
        "max_severity": "medium",
    }
    defaults.update(overrides)
    return SuppressionRule(**defaults)  # type: ignore[arg-type]


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.suppression")
    except ImportError:
        pytest.skip("aisip.appsec.suppression not installed in isolated run")
    assert mod.__name__.startswith("aisip.")


def test_active_within_window_and_severity() -> None:
    rule = _make_rule()
    assert is_suppression_active(rule, "low", rule.created_at + timedelta(days=1))
    assert is_suppression_active(rule, "medium", rule.created_at + timedelta(days=29))


def test_expired_and_boundary_timestamp_rejected() -> None:
    rule = _make_rule()
    assert not is_suppression_active(rule, "low", rule.expires_at)
    assert not is_suppression_active(rule, "low", rule.created_at - timedelta(seconds=1))


@pytest.mark.parametrize("severity", ["high", "critical", "unknown"])
def test_exceeds_max_severity_fails_closed(severity: str) -> None:
    rule = _make_rule(max_severity="medium")
    assert not is_suppression_active(rule, severity, rule.created_at + timedelta(hours=1))


def test_excessive_window_or_missing_metadata_rejected() -> None:
    base = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    assert not is_suppression_active(
        _make_rule(expires_at=base + timedelta(days=120)), "low", base + timedelta(days=1)
    )
    assert not is_suppression_active(
        _make_rule(approver="  "), "low", base + timedelta(days=1)
    )
    assert not is_suppression_active(
        _make_rule(justification="short"), "low", base + timedelta(days=1)
    )
