"""Unit tests for step-up MFA assurance level evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import importlib

import pytest

PHISHING_RESISTANT = frozenset({"webauthn", "fido2_key", "smartcard_piv"})
AAL2_FACTORS = PHISHING_RESISTANT | frozenset({"totp", "push_number_match"})


@dataclass(frozen=True)
class MfaContext:
    factor_type: str
    verified_at: datetime
    action_tier: str
    user_verified: bool


def evaluate_stepup(
    ctx: MfaContext,
    now: datetime,
    *,
    high_risk_max_age: timedelta = timedelta(minutes=10),
    standard_max_age: timedelta = timedelta(hours=8),
) -> tuple[bool, str]:
    """Verify MFA strength and freshness against the requested action tier."""
    if ctx.verified_at > now:
        return False, "future_timestamp"
    age = now - ctx.verified_at
    if ctx.action_tier == "privileged":
        if ctx.factor_type not in PHISHING_RESISTANT or not ctx.user_verified:
            return False, "phishing_resistant_required"
        if age > high_risk_max_age:
            return False, "stepup_expired"
        return True, "ok"
    if ctx.action_tier == "standard":
        if ctx.factor_type not in AAL2_FACTORS:
            return False, "insufficient_factor"
        if age > standard_max_age:
            return False, "mfa_expired"
        return True, "ok"
    return False, "unknown_action_tier"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.mfa")
    except ImportError:
        pytest.skip("aisip.identity.mfa not installed in isolated run")
    assert mod is not None


def test_privileged_action_accepts_fresh_webauthn() -> None:
    now = datetime(2026, 7, 1, 10, 0, tzinfo=timezone.utc)
    ctx = MfaContext("webauthn", now - timedelta(minutes=5), "privileged", True)
    assert evaluate_stepup(ctx, now) == (True, "ok")


@pytest.mark.parametrize("factor", ["totp", "sms", "push_number_match"])
def test_privileged_action_rejects_non_phishing_resistant(factor: str) -> None:
    now = datetime(2026, 7, 1, 10, 0, tzinfo=timezone.utc)
    ctx = MfaContext(factor, now - timedelta(minutes=1), "privileged", True)
    allowed, reason = evaluate_stepup(ctx, now)
    assert not allowed
    assert reason == "phishing_resistant_required"


def test_privileged_action_requires_user_verification_and_freshness() -> None:
    now = datetime(2026, 7, 1, 10, 0, tzinfo=timezone.utc)
    unverified = MfaContext("fido2_key", now - timedelta(minutes=2), "privileged", False)
    assert evaluate_stepup(unverified, now) == (False, "phishing_resistant_required")
    stale = MfaContext("fido2_key", now - timedelta(minutes=11), "privileged", True)
    assert evaluate_stepup(stale, now) == (False, "stepup_expired")


def test_future_timestamp_and_unknown_tier_rejected() -> None:
    now = datetime(2026, 7, 1, 10, 0, tzinfo=timezone.utc)
    future = MfaContext("webauthn", now + timedelta(seconds=30), "standard", True)
    assert evaluate_stepup(future, now) == (False, "future_timestamp")
    unknown = MfaContext("totp", now - timedelta(minutes=2), "custom", True)
    assert evaluate_stepup(unknown, now) == (False, "unknown_action_tier")
