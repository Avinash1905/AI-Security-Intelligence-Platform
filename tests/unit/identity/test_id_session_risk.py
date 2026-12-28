"""Unit tests for session risk scoring and adaptive step-up decisions."""

from __future__ import annotations

from dataclasses import dataclass
import importlib

import pytest


@dataclass(frozen=True)
class SessionSignals:
    new_device: bool = False
    new_asn: bool = False
    impossible_travel: bool = False
    concurrent_active_ips: int = 1
    mfa_verified: bool = True
    tor_exit_node: bool = False


def score_session_risk(sig: SessionSignals) -> tuple[int, str]:
    """Compute bounded session risk score (0..100) and recommended action."""
    score = 0
    if sig.new_device:
        score += 15
    if sig.new_asn:
        score += 15
    if sig.impossible_travel:
        score += 50
    if sig.concurrent_active_ips > 2:
        score += 20
    if not sig.mfa_verified:
        score += 25
    if sig.tor_exit_node:
        score += 35
    score = min(100, score)
    if score >= 75:
        return score, "revoke_and_alert"
    if score >= 40:
        return score, "step_up_mfa"
    return score, "allow"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.sessions")
    except ImportError:
        pytest.skip("aisip.identity.sessions not installed in isolated run")
    assert mod is not None


def test_clean_mfa_session_is_allowed() -> None:
    assert score_session_risk(SessionSignals()) == (0, "allow")


def test_impossible_travel_with_new_device_requires_step_up() -> None:
    score, action = score_session_risk(SessionSignals(new_device=True, impossible_travel=True))
    assert score == 65
    assert action == "step_up_mfa"


def test_multiple_high_risk_signals_clamp_at_100_and_revoke() -> None:
    score, action = score_session_risk(
        SessionSignals(
            new_device=True,
            new_asn=True,
            impossible_travel=True,
            concurrent_active_ips=4,
            mfa_verified=False,
            tor_exit_node=True,
        )
    )
    assert score == 100
    assert action == "revoke_and_alert"


def test_two_concurrent_ips_do_not_penalize() -> None:
    assert score_session_risk(SessionSignals(concurrent_active_ips=2)) == (0, "allow")
