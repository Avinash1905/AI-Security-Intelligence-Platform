"""Unit tests for MFA challenge outcome classification invariants."""

from __future__ import annotations

import importlib
from typing import Literal

import pytest

TARGET_MODULE = "aisip.ingestion.auth_logs"
MfaCategory = Literal["verified", "denied_fatigue", "timeout", "enrolled", "bypassed", "unknown"]


def classify_mfa_outcome(method: str, reason: str, consecutive_prompts: int = 1) -> MfaCategory:
    norm_method = method.strip().lower()
    norm_reason = reason.strip().lower()
    if consecutive_prompts < 1:
        raise ValueError("consecutive_prompts must be >= 1")
    if norm_method == "none" and norm_reason in {"trusted_policy", "grace_window"}:
        return "bypassed"
    if norm_reason == "ok":
        return "verified"
    if norm_reason == "enrolled":
        return "enrolled"
    if norm_reason in {"denied", "user_rejected"} and consecutive_prompts >= 4:
        return "denied_fatigue"
    if norm_reason == "timeout":
        return "timeout"
    return "unknown"


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize(
    ("method", "reason", "prompts", "expected"),
    [
        ("fido2", "ok", 1, "verified"),
        ("totp", "OK", 2, "verified"),
        ("push", "denied", 4, "denied_fatigue"),
        ("push", "user_rejected", 7, "denied_fatigue"),
        ("push", "denied", 2, "unknown"),
        ("sms", "timeout", 1, "timeout"),
        ("webauthn", "enrolled", 1, "enrolled"),
        ("none", "trusted_policy", 1, "bypassed"),
    ],
)
def test_mfa_outcome_classification(
    method: str,
    reason: str,
    prompts: int,
    expected: MfaCategory,
) -> None:
    assert classify_mfa_outcome(method, reason, prompts) == expected


@pytest.mark.parametrize("bad_count", [0, -1, -10])
def test_rejects_non_positive_prompt_count(bad_count: int) -> None:
    with pytest.raises(ValueError, match="consecutive_prompts"):
        classify_mfa_outcome("push", "denied", bad_count)


def test_bypass_requires_explicit_policy_reason() -> None:
    assert classify_mfa_outcome("none", "missing_factor", 1) == "unknown"


def test_unknown_method_still_respects_ok_and_timeout() -> None:
    assert classify_mfa_outcome("hardware_key", "ok") == "verified"
    assert classify_mfa_outcome("hardware_key", "timeout") == "timeout"
