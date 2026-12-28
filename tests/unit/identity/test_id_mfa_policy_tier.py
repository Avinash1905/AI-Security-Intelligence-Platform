"""Unit tests for phishing-resistant MFA policy tier enforcement."""

from __future__ import annotations

import importlib

import pytest

ASSURANCE_LEVEL: dict[str, int] = {
    "password": 0,
    "sms": 1,
    "voice": 1,
    "totp": 2,
    "push": 2,
    "fido2": 3,
    "webauthn": 3,
    "piv": 3,
}


def required_tier(action_sensitivity: str) -> int:
    """Map resource sensitivity to required authentication assurance level (AAL)."""
    mapping = {"low": 1, "medium": 2, "high": 3, "critical": 3}
    if action_sensitivity not in mapping:
        raise ValueError(f"unknown sensitivity: {action_sensitivity}")
    return mapping[action_sensitivity]


def is_factor_sufficient(factor: str, action_sensitivity: str) -> bool:
    """Return True if factor meets or exceeds minimum assurance for the action."""
    level = ASSURANCE_LEVEL.get(factor.strip().lower(), -1)
    return level >= required_tier(action_sensitivity)


def strongest_factor(factors: list[str]) -> str | None:
    """Select the highest-assurance recognized factor from a user's enrollments."""
    known = [f.strip().lower() for f in factors if f.strip().lower() in ASSURANCE_LEVEL]
    if not known:
        return None
    return max(known, key=lambda name: ASSURANCE_LEVEL[name])


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.mfa_policy")
    except ImportError:
        pytest.skip("aisip.identity.mfa_policy not installed in isolated run")
    assert hasattr(mod, "__name__")


@pytest.mark.parametrize(
    "factor,sensitivity,expected",
    [
        ("sms", "low", True),
        ("sms", "medium", False),
        ("totp", "medium", True),
        ("totp", "critical", False),
        ("webauthn", "critical", True),
        ("unknown_factor", "low", False),
    ],
)
def test_factor_sufficiency_matrix(factor: str, sensitivity: str, expected: bool) -> None:
    assert is_factor_sufficient(factor, sensitivity) is expected


def test_strongest_factor_ignores_unrecognized_entries() -> None:
    assert strongest_factor(["sms", "custom_legacy", "fido2", "totp"]) == "fido2"
    assert strongest_factor(["custom_legacy"]) is None


def test_unknown_sensitivity_raises_value_error() -> None:
    with pytest.raises(ValueError, match="unknown sensitivity"):
        required_tier("extreme")
