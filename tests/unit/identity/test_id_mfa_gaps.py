"""Unit tests for MFA enrollment coverage and privileged factor gap reporting."""

from __future__ import annotations

from dataclasses import dataclass
import importlib

import pytest

PHISHING_RESISTANT = frozenset({"webauthn", "fido2", "piv"})
WEAK_FACTORS = frozenset({"sms", "voice", "email_otp"})


@dataclass(frozen=True)
class MfaPosture:
    principal_id: str
    is_privileged: bool
    is_human: bool
    factors: frozenset[str]


def evaluate_mfa_gaps(postures: list[MfaPosture]) -> dict[str, object]:
    """Identify human accounts missing MFA or using weak factors for admin access."""
    unenrolled: list[str] = []
    weak_privileged: list[str] = []
    compliant = 0
    humans = [p for p in postures if p.is_human]
    for p in humans:
        if not p.factors:
            unenrolled.append(p.principal_id)
        elif p.is_privileged and not (p.factors & PHISHING_RESISTANT):
            weak_privileged.append(p.principal_id)
        else:
            compliant += 1
    coverage = round(compliant / len(humans), 4) if humans else 1.0
    return {
        "human_count": len(humans),
        "coverage_ratio": coverage,
        "unenrolled": sorted(unenrolled),
        "weak_privileged": sorted(weak_privileged),
    }


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.mfa")
    except ImportError:
        pytest.skip("aisip.identity.mfa not installed in isolated run")
    assert mod is not None


def test_mfa_gap_report_ignores_non_human_service_accounts() -> None:
    postures = [
        MfaPosture("ci-bot", True, False, frozenset()),
        MfaPosture("admin-ok", True, True, frozenset({"webauthn"})),
        MfaPosture("admin-sms", True, True, frozenset({"sms"})),
        MfaPosture("user-none", False, True, frozenset()),
        MfaPosture("user-totp", False, True, frozenset({"totp"})),
    ]
    report = evaluate_mfa_gaps(postures)
    assert report == {
        "human_count": 4,
        "coverage_ratio": 0.5,
        "unenrolled": ["user-none"],
        "weak_privileged": ["admin-sms"],
    }


def test_empty_population_reports_full_coverage() -> None:
    assert evaluate_mfa_gaps([])["coverage_ratio"] == 1.0


def test_mixed_weak_and_fido2_satisfies_privileged_requirement() -> None:
    postures = [MfaPosture("admin-dual", True, True, frozenset({"sms", "fido2"}))]
    assert evaluate_mfa_gaps(postures)["weak_privileged"] == []
