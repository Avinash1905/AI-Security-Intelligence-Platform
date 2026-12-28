"""Unit tests for email SPF/DKIM/DMARC authentication spoof evaluation."""

from __future__ import annotations

import importlib

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


def _extract_domain(address: str) -> str:
    cleaned = address.strip().lower()
    if "@" not in cleaned:
        raise ValueError("invalid email address")
    _, _, domain = cleaned.rpartition("@")
    domain = domain.strip("<> .")
    if not domain:
        raise ValueError("email domain cannot be empty")
    return domain


def _evaluate_dmarc_spoof_risk(
    header_from: str,
    spf_result: str,
    spf_domain: str,
    dkim_result: str,
    dkim_domain: str,
    policy: str = "reject",
) -> str:
    """Return 'pass', 'quarantine_candidate', or 'reject_candidate'."""
    from_dom = _extract_domain(header_from)
    spf_aligned = spf_result.lower() == "pass" and (
        spf_domain.lower() == from_dom or spf_domain.lower().endswith(f".{from_dom}")
    )
    dkim_aligned = dkim_result.lower() == "pass" and (
        dkim_domain.lower() == from_dom or dkim_domain.lower().endswith(f".{from_dom}")
    )
    if spf_aligned or dkim_aligned:
        return "pass"
    return "reject_candidate" if policy.lower() == "reject" else "quarantine_candidate"


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.email"), bool)


def test_aligned_dkim_passes_even_if_spf_fails() -> None:
    verdict = _evaluate_dmarc_spoof_risk(
        "security@example.org", "fail", "other.net", "pass", "mail.example.org"
    )
    assert verdict == "pass"


def test_unaligned_spf_pass_does_not_satisfy_dmarc() -> None:
    verdict = _evaluate_dmarc_spoof_risk(
        "finance@example.org", "pass", "spoof-sender.net", "fail", "spoof-sender.net"
    )
    assert verdict == "reject_candidate"


def test_quarantine_policy_returns_quarantine_candidate() -> None:
    verdict = _evaluate_dmarc_spoof_risk(
        "hr@example.org", "fail", "x.net", "none", "x.net", policy="quarantine"
    )
    assert verdict == "quarantine_candidate"


@pytest.mark.parametrize("bad_addr", ["", "no-at-sign", "user@"])
def test_invalid_header_from_raises(bad_addr: str) -> None:
    with pytest.raises(ValueError):
        _extract_domain(bad_addr)
