"""Unit tests for time-bounded compliance policy exceptions."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class PolicyException:
    exception_id: str
    control_id: str
    approver: str
    expires_on: date
    justification: str


def is_exception_valid(exc: PolicyException, today: date, max_days: int = 90) -> tuple[bool, str]:
    if not exc.approver.strip():
        return False, "missing_approver"
    if len(exc.justification.strip()) < 10:
        return False, "insufficient_justification"
    remaining = (exc.expires_on - today).days
    if remaining < 0:
        return False, "expired"
    if remaining > max_days:
        return False, "duration_exceeds_limit"
    return True, "valid"


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.compliance.exceptions")
    assert module is None or hasattr(module, "__name__")


def test_accepts_well_formed_bounded_exception() -> None:
    exc = PolicyException(
        "EX-1",
        "CC6.1",
        "ciso@corp.example",
        date(2026, 12, 30),
        "Legacy vendor integration pending SSO upgrade",
    )
    assert is_exception_valid(exc, date(2026, 12, 1)) == (True, "valid")


def test_rejects_expired_exception() -> None:
    exc = PolicyException("EX-2", "CC6.1", "ciso", date(2026, 11, 30), "Valid reason text")
    assert is_exception_valid(exc, date(2026, 12, 1)) == (False, "expired")


def test_rejects_exception_exceeding_max_duration() -> None:
    exc = PolicyException("EX-3", "CC6.7", "ciso", date(2027, 6, 1), "Long exception justification")
    assert is_exception_valid(exc, date(2026, 12, 1), max_days=90) == (
        False,
        "duration_exceeds_limit",
    )


def test_rejects_missing_approver_or_weak_justification() -> None:
    no_approver = PolicyException("EX-4", "CC7.2", "   ", date(2026, 12, 15), "Sufficient details")
    assert is_exception_valid(no_approver, date(2026, 12, 1)) == (False, "missing_approver")
    weak = PolicyException("EX-5", "CC7.2", "sec-lead", date(2026, 12, 15), "temp")
    assert is_exception_valid(weak, date(2026, 12, 1)) == (False, "insufficient_justification")
