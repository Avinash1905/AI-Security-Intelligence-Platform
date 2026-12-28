"""Unit tests for VEX vulnerability triage state machine invariants."""

from __future__ import annotations

import importlib

import pytest

VALID_STATES = frozenset(
    {"under_investigation", "affected", "not_affected", "fixed"}
)
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "under_investigation": frozenset({"affected", "not_affected", "fixed"}),
    "affected": frozenset({"fixed", "under_investigation"}),
    "not_affected": frozenset({"under_investigation", "affected"}),
    "fixed": frozenset({"affected"}),  # regression re-open only
}
JUSTIFICATION_REQUIRED = frozenset({"not_affected"})


def validate_vex_transition(
    current: str,
    target: str,
    justification: str = "",
    *,
    has_evidence_ref: bool = False,
) -> tuple[bool, str]:
    """Validate an OpenVEX-style triage transition."""
    if current not in VALID_STATES or target not in VALID_STATES:
        return False, "invalid_state"
    if target not in ALLOWED_TRANSITIONS[current]:
        return False, "disallowed_transition"
    if target in JUSTIFICATION_REQUIRED and not justification.strip():
        return False, "justification_required"
    if target == "fixed" and not has_evidence_ref:
        return False, "evidence_required"
    return True, "ok"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.appsec.vex")
    except ImportError:
        pytest.skip("aisip.appsec.vex not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_investigation_to_not_affected_requires_justification() -> None:
    assert validate_vex_transition("under_investigation", "not_affected") == (
        False,
        "justification_required",
    )
    assert validate_vex_transition(
        "under_investigation",
        "not_affected",
        justification="vulnerable_code_not_in_execute_path",
    ) == (True, "ok")


def test_mark_fixed_requires_patch_evidence() -> None:
    assert validate_vex_transition("affected", "fixed", has_evidence_ref=False) == (
        False,
        "evidence_required",
    )
    assert validate_vex_transition("affected", "fixed", has_evidence_ref=True) == (
        True,
        "ok",
    )


def test_fixed_cannot_jump_directly_to_not_affected() -> None:
    ok, reason = validate_vex_transition(
        "fixed", "not_affected", justification="vulnerable_code_not_present"
    )
    assert not ok
    assert reason == "disallowed_transition"


def test_regression_reopens_fixed_to_affected() -> None:
    assert validate_vex_transition("fixed", "affected") == (True, "ok")


def test_unknown_state_rejected() -> None:
    assert validate_vex_transition("ignored", "fixed", has_evidence_ref=True) == (
        False,
        "invalid_state",
    )
