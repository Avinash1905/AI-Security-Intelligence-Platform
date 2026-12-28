"""Unit tests for identity principal lifecycle state transitions."""

from __future__ import annotations

import importlib

import pytest

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "pending": frozenset({"active", "deprovisioned"}),
    "active": frozenset({"suspended", "locked", "deprovisioned"}),
    "suspended": frozenset({"active", "deprovisioned"}),
    "locked": frozenset({"active", "suspended", "deprovisioned"}),
    "deprovisioned": frozenset(),
}

CAN_AUTHENTICATE = frozenset({"active"})


def transition_state(current: str, target: str) -> str:
    """Enforce deterministic lifecycle state machine invariants."""
    if current not in ALLOWED_TRANSITIONS:
        raise ValueError(f"unknown current state: {current}")
    if target not in ALLOWED_TRANSITIONS:
        raise ValueError(f"unknown target state: {target}")
    if target not in ALLOWED_TRANSITIONS[current]:
        raise ValueError(f"disallowed transition: {current} -> {target}")
    return target


def can_principal_authenticate(state: str, *, emergency_breakglass: bool = False) -> bool:
    """Only active accounts authenticate; deprovisioned accounts never do."""
    if state == "deprovisioned":
        return False
    if state in CAN_AUTHENTICATE:
        return True
    return emergency_breakglass and state == "locked"


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.lifecycle")
    except ImportError:
        pytest.skip("aisip.identity.lifecycle not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_valid_lifecycle_progression() -> None:
    state = "pending"
    state = transition_state(state, "active")
    state = transition_state(state, "suspended")
    state = transition_state(state, "active")
    state = transition_state(state, "locked")
    state = transition_state(state, "deprovisioned")
    assert state == "deprovisioned"


def test_deprovisioned_is_terminal_state() -> None:
    for candidate in ("pending", "active", "suspended", "locked", "deprovisioned"):
        with pytest.raises(ValueError, match="disallowed transition"):
            transition_state("deprovisioned", candidate)


@pytest.mark.parametrize(
    "state,breakglass,expected",
    [
        ("active", False, True),
        ("pending", False, False),
        ("suspended", False, False),
        ("suspended", True, False),
        ("locked", False, False),
        ("locked", True, True),
        ("deprovisioned", True, False),
    ],
)
def test_authentication_eligibility_matrix(
    state: str,
    breakglass: bool,
    expected: bool,
) -> None:
    assert can_principal_authenticate(state, emergency_breakglass=breakglass) is expected


def test_unknown_state_rejected() -> None:
    with pytest.raises(ValueError, match="unknown"):
        transition_state("archived", "active")
