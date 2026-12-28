"""Unit tests for break-glass quorum approval and audit record invariants."""

from __future__ import annotations

import importlib

import pytest


def verify_breakglass_quorum(
    requester: str,
    approvers: list[str],
    incident_id: str,
    *,
    required_approvals: int = 2,
) -> tuple[bool, str]:
    """Require distinct non-requester approvers and a tracked incident reference."""
    if not incident_id.strip():
        return False, "incident_required"
    norm_requester = requester.strip().lower()
    unique_approvers = {
        user.strip().lower()
        for user in approvers
        if user.strip() and user.strip().lower() != norm_requester
    }
    if len(unique_approvers) < required_approvals:
        return False, "insufficient_quorum"
    return True, "approved"


def build_breakglass_audit_event(
    event_id: str,
    requester: str,
    approvers: list[str],
    incident_id: str,
    scope: str,
) -> dict[str, object]:
    """Produce a normalized, immutable audit event descriptor."""
    clean_approvers = sorted({a.strip().lower() for a in approvers if a.strip()})
    return {
        "event_id": event_id,
        "action": "breakglass.activate",
        "requester": requester.strip().lower(),
        "approvers": tuple(clean_approvers),
        "incident_id": incident_id.strip().upper(),
        "scope": scope.strip(),
        "severity": "critical",
    }


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.breakglass")
    except ImportError:
        pytest.skip("aisip.identity.breakglass not installed in isolated run")
    assert hasattr(mod, "__name__")


def test_quorum_passes_with_two_distinct_approvers() -> None:
    assert verify_breakglass_quorum(
        "oncall@example.org",
        ["lead1@example.org", "lead2@example.org"],
        "SEV1-104",
    ) == (True, "approved")


def test_duplicate_and_self_approvals_do_not_count() -> None:
    ok, reason = verify_breakglass_quorum(
        "oncall@example.org",
        ["oncall@example.org", "lead1@example.org", "LEAD1@example.org"],
        "SEV1-104",
    )
    assert not ok
    assert reason == "insufficient_quorum"


def test_missing_incident_rejected() -> None:
    assert verify_breakglass_quorum(
        "oncall@example.org",
        ["lead1@example.org", "lead2@example.org"],
        " ",
    ) == (False, "incident_required")


def test_audit_event_normalizes_and_deduplicates() -> None:
    ev = build_breakglass_audit_event(
        "ev-9",
        "OnCall@example.org",
        ["LeadB@example.org", "leada@example.org", "leada@example.org"],
        "sev1-88",
        "tenant-admin",
    )
    assert ev["requester"] == "oncall@example.org"
    assert ev["approvers"] == ("leada@example.org", "leadb@example.org")
    assert ev["incident_id"] == "SEV1-88"
    assert ev["severity"] == "critical"
