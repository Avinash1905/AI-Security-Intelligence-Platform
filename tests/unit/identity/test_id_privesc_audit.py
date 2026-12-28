"""Unit tests for privilege escalation event auditing and self-approval checks."""

from __future__ import annotations

from dataclasses import dataclass
import importlib

import pytest

SENSITIVE_ROLES = frozenset({"org_admin", "iam_admin", "security_admin", "billing_owner"})


@dataclass(frozen=True)
class RoleGrantEvent:
    actor_id: str
    target_id: str
    role: str
    ticket_id: str | None = None
    approver_id: str | None = None


def audit_role_grant(event: RoleGrantEvent) -> list[str]:
    """Return defensive audit findings for a privilege grant event."""
    findings: list[str] = []
    if event.actor_id == event.target_id and event.role in SENSITIVE_ROLES:
        findings.append("self_privilege_escalation")
    if event.role in SENSITIVE_ROLES and not event.ticket_id:
        findings.append("missing_change_ticket")
    if event.role in SENSITIVE_ROLES and event.approver_id in (None, event.actor_id, event.target_id):
        findings.append("missing_independent_approval")
    return findings


def is_escalation_critical(findings: list[str]) -> bool:
    """Any self-escalation or unapproved sensitive grant is treated as critical."""
    critical = {"self_privilege_escalation", "missing_independent_approval"}
    return any(f in critical for f in findings)


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.privesc")
    except ImportError:
        pytest.skip("aisip.identity.privesc not installed in isolated run")
    assert mod is not None


def test_approved_sensitive_grant_produces_no_findings() -> None:
    ev = RoleGrantEvent(
        actor_id="iam-bot",
        target_id="alice",
        role="security_admin",
        ticket_id="SEC-1042",
        approver_id="bob",
    )
    findings = audit_role_grant(ev)
    assert findings == []
    assert is_escalation_critical(findings) is False


def test_self_grant_of_admin_role_flags_all_controls() -> None:
    ev = RoleGrantEvent(actor_id="eve", target_id="eve", role="org_admin")
    findings = audit_role_grant(ev)
    assert set(findings) == {
        "self_privilege_escalation",
        "missing_change_ticket",
        "missing_independent_approval",
    }
    assert is_escalation_critical(findings) is True


def test_non_sensitive_role_grant_is_low_friction() -> None:
    ev = RoleGrantEvent(actor_id="alice", target_id="alice", role="viewer")
    assert audit_role_grant(ev) == []


def test_target_cannot_approve_own_sensitive_grant() -> None:
    ev = RoleGrantEvent(
        actor_id="ops-1",
        target_id="bob",
        role="iam_admin",
        ticket_id="CHG-77",
        approver_id="bob",
    )
    findings = audit_role_grant(ev)
    assert findings == ["missing_independent_approval"]
    assert is_escalation_critical(findings) is True
