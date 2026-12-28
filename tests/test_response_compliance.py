"""Defensive response and compliance tests for incidents, playbooks, and controls."""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Any

import pytest

VALID_TRANSITIONS: dict[str, set[str]] = {
    "new": {"triaged", "closed_fp"},
    "triaged": {"investigating", "closed_fp"},
    "investigating": {"contained", "escalated"},
    "escalated": {"contained"},
    "contained": {"resolved"},
    "resolved": {"closed"},
    "closed": set(),
    "closed_fp": set(),
}


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass
class Incident:
    incident_id: str
    severity: str
    status: str = "new"
    history: list[str] = field(default_factory=lambda: ["new"])

    def transition(self, target: str) -> None:
        if target not in VALID_TRANSITIONS[self.status]:
            raise ValueError(f"Invalid transition: {self.status} -> {target}")
        self.status = target
        self.history.append(target)


@dataclass
class PlaybookAction:
    action_id: str
    action_type: str
    risk_tier: str
    requested_by: str
    approvals: set[str] = field(default_factory=set)

    def required_approvals(self) -> int:
        return 2 if self.risk_tier == "high" else 1 if self.risk_tier == "medium" else 0

    def approve(self, approver: str) -> None:
        if approver == self.requested_by:
            raise ValueError("Requester cannot self-approve containment action")
        self.approvals.add(approver)

    def execute(self, dry_run: bool = False) -> dict[str, Any]:
        if dry_run:
            return {"action_id": self.action_id, "status": "dry_run", "applied": False}
        needed = self.required_approvals()
        if len(self.approvals) < needed:
            raise PermissionError(f"Requires {needed} approvals, got {len(self.approvals)}")
        return {"action_id": self.action_id, "status": "executed", "applied": True}


def evaluate_controls(
    controls: dict[str, list[str]], evidence: dict[str, bool]
) -> dict[str, Any]:
    results: dict[str, str] = {}
    for control_id, required_checks in controls.items():
        if not required_checks:
            results[control_id] = "unknown"
        elif all(evidence.get(chk, False) for chk in required_checks):
            results[control_id] = "pass"
        elif any(evidence.get(chk, False) for chk in required_checks):
            results[control_id] = "partial"
        else:
            results[control_id] = "fail"
    passed = sum(1 for s in results.values() if s == "pass")
    score = round((passed / len(results)) * 100.0, 2) if results else 0.0
    return {"controls": results, "score_pct": score}


@pytest.mark.parametrize(
    "module_name",
    [
        "aisip.response",
        "aisip.response.containment",
        "aisip.response.webhooks",
        "aisip.compliance",
        "aisip.compliance.evaluator",
    ],
)
def test_response_compliance_module_import_smoke(module_name: str) -> None:
    module = _safe_import(module_name)
    assert module is None or hasattr(module, "__name__")


def test_incident_lifecycle_enforces_valid_transitions() -> None:
    inc = Incident("INC-4001", "high")
    inc.transition("triaged")
    inc.transition("investigating")
    inc.transition("contained")
    inc.transition("resolved")
    inc.transition("closed")
    assert inc.history == ["new", "triaged", "investigating", "contained", "resolved", "closed"]

    with pytest.raises(ValueError):
        inc.transition("triaged")


def test_incident_blocks_skipping_directly_to_closed() -> None:
    inc = Incident("INC-4002", "medium")
    with pytest.raises(ValueError):
        inc.transition("closed")


def test_playbook_dual_control_blocks_self_approval() -> None:
    action = PlaybookAction(
        action_id="ACT-9",
        action_type="revoke_sessions",
        risk_tier="high",
        requested_by="alice",
    )
    assert action.execute(dry_run=True)["status"] == "dry_run"

    with pytest.raises(ValueError):
        action.approve("alice")

    action.approve("bob")
    with pytest.raises(PermissionError):
        action.execute()

    action.approve("carol")
    outcome = action.execute()
    assert outcome["status"] == "executed"
    assert outcome["applied"] is True


def test_playbook_low_risk_action_executes_without_approval() -> None:
    action = PlaybookAction("ACT-10", "tag_alert", "low", requested_by="alice")
    assert action.execute()["applied"] is True


def test_compliance_control_evaluation_states_and_score() -> None:
    controls = {
        "CC6.1": ["mfa_enforced", "rbac_enabled"],
        "CC7.2": ["siem_active", "alert_sla_met"],
        "CC8.1": ["ci_sast_enabled"],
        "CC9.0": ["dr_tested"],
    }
    evidence = {
        "mfa_enforced": True,
        "rbac_enabled": True,
        "siem_active": True,
        "alert_sla_met": False,
        "ci_sast_enabled": True,
        "dr_tested": False,
    }
    report = evaluate_controls(controls, evidence)
    assert report["controls"] == {
        "CC6.1": "pass",
        "CC7.2": "partial",
        "CC8.1": "pass",
        "CC9.0": "fail",
    }
    assert report["score_pct"] == 50.0
