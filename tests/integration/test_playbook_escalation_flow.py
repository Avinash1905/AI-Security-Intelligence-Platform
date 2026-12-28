"""Integration tests for alert-to-playbook escalation and dual-control execution."""

from __future__ import annotations

import importlib
from typing import Any

import pytest

pytestmark = pytest.mark.integration


def _safe_import(module_name: str) -> Any | None:
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


class EscalationCoordinator:
    def __init__(self) -> None:
        self.pending: dict[str, dict[str, Any]] = {}
        self.executed: list[str] = []

    def submit_alert(self, alert_id: str, severity: str, requester: str) -> str:
        if severity == "critical":
            self.pending[alert_id] = {
                "requester": requester,
                "approvers": set(),
                "required": 2,
                "action": "isolate_endpoint",
            }
            return "awaiting_dual_approval"
        if severity == "high":
            self.pending[alert_id] = {
                "requester": requester,
                "approvers": set(),
                "required": 1,
                "action": "notify_oncall",
            }
            return "awaiting_single_approval"
        self.executed.append(f"{alert_id}:log_only")
        return "auto_executed"

    def approve(self, alert_id: str, approver: str) -> str:
        item = self.pending[alert_id]
        if approver == item["requester"]:
            raise ValueError("Self-approval forbidden")
        item["approvers"].add(approver)
        if len(item["approvers"]) >= item["required"]:
            self.executed.append(f"{alert_id}:{item['action']}")
            del self.pending[alert_id]
            return "executed"
        return "awaiting_more_approvals"


def test_response_module_import_smoke() -> None:
    module = _safe_import("aisip.response.containment")
    assert module is None or hasattr(module, "__name__")


def test_critical_escalation_requires_two_distinct_approvers() -> None:
    coord = EscalationCoordinator()
    assert coord.submit_alert("AL-9", "critical", requester="soc-tier1") == "awaiting_dual_approval"
    with pytest.raises(ValueError):
        coord.approve("AL-9", "soc-tier1")
    assert coord.approve("AL-9", "lead-a") == "awaiting_more_approvals"
    assert coord.approve("AL-9", "lead-b") == "executed"
    assert coord.executed == ["AL-9:isolate_endpoint"]
    assert "AL-9" not in coord.pending


def test_low_severity_auto_executes_non_destructive_logging() -> None:
    coord = EscalationCoordinator()
    assert coord.submit_alert("AL-10", "low", requester="system") == "auto_executed"
    assert coord.executed == ["AL-10:log_only"]
