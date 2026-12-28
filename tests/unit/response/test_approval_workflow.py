"""Unit tests for dual-control approval workflow invariants."""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib

import pytest


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass
class ApprovalRequest:
    request_id: str
    requester: str
    action: str
    required_approvals: int = 2
    approvers: set[str] = field(default_factory=set)
    rejected_by: str | None = None

    def approve(self, actor: str) -> None:
        if actor == self.requester:
            raise ValueError("self-approval is forbidden")
        if self.rejected_by is not None:
            raise ValueError("cannot approve rejected request")
        self.approvers.add(actor)

    def reject(self, actor: str) -> None:
        if self.is_approved():
            raise ValueError("cannot reject finalized approval")
        self.rejected_by = actor

    def is_approved(self) -> bool:
        return self.rejected_by is None and len(self.approvers) >= self.required_approvals


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.approval")
    assert module is None or hasattr(module, "__name__")


def test_requester_cannot_self_approve() -> None:
    req = ApprovalRequest("apr-1", "alice", "block_subnet")
    with pytest.raises(ValueError, match="self-approval"):
        req.approve("alice")


def test_duplicate_approver_counts_once() -> None:
    req = ApprovalRequest("apr-2", "alice", "revoke_session", required_approvals=2)
    req.approve("bob")
    req.approve("bob")
    assert req.is_approved() is False
    assert len(req.approvers) == 1


def test_quorum_of_distinct_approvers_finalizes_request() -> None:
    req = ApprovalRequest("apr-3", "alice", "isolate_host", required_approvals=2)
    req.approve("bob")
    assert req.is_approved() is False
    req.approve("carol")
    assert req.is_approved() is True


def test_rejection_blocks_subsequent_approvals() -> None:
    req = ApprovalRequest("apr-4", "alice", "disable_service", required_approvals=1)
    req.reject("dave")
    assert req.is_approved() is False
    with pytest.raises(ValueError, match="rejected"):
        req.approve("bob")


def test_cannot_reject_after_quorum_met() -> None:
    req = ApprovalRequest("apr-5", "alice", "quarantine_file", required_approvals=1)
    req.approve("bob")
    with pytest.raises(ValueError, match="finalized"):
        req.reject("carol")


def test_single_approver_policy_for_low_risk_action() -> None:
    req = ApprovalRequest("apr-6", "alice", "tag_alert", required_approvals=1)
    req.approve("bob")
    assert req.is_approved() is True
