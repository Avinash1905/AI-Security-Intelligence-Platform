"""Defensive containment action planner with approval workflow."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from aisip.response.base import IncidentRecord, SeverityLevel, utc_now_iso


class ActionRisk(str, Enum):
    """Operational disruption risk tier for a containment action."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ApprovalStatus(str, Enum):
    """Approval lifecycle status for planned containment actions."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


_REQUIRED_APPROVALS: dict[ActionRisk, int] = {
    ActionRisk.LOW: 0,
    ActionRisk.MEDIUM: 1,
    ActionRisk.HIGH: 2,
    ActionRisk.CRITICAL: 2,
}

_SUPPORTED_ACTIONS: dict[str, tuple[ActionRisk, str, str]] = {
    "quarantine_artifact": (
        ActionRisk.LOW,
        "Verify artifact hash is absent from active execution paths",
        "restore_artifact",
    ),
    "revoke_session": (
        ActionRisk.LOW,
        "Confirm active token introspection returns inactive",
        "none_reauth_required",
    ),
    "block_egress_ip": (
        ActionRisk.MEDIUM,
        "Confirm outbound flow telemetry shows zero allowed packets",
        "unblock_egress_ip",
    ),
    "disable_service_account": (
        ActionRisk.HIGH,
        "Verify account cannot obtain new access tokens",
        "enable_service_account",
    ),
    "isolate_host": (
        ActionRisk.HIGH,
        "Confirm host reaches only SOC management VLAN",
        "restore_host_network",
    ),
    "rotate_cluster_secrets": (
        ActionRisk.CRITICAL,
        "Confirm all workloads loaded new secret version cleanly",
        "rollback_secret_version",
    ),
}


@dataclass(frozen=True)
class ApprovalRecord:
    """Single approver decision for a containment action."""

    approver: str
    decision: ApprovalStatus
    comment: str = ""
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass
class ContainmentAction:
    """Declarative containment action specification awaiting execution."""

    action_type: str
    target: str
    risk: ActionRisk
    rationale: str
    verification_check: str
    rollback_action: str
    required_approvals: int
    parameters: dict[str, Any] = field(default_factory=dict)
    action_id: str = field(default_factory=lambda: f"cnt-{uuid4().hex[:10]}")
    approvals: list[ApprovalRecord] = field(default_factory=list)
    status: ApprovalStatus = ApprovalStatus.PENDING
    expires_at: str = field(
        default_factory=lambda: (datetime.now(timezone.utc) + timedelta(hours=4)).isoformat()
    )

    def __post_init__(self) -> None:
        if self.required_approvals == 0:
            self.status = ApprovalStatus.APPROVED

    def is_expired(self, now: datetime | None = None) -> bool:
        ref = now or datetime.now(timezone.utc)
        expiry = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return ref >= expiry

    def distinct_approvers(self) -> set[str]:
        return {
            rec.approver.lower()
            for rec in self.approvals
            if rec.decision == ApprovalStatus.APPROVED
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "action_type": self.action_type,
            "target": self.target,
            "risk": self.risk.value,
            "rationale": self.rationale,
            "verification_check": self.verification_check,
            "rollback_action": self.rollback_action,
            "required_approvals": self.required_approvals,
            "status": self.status.value,
            "expires_at": self.expires_at,
            "parameters": dict(self.parameters),
            "approvals": [
                {
                    "approver": rec.approver,
                    "decision": rec.decision.value,
                    "comment": rec.comment,
                    "timestamp": rec.timestamp,
                }
                for rec in self.approvals
            ],
        }


@dataclass
class ContainmentPlan:
    """Collection of ordered containment actions scoped to one incident."""

    plan_id: str
    incident_id: str
    created_by: str
    actions: list[ContainmentAction] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)

    def ready_actions(self, now: datetime | None = None) -> list[ContainmentAction]:
        """Return approved, non-expired actions ready for execution."""
        ready: list[ContainmentAction] = []
        for action in self.actions:
            if action.is_expired(now):
                action.status = ApprovalStatus.EXPIRED
                continue
            if action.status == ApprovalStatus.APPROVED:
                ready.append(action)
        return ready

    def pending_actions(self) -> list[ContainmentAction]:
        return [action for action in self.actions if action.status == ApprovalStatus.PENDING]

    def preview(self) -> list[str]:
        """Render a human-readable dry-run summary of planned actions."""
        lines = [f"Containment Plan {self.plan_id} (incident={self.incident_id})"]
        for idx, action in enumerate(self.actions, start=1):
            lines.append(
                f"  {idx}. [{action.risk.value.upper()}] {action.action_type} -> {action.target} "
                f"(status={action.status.value}, approvals={len(action.distinct_approvers())}/{action.required_approvals})"
            )
        return lines


class ContainmentPlanner:
    """Generates defensive containment plans and enforces dual-control approvals."""

    def __init__(self, default_ttl_minutes: int = 240) -> None:
        self.default_ttl_minutes = max(5, default_ttl_minutes)
        self._plans: dict[str, ContainmentPlan] = {}

    def build_action(
        self,
        action_type: str,
        target: str,
        rationale: str,
        *,
        parameters: dict[str, Any] | None = None,
        risk_override: ActionRisk | None = None,
    ) -> ContainmentAction:
        """Create a declarative containment action with risk and rollback metadata."""
        if action_type not in _SUPPORTED_ACTIONS:
            raise ValueError(f"Unsupported defensive containment action: {action_type}")
        default_risk, verification, rollback = _SUPPORTED_ACTIONS[action_type]
        risk = risk_override or default_risk
        expires_at = (
            datetime.now(timezone.utc) + timedelta(minutes=self.default_ttl_minutes)
        ).isoformat()
        return ContainmentAction(
            action_type=action_type,
            target=target,
            risk=risk,
            rationale=rationale,
            verification_check=verification,
            rollback_action=rollback,
            required_approvals=_REQUIRED_APPROVALS[risk],
            parameters=dict(parameters or {}),
            expires_at=expires_at,
        )

    def recommend_plan(self, incident: IncidentRecord, created_by: str) -> ContainmentPlan:
        """Generate a baseline defensive containment plan tailored to incident tags."""
        actions: list[ContainmentAction] = []
        primary_asset = incident.assets[0] if incident.assets else "unknown-asset"
        if "credentials" in incident.tags or "iam" in incident.tags:
            actions.append(
                self.build_action(
                    "revoke_session",
                    primary_asset,
                    "Invalidate potentially compromised session tokens",
                )
            )
        if "c2" in incident.tags or "exfiltration" in incident.tags:
            egress_ip = str(incident.metadata.get("egress_ip", "0.0.0.0"))
            actions.append(
                self.build_action(
                    "block_egress_ip",
                    egress_ip,
                    "Interrupt suspected unauthorized outbound communication",
                )
            )
        if "malware" in incident.tags:
            actions.append(
                self.build_action(
                    "quarantine_artifact",
                    str(incident.metadata.get("artifact_hash", primary_asset)),
                    "Prevent further execution of flagged binary artifact",
                )
            )
        if incident.severity >= SeverityLevel.HIGH and incident.assets:
            actions.append(
                self.build_action(
                    "isolate_host",
                    primary_asset,
                    "Limit lateral movement blast radius on high-severity incident",
                )
            )
        if not actions:
            actions.append(
                self.build_action(
                    "revoke_session",
                    primary_asset,
                    "Default precautionary session revocation pending triage",
                )
            )

        plan = ContainmentPlan(
            plan_id=f"pln-{uuid4().hex[:10]}",
            incident_id=incident.incident_id,
            created_by=created_by,
            actions=actions,
        )
        self._plans[plan.plan_id] = plan
        return plan

    def record_decision(
        self,
        plan_id: str,
        action_id: str,
        approver: str,
        *,
        approve: bool,
        comment: str = "",
        now: datetime | None = None,
    ) -> ContainmentAction:
        """Record an approver decision enforcing uniqueness and expiration checks."""
        plan = self._plans.get(plan_id)
        if plan is None:
            raise KeyError(f"Containment plan not found: {plan_id}")
        action = next((item for item in plan.actions if item.action_id == action_id), None)
        if action is None:
            raise KeyError(f"Containment action not found: {action_id}")
        if action.is_expired(now):
            action.status = ApprovalStatus.EXPIRED
            return action
        if action.status == ApprovalStatus.REJECTED:
            return action

        normalized = approver.strip()
        if not normalized:
            raise ValueError("Approver identity must not be empty")
        if normalized.lower() == plan.created_by.lower() and action.required_approvals >= 2:
            raise ValueError("Dual-control policy prevents plan creator from self-approving")

        if any(rec.approver.lower() == normalized.lower() for rec in action.approvals):
            raise ValueError(f"Approver '{normalized}' has already submitted a decision")

        decision = ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED
        action.approvals.append(
            ApprovalRecord(approver=normalized, decision=decision, comment=comment)
        )
        if not approve:
            action.status = ApprovalStatus.REJECTED
        elif len(action.distinct_approvers()) >= action.required_approvals:
            action.status = ApprovalStatus.APPROVED
        return action

    def get_plan(self, plan_id: str) -> ContainmentPlan | None:
        return self._plans.get(plan_id)
