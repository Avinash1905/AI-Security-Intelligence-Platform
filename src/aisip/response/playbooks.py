"""Automated defensive playbook registry and execution engine."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from aisip.response.base import (
    IncidentRecord,
    ResponseAction,
    ResponseHandler,
    ResponseResult,
    SeverityLevel,
    utc_now_iso,
)

ConditionFn = Callable[[IncidentRecord, dict[str, Any]], bool]


@dataclass(frozen=True)
class PlaybookStep:
    """Single declarative defensive step within a playbook."""

    step_id: str
    name: str
    action_type: str
    target_template: str = "incident"
    parameters: dict[str, Any] = field(default_factory=dict)
    condition: ConditionFn | None = None
    max_retries: int = 0
    stop_on_failure: bool = True
    rollback_action_type: str | None = None


@dataclass(frozen=True)
class Playbook:
    """Ordered defensive remediation workflow bound to incident triggers."""

    playbook_id: str
    name: str
    description: str
    steps: tuple[PlaybookStep, ...]
    min_severity: SeverityLevel = SeverityLevel.LOW
    required_tags: frozenset[str] = field(default_factory=frozenset)
    version: str = "1.0.0"

    def matches(self, incident: IncidentRecord) -> bool:
        """Return True if this playbook applies to the provided incident."""
        if incident.severity < self.min_severity:
            return False
        if self.required_tags and not self.required_tags.issubset(incident.tags):
            return False
        return True


@dataclass(frozen=True)
class StepExecution:
    """Audit entry for a single executed, skipped, or rolled-back step."""

    step_id: str
    action_type: str
    status: str  # succeeded | skipped | failed | dry_run | rolled_back
    attempts: int
    message: str
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass
class PlaybookRunResult:
    """Aggregate result of running a playbook against an incident."""

    run_id: str
    playbook_id: str
    incident_id: str
    dry_run: bool
    succeeded: bool
    steps: list[StepExecution] = field(default_factory=list)
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: str = field(default_factory=utc_now_iso)
    idempotency_key: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "playbook_id": self.playbook_id,
            "incident_id": self.incident_id,
            "dry_run": self.dry_run,
            "succeeded": self.succeeded,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "idempotency_key": self.idempotency_key,
            "steps": [
                {
                    "step_id": s.step_id,
                    "action_type": s.action_type,
                    "status": s.status,
                    "attempts": s.attempts,
                    "message": s.message,
                    "details": dict(s.details),
                    "timestamp": s.timestamp,
                }
                for s in self.steps
            ],
        }


class PlaybookEngine:
    """Registers defensive playbooks and executes them with rollback safety."""

    def __init__(self) -> None:
        self._playbooks: dict[str, Playbook] = {}
        self._handlers: list[ResponseHandler] = []
        self._idempotent_runs: dict[str, PlaybookRunResult] = {}
        self._history: list[PlaybookRunResult] = []

    def register_playbook(self, playbook: Playbook) -> None:
        """Register or replace a playbook definition."""
        if not playbook.steps:
            raise ValueError(f"Playbook '{playbook.playbook_id}' must contain at least one step")
        self._playbooks[playbook.playbook_id] = playbook

    def register_handler(self, handler: ResponseHandler) -> None:
        """Register a defensive action handler."""
        self._handlers.append(handler)

    def get_playbook(self, playbook_id: str) -> Playbook | None:
        return self._playbooks.get(playbook_id)

    def matching_playbooks(self, incident: IncidentRecord) -> list[Playbook]:
        """Return all registered playbooks eligible for the incident."""
        return [pb for pb in self._playbooks.values() if pb.matches(incident)]

    def _find_handler(self, action_type: str) -> ResponseHandler | None:
        for handler in self._handlers:
            if handler.can_handle(action_type):
                return handler
        return None

    @staticmethod
    def _resolve_target(step: PlaybookStep, incident: IncidentRecord) -> str:
        if step.target_template == "incident":
            return incident.incident_id
        if step.target_template == "primary_asset" and incident.assets:
            return incident.assets[0]
        return step.target_template

    def execute(
        self,
        playbook_id: str,
        incident: IncidentRecord,
        *,
        dry_run: bool = False,
        context: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> PlaybookRunResult:
        """Execute a registered playbook against ``incident``."""
        if idempotency_key and idempotency_key in self._idempotent_runs:
            return self._idempotent_runs[idempotency_key]

        playbook = self._playbooks.get(playbook_id)
        if playbook is None:
            raise KeyError(f"Unknown playbook: {playbook_id}")

        runtime_ctx = dict(context or {})
        run = PlaybookRunResult(
            run_id=f"run-{uuid4().hex[:12]}",
            playbook_id=playbook.playbook_id,
            incident_id=incident.incident_id,
            dry_run=dry_run,
            succeeded=True,
            idempotency_key=idempotency_key,
        )
        completed_for_rollback: list[tuple[PlaybookStep, str]] = []

        for step in playbook.steps:
            if step.condition is not None and not step.condition(incident, runtime_ctx):
                run.steps.append(
                    StepExecution(
                        step_id=step.step_id,
                        action_type=step.action_type,
                        status="skipped",
                        attempts=0,
                        message="Step condition evaluated to False",
                    )
                )
                continue

            target = self._resolve_target(step, incident)
            if dry_run:
                run.steps.append(
                    StepExecution(
                        step_id=step.step_id,
                        action_type=step.action_type,
                        status="dry_run",
                        attempts=0,
                        message=f"Would execute {step.action_type} on {target}",
                        details=dict(step.parameters),
                    )
                )
                continue

            handler = self._find_handler(step.action_type)
            if handler is None:
                run.steps.append(
                    StepExecution(
                        step_id=step.step_id,
                        action_type=step.action_type,
                        status="failed",
                        attempts=0,
                        message=f"No handler registered for action_type='{step.action_type}'",
                    )
                )
                run.succeeded = False
                if step.stop_on_failure:
                    self._rollback(completed_for_rollback, incident, run)
                    break
                continue

            result: ResponseResult | None = None
            attempts = 0
            for attempt in range(step.max_retries + 1):
                attempts = attempt + 1
                action = ResponseAction(
                    action_type=step.action_type,
                    target=target,
                    parameters=dict(step.parameters),
                    requested_by=f"playbook:{playbook.playbook_id}",
                    dry_run=False,
                )
                result = handler.execute(incident, action)
                if result.success:
                    break

            assert result is not None
            if result.success:
                run.steps.append(
                    StepExecution(
                        step_id=step.step_id,
                        action_type=step.action_type,
                        status="succeeded",
                        attempts=attempts,
                        message=result.message,
                        details=dict(result.details),
                    )
                )
                completed_for_rollback.append((step, target))
            else:
                run.steps.append(
                    StepExecution(
                        step_id=step.step_id,
                        action_type=step.action_type,
                        status="failed",
                        attempts=attempts,
                        message=result.message,
                        details=dict(result.details),
                    )
                )
                run.succeeded = False
                if step.stop_on_failure:
                    self._rollback(completed_for_rollback, incident, run)
                    break

        run.completed_at = utc_now_iso()
        self._history.append(run)
        if idempotency_key:
            self._idempotent_runs[idempotency_key] = run
        return run

    def _rollback(
        self,
        completed: list[tuple[PlaybookStep, str]],
        incident: IncidentRecord,
        run: PlaybookRunResult,
    ) -> None:
        for step, target in reversed(completed):
            if not step.rollback_action_type:
                continue
            handler = self._find_handler(step.rollback_action_type)
            if handler is None:
                run.steps.append(
                    StepExecution(
                        step_id=f"{step.step_id}:rollback",
                        action_type=step.rollback_action_type,
                        status="failed",
                        attempts=0,
                        message="No handler available for rollback action",
                    )
                )
                continue
            action = ResponseAction(
                action_type=step.rollback_action_type,
                target=target,
                parameters=dict(step.parameters),
                requested_by=f"rollback:{run.playbook_id}",
            )
            outcome = handler.execute(incident, action)
            run.steps.append(
                StepExecution(
                    step_id=f"{step.step_id}:rollback",
                    action_type=step.rollback_action_type,
                    status="rolled_back" if outcome.success else "failed",
                    attempts=1,
                    message=outcome.message,
                    details=dict(outcome.details),
                )
            )

    def execution_history(self, incident_id: str | None = None) -> list[PlaybookRunResult]:
        if incident_id is None:
            return list(self._history)
        return [run for run in self._history if run.incident_id == incident_id]
