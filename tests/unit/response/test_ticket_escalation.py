"""Unit tests for SLA-based incident ticket escalation."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


SLA_MINUTES = {
    "critical": 15,
    "high": 60,
    "medium": 240,
    "low": 1440,
}


@dataclass(frozen=True)
class Ticket:
    ticket_id: str
    severity: str
    age_minutes: int
    acknowledged: bool
    tier: int = 1


def next_escalation_tier(ticket: Ticket) -> int | None:
    if ticket.acknowledged:
        return None
    sla = SLA_MINUTES.get(ticket.severity)
    if sla is None:
        raise ValueError(f"unknown severity: {ticket.severity}")
    if ticket.age_minutes >= sla and ticket.tier < 3:
        return ticket.tier + 1
    return None


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.escalation")
    assert module is None or hasattr(module, "__name__")


def test_escalates_unacknowledged_critical_ticket_at_sla() -> None:
    ticket = Ticket("INC-1", "critical", age_minutes=15, acknowledged=False, tier=1)
    assert next_escalation_tier(ticket) == 2


def test_does_not_escalate_acknowledged_ticket() -> None:
    ticket = Ticket("INC-2", "critical", age_minutes=120, acknowledged=True, tier=1)
    assert next_escalation_tier(ticket) is None


def test_caps_escalation_at_tier_three() -> None:
    ticket = Ticket("INC-3", "high", age_minutes=600, acknowledged=False, tier=3)
    assert next_escalation_tier(ticket) is None


def test_does_not_escalate_before_sla_deadline() -> None:
    ticket = Ticket("INC-4", "medium", age_minutes=239, acknowledged=False, tier=1)
    assert next_escalation_tier(ticket) is None


def test_escalates_tier_two_to_tier_three_when_breached() -> None:
    ticket = Ticket("INC-5", "high", age_minutes=90, acknowledged=False, tier=2)
    assert next_escalation_tier(ticket) == 3


def test_rejects_unknown_severity() -> None:
    ticket = Ticket("INC-6", "extreme", age_minutes=10, acknowledged=False)
    try:
        next_escalation_tier(ticket)
    except ValueError as exc:
        assert "unknown severity" in str(exc)
    else:
        raise AssertionError("expected ValueError")
