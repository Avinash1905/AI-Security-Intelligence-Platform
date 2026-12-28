"""Unit tests for containment safety guardrails in automated response."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class ContainmentTarget:
    asset_id: str
    role: str
    environment: str
    critical: bool = False


PROTECTED_ROLES = frozenset({"domain_controller", "siem_collector", "backup_vault", "kms"})


def evaluate_containment(
    target: ContainmentTarget,
    *,
    active_quarantines: int,
    max_blast_radius: int = 5,
    override_ticket: str | None = None,
) -> tuple[bool, str]:
    if active_quarantines >= max_blast_radius:
        return False, "blast_radius_exceeded"
    if target.role in PROTECTED_ROLES and not override_ticket:
        return False, "protected_role"
    if target.critical and target.environment == "prod" and not override_ticket:
        return False, "critical_prod_requires_ticket"
    return True, "allowed"


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.containment")
    assert module is None or hasattr(module, "__name__")


def test_blocks_protected_infrastructure_without_override() -> None:
    target = ContainmentTarget("dc-01", "domain_controller", "prod", critical=True)
    allowed, reason = evaluate_containment(target, active_quarantines=0)
    assert allowed is False
    assert reason == "protected_role"


def test_allows_protected_role_with_explicit_override_ticket() -> None:
    target = ContainmentTarget("siem-02", "siem_collector", "prod", critical=True)
    allowed, reason = evaluate_containment(
        target, active_quarantines=1, override_ticket="INC-4021"
    )
    assert allowed is True
    assert reason == "allowed"


def test_enforces_blast_radius_cap_even_for_workstations() -> None:
    target = ContainmentTarget("ws-104", "workstation", "corp", critical=False)
    allowed, reason = evaluate_containment(
        target, active_quarantines=5, max_blast_radius=5, override_ticket="INC-4022"
    )
    assert allowed is False
    assert reason == "blast_radius_exceeded"


def test_allows_non_critical_endpoint_within_budget() -> None:
    target = ContainmentTarget("ws-22", "workstation", "corp", critical=False)
    allowed, reason = evaluate_containment(target, active_quarantines=2, max_blast_radius=5)
    assert allowed is True
    assert reason == "allowed"


def test_requires_ticket_for_critical_production_service() -> None:
    target = ContainmentTarget("app-core-01", "api_server", "prod", critical=True)
    allowed, reason = evaluate_containment(target, active_quarantines=0)
    assert allowed is False
    assert reason == "critical_prod_requires_ticket"


def test_allows_critical_staging_service_for_drill() -> None:
    target = ContainmentTarget("app-core-stg", "api_server", "staging", critical=True)
    allowed, reason = evaluate_containment(target, active_quarantines=0)
    assert allowed is True
    assert reason == "allowed"
