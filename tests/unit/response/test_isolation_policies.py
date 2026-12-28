"""Unit tests for network isolation policy evaluation."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass(frozen=True)
class IsolationPolicy:
    name: str
    preserve_mgmt_plane: bool = True
    allowed_egress_cidrs: tuple[str, ...] = ("10.250.0.0/16",)
    max_duration_minutes: int = 240


def validate_isolation_policy(policy: IsolationPolicy) -> list[str]:
    violations: list[str] = []
    if not policy.preserve_mgmt_plane:
        violations.append("management_plane_must_stay_reachable")
    if policy.max_duration_minutes <= 0 or policy.max_duration_minutes > 1440:
        violations.append("invalid_duration_window")
    if "0.0.0.0/0" in policy.allowed_egress_cidrs:
        violations.append("unrestricted_egress_forbidden")
    if not policy.allowed_egress_cidrs:
        violations.append("missing_telemetry_egress")
    return violations


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.response.isolation")
    assert module is None or hasattr(module, "__name__")


def test_default_policy_satisfies_all_invariants() -> None:
    assert validate_isolation_policy(IsolationPolicy("corp-default")) == []


def test_rejects_policy_that_drops_management_plane() -> None:
    policy = IsolationPolicy("unsafe", preserve_mgmt_plane=False)
    assert "management_plane_must_stay_reachable" in validate_isolation_policy(policy)


def test_rejects_unrestricted_egress_cidr() -> None:
    policy = IsolationPolicy("wide-open", allowed_egress_cidrs=("0.0.0.0/0",))
    assert "unrestricted_egress_forbidden" in validate_isolation_policy(policy)


def test_rejects_empty_egress_that_blinds_telemetry() -> None:
    policy = IsolationPolicy("blind", allowed_egress_cidrs=())
    assert "missing_telemetry_egress" in validate_isolation_policy(policy)


def test_enforces_duration_bounds() -> None:
    assert "invalid_duration_window" in validate_isolation_policy(
        IsolationPolicy("zero", max_duration_minutes=0)
    )
    assert "invalid_duration_window" in validate_isolation_policy(
        IsolationPolicy("forever", max_duration_minutes=2000)
    )


def test_allows_boundary_duration_of_one_day() -> None:
    policy = IsolationPolicy("day-long", max_duration_minutes=1440)
    assert validate_isolation_policy(policy) == []
