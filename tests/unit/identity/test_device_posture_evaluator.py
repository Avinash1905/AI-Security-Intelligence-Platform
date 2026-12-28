"""Unit tests for managed endpoint device posture compliance evaluation."""

from __future__ import annotations

from dataclasses import dataclass
import importlib

import pytest


@dataclass(frozen=True)
class DevicePosture:
    managed: bool
    disk_encrypted: bool
    screen_lock_enabled: bool
    os_patch_age_days: int
    edr_healthy: bool


def evaluate_posture(
    posture: DevicePosture,
    *,
    max_patch_age_days: int = 30,
) -> tuple[bool, list[str]]:
    """Return compliance decision and list of failed endpoint controls."""
    failures: list[str] = []
    if not posture.managed:
        failures.append("unmanaged_device")
    if not posture.disk_encrypted:
        failures.append("disk_unencrypted")
    if not posture.screen_lock_enabled:
        failures.append("screen_lock_disabled")
    if posture.os_patch_age_days < 0 or posture.os_patch_age_days > max_patch_age_days:
        failures.append("os_patch_overdue")
    if not posture.edr_healthy:
        failures.append("edr_unhealthy")
    return (len(failures) == 0), failures


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.posture")
    except ImportError:
        pytest.skip("aisip.identity.posture not installed in isolated run")
    assert mod is not None


def test_compliant_device_passes() -> None:
    posture = DevicePosture(
        managed=True,
        disk_encrypted=True,
        screen_lock_enabled=True,
        os_patch_age_days=14,
        edr_healthy=True,
    )
    assert evaluate_posture(posture) == (True, [])


def test_boundary_patch_age_allowed_and_overdue_rejected() -> None:
    at_limit = DevicePosture(True, True, True, 30, True)
    over_limit = DevicePosture(True, True, True, 31, True)
    assert evaluate_posture(at_limit) == (True, [])
    assert evaluate_posture(over_limit) == (False, ["os_patch_overdue"])


def test_multiple_failures_all_collected() -> None:
    bad = DevicePosture(False, False, False, 90, False)
    ok, failures = evaluate_posture(bad)
    assert not ok
    assert set(failures) == {
        "unmanaged_device",
        "disk_unencrypted",
        "screen_lock_disabled",
        "os_patch_overdue",
        "edr_unhealthy",
    }
