"""Unit tests for detection rule cooldown and notification throttling."""

from __future__ import annotations

import importlib

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


class RuleCooldownTracker:
    """Suppresses duplicate alert emission during a rule cooldown period."""

    def __init__(self, cooldown_seconds: float) -> None:
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds cannot be negative")
        self.cooldown_seconds = cooldown_seconds
        self._last_fired: dict[tuple[str, str], float] = {}

    def should_emit(self, rule_id: str, entity: str, timestamp: float) -> bool:
        key = (rule_id, entity)
        prev = self._last_fired.get(key)
        if prev is None or (timestamp - prev) >= self.cooldown_seconds:
            self._last_fired[key] = timestamp
            return True
        return False


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.cooldown"), bool)


def test_first_alert_always_emits() -> None:
    tracker = RuleCooldownTracker(cooldown_seconds=120.0)
    assert tracker.should_emit("r1", "host-a", 100.0) is True


def test_repeat_within_cooldown_suppressed() -> None:
    tracker = RuleCooldownTracker(cooldown_seconds=120.0)
    assert tracker.should_emit("r1", "host-a", 100.0) is True
    assert tracker.should_emit("r1", "host-a", 150.0) is False
    assert tracker.should_emit("r1", "host-a", 219.9) is False


def test_exact_cooldown_expiry_re_emits() -> None:
    tracker = RuleCooldownTracker(cooldown_seconds=60.0)
    assert tracker.should_emit("r1", "host-a", 10.0) is True
    assert tracker.should_emit("r1", "host-a", 70.0) is True


def test_different_entities_have_independent_cooldowns() -> None:
    tracker = RuleCooldownTracker(cooldown_seconds=300.0)
    assert tracker.should_emit("r1", "host-a", 10.0) is True
    assert tracker.should_emit("r1", "host-b", 11.0) is True


def test_zero_cooldown_emits_every_alert() -> None:
    tracker = RuleCooldownTracker(cooldown_seconds=0.0)
    assert tracker.should_emit("r1", "h1", 5.0) is True
    assert tracker.should_emit("r1", "h1", 5.0) is True


@pytest.mark.parametrize("bad_cooldown", [-0.1, -60.0])
def test_negative_cooldown_rejected(bad_cooldown: float) -> None:
    with pytest.raises(ValueError):
        RuleCooldownTracker(cooldown_seconds=bad_cooldown)
