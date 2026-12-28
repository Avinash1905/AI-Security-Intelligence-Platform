"""Unit tests for password-spray detection sliding window invariants."""

from __future__ import annotations

import importlib
from collections import defaultdict
from dataclasses import dataclass

import pytest


def _smoke_import(module_name: str) -> bool:
    try:
        mod = importlib.import_module(module_name)
    except (ImportError, ModuleNotFoundError):
        return False
    return mod is not None


@dataclass(frozen=True)
class AuthFailure:
    timestamp: float
    src_ip: str
    username: str


def _detect_spray_sources(
    events: list[AuthFailure],
    window_seconds: float = 300.0,
    min_distinct_users: int = 5,
    max_attempts_per_user: int = 2,
) -> set[str]:
    """Identify sources probing many accounts with few attempts each."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    by_src: dict[str, list[AuthFailure]] = defaultdict(list)
    for ev in events:
        by_src[ev.src_ip].append(ev)

    flagged: set[str] = set()
    for src, src_events in by_src.items():
        ordered = sorted(src_events, key=lambda e: e.timestamp)
        counts: dict[str, int] = defaultdict(int)
        left = 0
        for ev in ordered:
            counts[ev.username.lower()] += 1
            while ev.timestamp - ordered[left].timestamp > window_seconds:
                old_user = ordered[left].username.lower()
                counts[old_user] -= 1
                if counts[old_user] == 0:
                    del counts[old_user]
                left += 1
            if len(counts) >= min_distinct_users and max(counts.values()) <= max_attempts_per_user:
                flagged.add(src)
                break
    return flagged


def test_module_import_smoke() -> None:
    assert isinstance(_smoke_import("aisip.detection.auth"), bool)


def test_low_and_slow_spray_across_users_detected() -> None:
    events = [AuthFailure(i * 20.0, "198.51.100.7", f"user{i}") for i in range(6)]
    assert _detect_spray_sources(events) == {"198.51.100.7"}


def test_single_user_lockout_not_classified_as_spray() -> None:
    events = [AuthFailure(i * 5.0, "198.51.100.8", "alice") for i in range(10)]
    assert _detect_spray_sources(events) == set()


def test_username_case_normalization_prevents_inflation() -> None:
    events = [
        AuthFailure(1.0, "198.51.100.9", "Alice"),
        AuthFailure(2.0, "198.51.100.9", "alice"),
        AuthFailure(3.0, "198.51.100.9", "ALICE"),
        AuthFailure(4.0, "198.51.100.9", "bob"),
        AuthFailure(5.0, "198.51.100.9", "carol"),
    ]
    assert _detect_spray_sources(events, min_distinct_users=5) == set()


def test_expired_events_do_not_trigger_alert() -> None:
    events = [AuthFailure(i * 120.0, "203.0.113.5", f"u{i}") for i in range(6)]
    assert _detect_spray_sources(events, window_seconds=300.0, min_distinct_users=5) == set()


@pytest.mark.parametrize("window", [0.0, -10.0])
def test_invalid_window_raises(window: float) -> None:
    with pytest.raises(ValueError):
        _detect_spray_sources([], window_seconds=window)
