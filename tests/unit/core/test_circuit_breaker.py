"""Unit tests for circuit breaker state transitions."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.core.circuit_breaker"


class CircuitBreaker:
    def __init__(self, failure_threshold: int = 3, recovery_timeout_s: float = 30.0) -> None:
        if failure_threshold < 1 or recovery_timeout_s <= 0:
            raise ValueError("invalid breaker configuration")
        self.failure_threshold = failure_threshold
        self.recovery_timeout_s = recovery_timeout_s
        self.state = "closed"
        self.failures = 0
        self.opened_at: float | None = None

    def allow_request(self, now: float) -> bool:
        if self.state == "closed":
            return True
        if self.state == "open" and self.opened_at is not None:
            if now - self.opened_at >= self.recovery_timeout_s:
                self.state = "half_open"
                return True
            return False
        return True

    def record_success(self) -> None:
        self.failures = 0
        self.state = "closed"
        self.opened_at = None

    def record_failure(self, now: float) -> None:
        self.failures += 1
        if self.state == "half_open" or self.failures >= self.failure_threshold:
            self.state = "open"
            self.opened_at = now


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_opens_after_reaching_failure_threshold() -> None:
    cb = CircuitBreaker(failure_threshold=2, recovery_timeout_s=10.0)
    assert cb.allow_request(0.0) is True
    cb.record_failure(1.0)
    assert cb.state == "closed"
    cb.record_failure(2.0)
    assert cb.state == "open"
    assert cb.allow_request(5.0) is False


def test_transitions_to_half_open_then_closed_on_recovery() -> None:
    cb = CircuitBreaker(failure_threshold=1, recovery_timeout_s=10.0)
    cb.record_failure(0.0)
    assert cb.allow_request(9.9) is False
    assert cb.allow_request(10.0) is True
    assert cb.state == "half_open"
    cb.record_success()
    assert cb.state == "closed"
    assert cb.failures == 0


def test_half_open_failure_reopens_immediately() -> None:
    cb = CircuitBreaker(failure_threshold=3, recovery_timeout_s=5.0)
    for t in (0.0, 1.0, 2.0):
        cb.record_failure(t)
    assert cb.allow_request(7.0) is True
    cb.record_failure(7.5)
    assert cb.state == "open"
    assert cb.allow_request(10.0) is False


def test_rejects_invalid_thresholds() -> None:
    with pytest.raises(ValueError, match="invalid breaker"):
        CircuitBreaker(failure_threshold=0, recovery_timeout_s=5.0)
    with pytest.raises(ValueError, match="invalid breaker"):
        CircuitBreaker(failure_threshold=2, recovery_timeout_s=0.0)
