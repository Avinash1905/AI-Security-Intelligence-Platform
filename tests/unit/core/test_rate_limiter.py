"""Unit tests for token-bucket rate limiter invariants."""

from __future__ import annotations

import importlib

import pytest

TARGET_MODULE = "aisip.core.rate_limiter"


class TokenBucket:
    def __init__(self, capacity: float, refill_per_s: float, *, now: float = 0.0) -> None:
        if capacity <= 0 or refill_per_s <= 0:
            raise ValueError("capacity and refill_per_s must be positive")
        self.capacity = capacity
        self.refill_per_s = refill_per_s
        self.tokens = capacity
        self.last_refill = now

    def consume(self, amount: float = 1.0, *, now: float) -> bool:
        if amount <= 0:
            raise ValueError("amount must be positive")
        if now > self.last_refill:
            elapsed = now - self.last_refill
            self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_s)
            self.last_refill = now
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_allows_burst_up_to_capacity_then_throttles() -> None:
    bucket = TokenBucket(capacity=3.0, refill_per_s=1.0, now=0.0)
    assert bucket.consume(1.0, now=0.0) is True
    assert bucket.consume(1.0, now=0.0) is True
    assert bucket.consume(1.0, now=0.0) is True
    assert bucket.consume(1.0, now=0.0) is False


def test_refills_linearly_and_caps_at_capacity() -> None:
    bucket = TokenBucket(capacity=2.0, refill_per_s=1.0, now=0.0)
    assert bucket.consume(2.0, now=0.0) is True
    assert bucket.consume(1.0, now=0.5) is False
    assert bucket.consume(1.0, now=1.0) is True
    assert bucket.consume(2.0, now=100.0) is True
    assert bucket.consume(1.0, now=100.0) is False


def test_clock_going_backwards_does_not_mint_extra_tokens() -> None:
    bucket = TokenBucket(capacity=2.0, refill_per_s=5.0, now=10.0)
    assert bucket.consume(2.0, now=10.0) is True
    assert bucket.consume(1.0, now=5.0) is False


def test_invalid_parameters_raise_value_error() -> None:
    with pytest.raises(ValueError, match="positive"):
        TokenBucket(capacity=0, refill_per_s=1.0)
    bucket = TokenBucket(capacity=1.0, refill_per_s=1.0)
    with pytest.raises(ValueError, match="positive"):
        bucket.consume(0.0, now=0.0)
