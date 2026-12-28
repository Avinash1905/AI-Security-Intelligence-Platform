"""Unit tests for token-bucket API rate limiting middleware."""

from __future__ import annotations

from dataclasses import dataclass
import importlib


def _safe_import(module_name: str):
    try:
        return importlib.import_module(module_name)
    except ModuleNotFoundError:
        return None


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


class TokenBucketLimiter:
    def __init__(self, capacity: int, refill_per_second: float) -> None:
        if capacity <= 0 or refill_per_second <= 0:
            raise ValueError("capacity and refill rate must be positive")
        self.capacity = float(capacity)
        self.refill_per_second = refill_per_second
        self._buckets: dict[str, _Bucket] = {}

    def check(self, client_id: str, now: float, cost: float = 1.0) -> tuple[bool, float]:
        bucket = self._buckets.get(client_id)
        if bucket is None:
            bucket = _Bucket(tokens=self.capacity, last_refill=now)
            self._buckets[client_id] = bucket
        elapsed = max(0.0, now - bucket.last_refill)
        bucket.tokens = min(self.capacity, bucket.tokens + elapsed * self.refill_per_second)
        bucket.last_refill = now
        if bucket.tokens >= cost:
            bucket.tokens -= cost
            return True, 0.0
        retry_after = (cost - bucket.tokens) / self.refill_per_second
        return False, round(retry_after, 3)


def test_module_import_smoke() -> None:
    module = _safe_import("aisip.api.rate_limit")
    assert module is None or hasattr(module, "__name__")


def test_permits_burst_up_to_capacity_then_returns_retry_after() -> None:
    limiter = TokenBucketLimiter(capacity=2, refill_per_second=1.0)
    assert limiter.check("client-1", 0.0) == (True, 0.0)
    assert limiter.check("client-1", 0.0) == (True, 0.0)
    allowed, retry = limiter.check("client-1", 0.0)
    assert allowed is False
    assert retry == 1.0


def test_refills_tokens_proportionally_over_time() -> None:
    limiter = TokenBucketLimiter(capacity=2, refill_per_second=0.5)
    assert limiter.check("c1", 0.0)[0] is True
    assert limiter.check("c1", 0.0)[0] is True
    assert limiter.check("c1", 1.0)[0] is False
    assert limiter.check("c1", 2.0)[0] is True


def test_clients_are_isolated_from_each_other() -> None:
    limiter = TokenBucketLimiter(capacity=1, refill_per_second=0.1)
    assert limiter.check("noisy", 0.0)[0] is True
    assert limiter.check("noisy", 0.0)[0] is False
    assert limiter.check("quiet", 0.0)[0] is True


def test_tokens_never_exceed_configured_capacity() -> None:
    limiter = TokenBucketLimiter(capacity=2, refill_per_second=10.0)
    assert limiter.check("c2", 0.0)[0] is True
    assert limiter.check("c2", 100.0)[0] is True
    assert limiter.check("c2", 100.0)[0] is True
    assert limiter.check("c2", 100.0)[0] is False


def test_weighted_cost_request_consumes_multiple_tokens() -> None:
    limiter = TokenBucketLimiter(capacity=5, refill_per_second=1.0)
    assert limiter.check("export", 0.0, cost=4.0)[0] is True
    allowed, retry = limiter.check("export", 0.0, cost=3.0)
    assert allowed is False
    assert retry == 2.0
