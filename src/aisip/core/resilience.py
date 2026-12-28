"""Retry policies, backoff strategies, circuit breaker, and token-bucket rate limiter."""

from __future__ import annotations

import functools
import random
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, ParamSpec, TypeVar

from aisip.core.exceptions import (
    CircuitOpenError,
    RateLimitExceededError,
    RetryExhaustedError,
)

P = ParamSpec("P")
R = TypeVar("R")


class BackoffStrategy(str, Enum):
    """Delay progression modes between consecutive retry attempts."""

    FIXED = "fixed"
    LINEAR = "linear"
    EXPONENTIAL = "exponential"


@dataclass(frozen=True)
class RetryPolicy:
    """Configuration controlling retry count, backoff timing, and jitter."""

    max_attempts: int = 3
    base_delay: float = 0.05
    max_delay: float = 5.0
    strategy: BackoffStrategy = BackoffStrategy.EXPONENTIAL
    jitter_ratio: float = 0.2
    retryable_exceptions: tuple[type[BaseException], ...] = (Exception,)

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if self.base_delay < 0.0:
            raise ValueError("base_delay must be >= 0.0")
        if self.max_delay < self.base_delay:
            raise ValueError("max_delay must be >= base_delay")
        if not 0.0 <= self.jitter_ratio <= 1.0:
            raise ValueError("jitter_ratio must be between 0.0 and 1.0")

    def compute_delay(self, attempt: int, *, rng: random.Random | None = None) -> float:
        """Compute wait duration in seconds before retrying after 1-indexed ``attempt``."""
        if attempt < 1:
            raise ValueError("attempt must be >= 1")
        if self.strategy is BackoffStrategy.FIXED:
            delay = self.base_delay
        elif self.strategy is BackoffStrategy.LINEAR:
            delay = self.base_delay * attempt
        else:
            delay = self.base_delay * (2 ** (attempt - 1))
        delay = min(delay, self.max_delay)
        if self.jitter_ratio > 0.0 and delay > 0.0:
            generator = rng if rng is not None else random
            spread = delay * self.jitter_ratio
            delay = max(0.0, delay + generator.uniform(-spread, spread))
        return delay


def retry(
    func: Callable[[], R],
    policy: RetryPolicy | None = None,
    *,
    sleep: Callable[[float], None] = time.sleep,
    on_retry: Callable[[int, BaseException, float], None] | None = None,
) -> R:
    """Execute ``func`` according to ``policy``, raising ``RetryExhaustedError`` on failure."""
    active = policy if policy is not None else RetryPolicy()
    last_error: BaseException | None = None
    for attempt in range(1, active.max_attempts + 1):
        try:
            return func()
        except active.retryable_exceptions as exc:
            last_error = exc
            if attempt >= active.max_attempts:
                break
            delay = active.compute_delay(attempt)
            if on_retry is not None:
                on_retry(attempt, exc, delay)
            if delay > 0.0:
                sleep(delay)
    raise RetryExhaustedError(
        f"Operation failed after {active.max_attempts} attempt(s): {last_error}",
        attempts=active.max_attempts,
        last_error=last_error,
    )


def with_retry(
    policy: RetryPolicy | None = None,
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Decorator wrapping a callable with retry semantics."""

    def _decorator(func: Callable[P, R]) -> Callable[P, R]:
        @functools.wraps(func)
        def _wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            return retry(lambda: func(*args, **kwargs), policy=policy, sleep=sleep)

        return _wrapper

    return _decorator


class CircuitState(str, Enum):
    """Lifecycle states of a circuit breaker."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True)
class CircuitBreakerConfig:
    """Thresholds controlling circuit breaker trips and recovery probes."""

    failure_threshold: int = 5
    recovery_timeout: float = 30.0
    half_open_max_calls: int = 1
    expected_exceptions: tuple[type[BaseException], ...] = (Exception,)

    def __post_init__(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if self.recovery_timeout <= 0.0:
            raise ValueError("recovery_timeout must be > 0.0")
        if self.half_open_max_calls < 1:
            raise ValueError("half_open_max_calls must be >= 1")


class CircuitBreaker:
    """Thread-safe circuit breaker isolating failing downstream dependencies."""

    def __init__(
        self,
        name: str,
        config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.name = name
        self.config = config if config is not None else CircuitBreakerConfig()
        self._clock = clock
        self._lock = threading.Lock()
        self._state = CircuitState.CLOSED
        self._failures = 0
        self._opened_at = 0.0
        self._half_open_in_flight = 0
        self._half_open_successes = 0

    @property
    def state(self) -> CircuitState:
        with self._lock:
            self._maybe_transition_to_half_open(self._clock())
            return self._state

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failures

    def _maybe_transition_to_half_open(self, now: float) -> None:
        if self._state is CircuitState.OPEN and (now - self._opened_at) >= self.config.recovery_timeout:
            self._state = CircuitState.HALF_OPEN
            self._half_open_in_flight = 0
            self._half_open_successes = 0

    def _acquire(self) -> bool:
        now = self._clock()
        with self._lock:
            self._maybe_transition_to_half_open(now)
            if self._state is CircuitState.OPEN:
                retry_after = max(0.0, self.config.recovery_timeout - (now - self._opened_at))
                raise CircuitOpenError(
                    f"Circuit breaker {self.name!r} is open",
                    breaker_name=self.name,
                    retry_after_seconds=retry_after,
                )
            if self._state is CircuitState.HALF_OPEN:
                if self._half_open_in_flight >= self.config.half_open_max_calls:
                    raise CircuitOpenError(
                        f"Circuit breaker {self.name!r} is half-open and probe limit reached",
                        breaker_name=self.name,
                        retry_after_seconds=self.config.recovery_timeout,
                    )
                self._half_open_in_flight += 1
                return True
            return False

    def _on_success(self, is_probe: bool) -> None:
        with self._lock:
            if is_probe:
                self._half_open_in_flight = max(0, self._half_open_in_flight - 1)
                self._half_open_successes += 1
                if self._half_open_successes >= self.config.half_open_max_calls:
                    self._state = CircuitState.CLOSED
                    self._failures = 0
                    self._half_open_successes = 0
            elif self._state is CircuitState.CLOSED:
                self._failures = 0

    def _on_failure(self, is_probe: bool) -> None:
        now = self._clock()
        with self._lock:
            if is_probe:
                self._half_open_in_flight = max(0, self._half_open_in_flight - 1)
                self._state = CircuitState.OPEN
                self._opened_at = now
                self._half_open_successes = 0
            else:
                self._failures += 1
                if self._failures >= self.config.failure_threshold:
                    self._state = CircuitState.OPEN
                    self._opened_at = now

    def call(self, func: Callable[P, R], *args: P.args, **kwargs: P.kwargs) -> R:
        """Invoke ``func`` guarded by the circuit breaker state machine."""
        is_probe = self._acquire()
        try:
            result = func(*args, **kwargs)
        except self.config.expected_exceptions:
            self._on_failure(is_probe)
            raise
        except BaseException:
            if is_probe:
                with self._lock:
                    self._half_open_in_flight = max(0, self._half_open_in_flight - 1)
            raise
        self._on_success(is_probe)
        return result

    def reset(self) -> None:
        """Manually restore the circuit breaker to ``CLOSED`` state."""
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failures = 0
            self._opened_at = 0.0
            self._half_open_in_flight = 0
            self._half_open_successes = 0

    def status(self) -> dict[str, Any]:
        with self._lock:
            self._maybe_transition_to_half_open(self._clock())
            return {
                "name": self.name,
                "state": self._state.value,
                "failures": self._failures,
                "threshold": self.config.failure_threshold,
            }


class TokenBucket:
    """Thread-safe token-bucket rate limiter."""

    def __init__(
        self,
        rate_per_second: float,
        capacity: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate_per_second <= 0.0:
            raise ValueError("rate_per_second must be > 0")
        if capacity <= 0.0:
            raise ValueError("capacity must be > 0")
        self.rate_per_second = rate_per_second
        self.capacity = capacity
        self._clock = clock
        self._tokens = capacity
        self._last_refill = clock()
        self._lock = threading.Lock()

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0.0:
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate_per_second)
            self._last_refill = now

    def try_acquire(self, tokens: float = 1.0) -> bool:
        if tokens <= 0.0:
            raise ValueError("tokens must be > 0")
        with self._lock:
            self._refill(self._clock())
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            return False

    def acquire_or_raise(self, tokens: float = 1.0) -> None:
        if not self.try_acquire(tokens):
            raise RateLimitExceededError(
                "Rate limit exceeded",
                context={"rate_per_second": self.rate_per_second, "capacity": self.capacity},
            )

    @property
    def available_tokens(self) -> float:
        with self._lock:
            self._refill(self._clock())
            return self._tokens


__all__ = [
    "BackoffStrategy",
    "CircuitBreaker",
    "CircuitBreakerConfig",
    "CircuitState",
    "RetryPolicy",
    "TokenBucket",
    "retry",
    "with_retry",
]
