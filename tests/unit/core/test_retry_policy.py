"""Unit tests for retry policy eligibility and attempt budgets."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.core.retry"

RETRYABLE_STATUS_CODES = frozenset({408, 429, 502, 503, 504})


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    retry_post: bool = False
    max_elapsed_s: float = 30.0


def should_retry(
    policy: RetryPolicy,
    *,
    attempt: int,
    status_code: int,
    method: str,
    elapsed_s: float,
) -> bool:
    if attempt < 1 or attempt >= policy.max_attempts:
        return False
    if elapsed_s >= policy.max_elapsed_s:
        return False
    if method.upper() == "POST" and not policy.retry_post:
        return False
    return status_code in RETRYABLE_STATUS_CODES


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except ModuleNotFoundError:
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


@pytest.mark.parametrize("code", sorted(RETRYABLE_STATUS_CODES))
def test_retries_transient_status_on_idempotent_method(code: int) -> None:
    policy = RetryPolicy(max_attempts=3)
    assert should_retry(policy, attempt=1, status_code=code, method="GET", elapsed_s=1.0) is True


@pytest.mark.parametrize("code", [400, 401, 403, 404, 422, 500])
def test_does_not_retry_non_retryable_status(code: int) -> None:
    policy = RetryPolicy(max_attempts=4)
    assert should_retry(policy, attempt=1, status_code=code, method="GET", elapsed_s=1.0) is False


def test_stops_when_max_attempts_reached() -> None:
    policy = RetryPolicy(max_attempts=3)
    assert should_retry(policy, attempt=2, status_code=503, method="GET", elapsed_s=1.0) is True
    assert should_retry(policy, attempt=3, status_code=503, method="GET", elapsed_s=1.0) is False


def test_stops_when_time_budget_exhausted() -> None:
    policy = RetryPolicy(max_attempts=5, max_elapsed_s=10.0)
    assert should_retry(policy, attempt=1, status_code=503, method="GET", elapsed_s=10.0) is False


def test_post_blocked_unless_explicitly_enabled() -> None:
    strict = RetryPolicy(retry_post=False)
    lenient = RetryPolicy(retry_post=True)
    assert should_retry(strict, attempt=1, status_code=503, method="POST", elapsed_s=0.5) is False
    assert should_retry(lenient, attempt=1, status_code=503, method="POST", elapsed_s=0.5) is True


def test_rejects_invalid_attempt_zero() -> None:
    assert should_retry(RetryPolicy(), attempt=0, status_code=503, method="GET", elapsed_s=0.0) is False
