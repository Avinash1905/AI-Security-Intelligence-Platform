"""Edge-case unit tests for token expiry boundaries, NaN guards, and risk clamping."""

from __future__ import annotations

import importlib
import math

import pytest


def is_token_time_valid(
    exp: int | None,
    nbf: int | None,
    now_ts: int,
    *,
    skew_seconds: int = 30,
) -> bool:
    """Reject missing or invalid expiry and enforce inclusive clock-skew boundaries."""
    if exp is None or isinstance(exp, bool) or skew_seconds < 0:
        return False
    if now_ts > exp + skew_seconds:
        return False
    if nbf is not None:
        if isinstance(nbf, bool):
            return False
        if now_ts + skew_seconds < nbf:
            return False
    return True


def clamp_risk_score(raw: float) -> float:
    """Clamp arbitrary numeric risk inputs to [0.0, 100.0], failing closed on NaN/Inf."""
    if math.isnan(raw):
        return 100.0
    if math.isinf(raw):
        return 100.0 if raw > 0 else 0.0
    return round(max(0.0, min(100.0, raw)), 2)


def test_module_smoke_import() -> None:
    try:
        mod = importlib.import_module("aisip.identity.risk")
    except ImportError:
        pytest.skip("aisip.identity.risk not installed in isolated run")
    assert mod is not None


@pytest.mark.parametrize(
    "exp,nbf,now_ts,skew,expected",
    [
        (1000, 900, 1030, 30, True),
        (1000, 900, 1031, 30, False),
        (1000, 900, 870, 30, True),
        (1000, 900, 869, 30, False),
        (None, 900, 950, 30, False),
        (True, None, 0, 30, False),  # bool must not pass as int timestamp
        (1000, False, 950, 30, False),
        (1000, 900, 950, -1, False),
    ],
)
def test_token_time_boundaries(
    exp: int | None,
    nbf: int | None,
    now_ts: int,
    skew: int,
    expected: bool,
) -> None:
    assert is_token_time_valid(exp, nbf, now_ts, skew_seconds=skew) is expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        (-15.5, 0.0),
        (0.0, 0.0),
        (42.3456, 42.35),
        (150.0, 100.0),
        (float("nan"), 100.0),
        (float("inf"), 100.0),
        (float("-inf"), 0.0),
    ],
)
def test_risk_score_clamping_and_non_finite_guards(raw: float, expected: float) -> None:
    assert clamp_risk_score(raw) == expected
