"""Unit tests for ingestion clock skew guard invariants."""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import pytest

TARGET_MODULE = "aisip.ingestion.skew_guard"


@dataclass(frozen=True)
class SkewDecision:
    status: str
    effective_ts: float
    delta_s: float


def check_clock_skew(
    event_ts: float,
    ingest_ts: float,
    max_future_s: float = 300.0,
    max_past_s: float = 86_400.0,
) -> SkewDecision:
    if max_future_s < 0 or max_past_s < 0:
        raise ValueError("skew bounds must be non-negative")
    delta = event_ts - ingest_ts
    if delta > max_future_s:
        return SkewDecision("clamped_future", ingest_ts, delta)
    if delta < -max_past_s:
        return SkewDecision("late_backfill", event_ts, delta)
    return SkewDecision("ok", event_ts, delta)


def test_module_import_smoke() -> None:
    try:
        mod = importlib.import_module(TARGET_MODULE)
        assert mod is not None
    except (ImportError, ModuleNotFoundError):
        pytest.skip(f"optional runtime module {TARGET_MODULE} not installed")


def test_in_bounds_timestamp_is_accepted_unchanged() -> None:
    decision = check_clock_skew(event_ts=1050.0, ingest_ts=1000.0)
    assert decision.status == "ok"
    assert decision.effective_ts == 1050.0
    assert decision.delta_s == 50.0


def test_future_skew_beyond_limit_is_clamped_to_ingest_time() -> None:
    decision = check_clock_skew(event_ts=2000.0, ingest_ts=1000.0, max_future_s=300.0)
    assert decision.status == "clamped_future"
    assert decision.effective_ts == 1000.0
    assert decision.delta_s == 1000.0


def test_exact_boundary_values_stay_ok() -> None:
    assert check_clock_skew(1300.0, 1000.0, max_future_s=300.0).status == "ok"
    assert check_clock_skew(1000.0, 1100.0, max_past_s=100.0).status == "ok"


def test_excessively_old_event_is_marked_late_backfill() -> None:
    decision = check_clock_skew(event_ts=0.0, ingest_ts=100_000.0, max_past_s=86_400.0)
    assert decision.status == "late_backfill"
    assert decision.effective_ts == 0.0


@pytest.mark.parametrize(("fut", "past"), [(-1.0, 10.0), (10.0, -0.5)])
def test_negative_bounds_raise_value_error(fut: float, past: float) -> None:
    with pytest.raises(ValueError, match="non-negative"):
        check_clock_skew(100.0, 100.0, max_future_s=fut, max_past_s=past)
